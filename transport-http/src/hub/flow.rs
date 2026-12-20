// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hyper asks h2 for just one byte of capacity before handing it an entire DATA buffer.
//! Once that buffer carries END_STREAM, the body is gone and cannot signal a reset.
//! Limit what the body releases to the peer's available credit, keeping any suffix
//! in OutQueue where RESET can still interrupt it. h2 still validates every frame.

use std::collections::BTreeMap;

use super::{State, Stream};

const DEFAULT_WINDOW: i64 = 65_535;
const SETTINGS: u8 = 4;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const INITIAL_WINDOW_SIZE: u16 = 4;

pub(super) struct SendWindows {
    pub(super) connection: i64,
    initial: i64,
    // A server can read HEADERS and WINDOW_UPDATE together before the service runs.
    early: BTreeMap<u64, i64>,
}

impl Default for SendWindows {
    fn default() -> Self {
        Self {
            connection: DEFAULT_WINDOW,
            initial: DEFAULT_WINDOW,
            early: BTreeMap::new(),
        }
    }
}

impl SendWindows {
    pub(super) fn open(&mut self, id: u64) -> i64 {
        while self.early.first_key_value().is_some_and(|(&k, _)| k < id) {
            self.early.pop_first();
        }
        self.initial
            .saturating_add(self.early.remove(&id).unwrap_or(0))
    }
}

impl Stream {
    fn wake_sender(&mut self) {
        if let Some(w) = self
            .out
            .as_mut()
            .filter(|q| !q.is_empty())
            .and_then(|q| q.waker.take())
        {
            w.wake();
        }
    }
}

impl State {
    pub(super) fn add_connection_credit(&mut self, amount: i64) {
        let blocked = self.send.connection == 0;
        self.send.connection = self.send.connection.saturating_add(amount);
        if blocked && amount > 0 {
            for (_, s) in self.streams.iter_mut() {
                if s.send_window > 0 {
                    s.wake_sender();
                }
            }
        }
    }

    fn window_update(&mut self, wire: u32, amount: i64, client: bool) {
        if wire == 0 {
            self.add_connection_credit(amount);
            return;
        }
        let id = self.named(u64::from(wire), client);
        if let Some(s) = self.streams.get_mut(&id) {
            let blocked = s.send_window <= 0;
            s.send_window = s.send_window.saturating_add(amount);
            if blocked && s.send_window > 0 {
                s.wake_sender();
            }
        } else if !client && id > self.highest && id % 2 == 1 {
            let early = &mut self.send.early;
            if early.len() < crate::server::CONCURRENT_STREAMS as usize || early.contains_key(&id) {
                let credit = early.entry(id).or_default();
                *credit = credit.saturating_add(amount);
            }
        }
    }

    fn set_initial_window(&mut self, size: i64) {
        let delta = size - self.send.initial;
        self.send.initial = size;
        if delta != 0 {
            for (_, s) in self.streams.iter_mut() {
                // A SETTINGS reduction can leave a stream with negative credit.
                s.send_window = s.send_window.saturating_add(delta);
                if delta > 0 && s.send_window > 0 {
                    s.wake_sender();
                }
            }
        }
    }
}

/// Read only frame headers and the fixed-size fields that affect send credit.
/// Retain at most one setting across calls and apply it only at the frame boundary.
#[derive(Default)]
pub(crate) struct Frames {
    head: [u8; 9],
    have: usize,
    left: usize,
    field: [u8; 6],
    used: usize,
    initial: Option<u32>,
}

impl Frames {
    pub(crate) fn feed(&mut self, mut bytes: &[u8], state: &mut State, client: bool) {
        while !bytes.is_empty() {
            if self.have < self.head.len() {
                let n = (self.head.len() - self.have).min(bytes.len());
                self.head[self.have..self.have + n].copy_from_slice(&bytes[..n]);
                self.have += n;
                bytes = &bytes[n..];
                if self.have < self.head.len() {
                    return;
                }
                self.left =
                    u32::from_be_bytes([0, self.head[0], self.head[1], self.head[2]]) as usize;
            }
            let (payload, rest) = bytes.split_at(self.left.min(bytes.len()));
            bytes = rest;
            let kind = self.head[3];
            match kind {
                SETTINGS if self.head[4] & 1 == 0 => self.settings(payload),
                WINDOW_UPDATE if self.left + self.used == 4 => {
                    self.field[self.used..self.used + payload.len()].copy_from_slice(payload);
                    self.used += payload.len();
                }
                _ => {}
            }
            self.left -= payload.len();
            if self.left != 0 {
                return;
            }
            let [_, _, _, _, _, a, b, c, d] = self.head;
            let stream = u32::from_be_bytes([a, b, c, d]) & 0x7fff_ffff;
            match kind {
                SETTINGS if stream == 0 && self.used == 0 => {
                    if let Some(size) = self.initial {
                        state.set_initial_window(i64::from(size));
                    }
                }
                WINDOW_UPDATE if self.used == 4 => {
                    let [a, b, c, d, _, _] = self.field;
                    let delta = u32::from_be_bytes([a, b, c, d]) & 0x7fff_ffff;
                    state.window_update(stream, i64::from(delta), client);
                }
                // Report GOAWAY on this ingest, before hyper polls the next dial request.
                GOAWAY if client => state.no_new = true,
                _ => {}
            }
            self.have = 0;
            self.used = 0;
            self.initial = None;
        }
    }

    fn settings(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let n = (self.field.len() - self.used).min(bytes.len());
            self.field[self.used..self.used + n].copy_from_slice(&bytes[..n]);
            self.used += n;
            bytes = &bytes[n..];
            if self.used == self.field.len() {
                let [hi, lo, a, b, c, d] = self.field;
                if u16::from_be_bytes([hi, lo]) == INITIAL_WINDOW_SIZE {
                    self.initial = Some(u32::from_be_bytes([a, b, c, d]));
                }
                self.used = 0;
            }
        }
    }
}
