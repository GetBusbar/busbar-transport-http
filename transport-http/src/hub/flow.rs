// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Peer send-window and stream-admission tracking for HTTP/2 so DATA release respects peer credit
//! and unsent suffixes remain in `OutQueue` where RESET can still interrupt them.

use std::collections::{BTreeMap, BTreeSet};
use std::task::{Poll, Waker};

use super::{State, Stream, RESET_PROTOCOL};

const DEFAULT_WINDOW: i64 = 65_535;
const HEADERS: u8 = 1;
const CONTINUATION: u8 = 9;
const END_HEADERS: u8 = 4;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const MAX_CONCURRENT_STREAMS: u16 = 3;
const INITIAL_WINDOW_SIZE: u16 = 4;

// Unanswered requests an accepted conn's peer may reset beyond those it lets finish: every stream it
// may have open at once.
const RESET_BUDGET: u32 = crate::server::CONCURRENT_STREAMS;

/// Match the initial limit passed to hyper until the first peer SETTINGS.
pub(crate) const INITIAL_STREAMS: usize = 100;

// Queue pending dial opens above `send_request` so dropping an exchange drops waiting requests.
#[derive(Default)]
pub(super) struct Opens {
    limit: Option<usize>,
    active: usize,
    waiting: BTreeSet<u64>,
}

impl State {
    pub(crate) fn admit(&mut self, id: u64, waker: &Waker) -> Poll<Result<(), u32>> {
        if self.over || self.no_new {
            return Poll::Ready(Err(RESET_PROTOCOL));
        }
        let Some(s) = self.streams.get_mut(&id).filter(|s| !s.quiet) else {
            return Poll::Ready(Err(RESET_PROTOCOL));
        };
        let opens = &mut self.opens;
        if opens.active >= opens.limit.unwrap_or(INITIAL_STREAMS)
            || opens.waiting.first().is_some_and(|&first| first < id)
        {
            opens.waiting.insert(id);
            super::register_waker(&mut s.reader, waker);
            return Poll::Pending;
        }
        opens.waiting.remove(&id);
        opens.active += 1;
        s.admitted = true;
        self.wake_open();
        Poll::Ready(Ok(()))
    }

    pub(crate) fn wake_open(&mut self) {
        if self.over || self.no_new {
            for id in std::mem::take(&mut self.opens.waiting) {
                if let Some(w) = self.streams.get_mut(&id).and_then(|s| s.reader.take()) {
                    w.wake();
                }
            }
        } else if self.opens.active < self.opens.limit.unwrap_or(INITIAL_STREAMS) {
            if let Some(w) = self
                .opens
                .waiting
                .first()
                .and_then(|id| self.streams.get_mut(id))
                .and_then(|s| s.reader.take())
            {
                w.wake();
            }
        }
    }

    /// Both halves count until closed. The engine can still owe receive
    /// credit after that, or finish the request after an early response.
    pub(super) fn release_open(&mut self, id: u64) {
        if !self.h2 || self.h2_server {
            return;
        }
        let mut changed = self.opens.waiting.remove(&id);
        if let Some(s) = self.streams.get_mut(&id) {
            if s.admitted && s.exchanged && (s.wire.finished || !s.wire.handed || s.wire.ended) {
                s.admitted = false;
                self.opens.active -= 1;
                changed = true;
            }
        }
        if changed {
            self.wake_open();
        }
    }
}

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
    // CVE-2023-44487: h2 counts only resets of streams still waiting to be accepted, and `H2Read` has
    // every stream accepted before its reset is read, so the conn keeps its own count. An answered
    // request takes one off (`State::handed`), so a long-lived conn that cancels now and then never
    // reaches the budget.
    fn peer_reset(&mut self, wire: u32) {
        if self
            .streams
            .get(&u64::from(wire))
            .is_some_and(|s| !s.quiet && !s.wire.handed)
        {
            self.unanswered_resets = self.unanswered_resets.saturating_add(1);
        }
    }

    pub(crate) fn reset_too_often(&self) -> bool {
        self.unanswered_resets > RESET_BUDGET
    }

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

/// Read frame headers and the fixed-size fields that affect send credit and admission.
/// Keep partial settings across calls and apply them only at the frame boundary.
#[derive(Default)]
pub(crate) struct Frames {
    head: [u8; 9],
    have: usize,
    left: usize,
    field: [u8; 6],
    used: usize,
    initial: Option<u32>,
    concurrent: Option<u32>,
}

impl Frames {
    /// On a server stop at each completed request header block, so the reader can yield to
    /// Accept, and at the reset that spends the budget. Return the length through that frame.
    pub(crate) fn feed(
        &mut self,
        mut bytes: &[u8],
        state: &mut State,
        client: bool,
    ) -> Option<usize> {
        let len = bytes.len();
        while !bytes.is_empty() {
            if self.have < self.head.len() {
                let n = (self.head.len() - self.have).min(bytes.len());
                self.head[self.have..self.have + n].copy_from_slice(&bytes[..n]);
                self.have += n;
                bytes = &bytes[n..];
                if self.have < self.head.len() {
                    return None;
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
                return None;
            }
            let [_, _, _, _, _, a, b, c, d] = self.head;
            let stream = u32::from_be_bytes([a, b, c, d]) & 0x7fff_ffff;
            match kind {
                SETTINGS if stream == 0 && self.used == 0 && self.head[4] & 1 == 0 => {
                    if client {
                        // Omission in the first SETTINGS means unlimited. Later
                        // omissions and acknowledgements leave the limit alone.
                        state.opens.limit = Some(
                            self.concurrent
                                .map(|n| n as usize)
                                .or(state.opens.limit)
                                .unwrap_or(usize::MAX),
                        );
                        state.wake_open();
                    }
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
                GOAWAY if client => {
                    state.no_new = true;
                    state.wake_open();
                }
                _ => {}
            }
            self.have = 0;
            self.used = 0;
            self.initial = None;
            self.concurrent = None;
            if !client && kind == RST_STREAM {
                state.peer_reset(stream);
                if state.reset_too_often() {
                    return Some(len - bytes.len());
                }
            }
            if !client
                && matches!(kind, HEADERS | CONTINUATION)
                && self.head[4] & END_HEADERS != 0
                && u64::from(stream) > state.highest
            {
                state.request_wire = stream;
                return Some(len - bytes.len());
            }
        }
        None
    }

    fn settings(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let n = (self.field.len() - self.used).min(bytes.len());
            self.field[self.used..self.used + n].copy_from_slice(&bytes[..n]);
            self.used += n;
            bytes = &bytes[n..];
            if self.used == self.field.len() {
                let [hi, lo, a, b, c, d] = self.field;
                let value = u32::from_be_bytes([a, b, c, d]);
                match u16::from_be_bytes([hi, lo]) {
                    INITIAL_WINDOW_SIZE => self.initial = Some(value),
                    MAX_CONCURRENT_STREAMS => self.concurrent = Some(value),
                    _ => {}
                }
                self.used = 0;
            }
        }
    }
}
