// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! HTTP/1.1 and HTTP/2 stream framing transport plugin driving hyper over `MemIo`.
//! Core owns sockets, TLS, ALPN, routing, auth, and refusal policy; this crate frames streams only.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

mod client;
mod dial;
mod fast;
mod h1;
mod hub;
mod server;
pub mod settings;
mod target;
mod wire;

use busbar_plugin_sdk::fail::{
    refused::{R_INVALID, R_UNSUPPORTED},
    Fail,
};
use busbar_plugin_sdk::host::HostExt;
use busbar_plugin_sdk::memio::records::RecordPut;
use busbar_plugin_sdk::typed::transport::{
    piece, scheme, Backlog, Conn, Declare, Emit, HeadBuf, HeadWrite, Methods, Role, Sides, Sink,
    Transport, Wire,
};
use busbar_plugin_sdk::typed::{Ctx, Full, Plugin};

use crate::client::ClientSession;
use crate::hub::put_taken;
use crate::server::ServerSession;
use crate::settings::Settings;

pub use target::{encode_target, REFUSED as TARGET_REFUSED};

// Trailing control record size (`WAKE_AT` or `CLOSE`: 8-byte header + 8-byte body).
pub(crate) const CONTROL_RESERVE: usize = 16;
// `WIRE_SEALED` record size (8-byte header + 24-byte `WireSealed`).
pub(crate) const WIRE_SEALED_SIZE: usize = 32;
// `WIRE_END` record size (8-byte header + 16-byte `WireEnd`).
pub(crate) const WIRE_END_SIZE: usize = 24;
// SDK `Reply` / `Backlog` hard capacity (`16 MiB`).
pub(crate) const REPLY_CAP: usize = 16 * 1024 * 1024;

// Checked 8-byte aligned byte count for a record or record sequence.
#[inline]
pub(crate) const fn aligned_size(need: usize) -> Option<usize> {
    match need.checked_add(7) {
        Some(n) => Some(n & !7),
        None => None,
    }
}

// Checked aligned record size for one `WIRE_PART` carrying `body_len` bytes.
#[inline]
pub(crate) const fn wire_part_size(body_len: usize) -> Option<usize> {
    match 16usize.checked_add(body_len) {
        Some(len) => HeadBuf::room(len),
        None => None,
    }
}

// Checked aligned size plus the 16-byte trailing `WAKE_AT`/`CLOSE` control reserve.
#[inline]
pub(crate) const fn checked_before_control(need: usize) -> Option<usize> {
    match aligned_size(need) {
        Some(aligned) => aligned.checked_add(CONTROL_RESERVE),
        None => None,
    }
}

// 1024-byte (8-byte aligned) padding for fallback probing on opaque host `Wire` sinks until the
// SDK exposes `Sink::has_room` directly.
const PROBE_PAD: &str = concat!(
    "................................................................",
    "................................................................",
    "................................................................",
    "................................................................",
    "................................................................",
    "................................................................",
    "................................................................",
    "................................................................",
    "................................................................",
    "................................................................",
    "................................................................",
    "................................................................",
    "................................................................",
    "................................................................",
    "................................................................",
    "................................................................",
);

fn probe_has_room(sink: &mut impl Sink, need: usize) -> bool {
    if need == 0 {
        return true;
    }
    let Some(aligned) = aligned_size(need) else {
        return false;
    };
    let mut rem = aligned.saturating_sub(CONTROL_RESERVE);
    let mut fits = false;
    let _ = sink.trailers_with(0, |probe| {
        while rem > 0 {
            let take = (rem - 8).min(PROBE_PAD.len());
            probe.text(&PROBE_PAD[..take])?;
            rem -= 8 + take;
        }
        fits = true;
        Err(Full)
    });
    fits
}

pub(crate) trait Put: Sink + RecordPut<Full = Full> {
    // Returns whether `need` bytes fit in the sink without mutating committed records.
    fn has_room(&mut self, need: usize) -> bool;

    // Checks whether aligned `need` bytes fit plus the 16-byte trailing `WAKE_AT`/`CLOSE` reserve.
    #[inline]
    fn fits_before_control(&mut self, need: usize) -> bool {
        checked_before_control(need).is_some_and(|total| self.has_room(total))
    }
}

impl Put for Wire<'_, '_> {
    #[inline]
    fn has_room(&mut self, need: usize) -> bool {
        probe_has_room(self, need)
    }
}

impl Put for Backlog {
    #[inline]
    fn has_room(&mut self, need: usize) -> bool {
        REPLY_CAP.saturating_sub(self.len()) >= need
    }
}

// Reserves room for a trailing control record while MemIo flushes wire parts and end marks.
struct WireOutput<'a, W> {
    out: &'a mut W,
    reserve: bool,
    wrote: bool,
}

impl<'a, W> WireOutput<'a, W> {
    fn new(out: &'a mut W) -> Self {
        Self {
            out,
            reserve: true,
            wrote: false,
        }
    }

    // Fail if a retry with a fresh output buffer still cannot fit a single wire record + control.
    fn check_retry(&self, pending: &mut bool, blocked: bool, fresh_room: bool) -> Result<(), Fail> {
        let retry = std::mem::replace(pending, blocked);
        if retry && blocked && fresh_room && !self.wrote {
            return Err(Fail::failed_because(
                busbar_plugin_sdk::fail::failed::F_LIMIT,
                "the answer cannot fit the first deferred wire record and control",
            ));
        }
        Ok(())
    }
}

impl<W: Put> RecordPut for WireOutput<'_, W> {
    type Full = Full;

    fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
        if self.reserve {
            let need = parts
                .iter()
                .try_fold(0usize, |acc, part| acc.checked_add(part.len()))
                .and_then(HeadBuf::room);
            if !need.is_some_and(|bytes| self.out.fits_before_control(bytes)) {
                return Err(Full);
            }
        }
        self.out.put_parts(tag, parts)?;
        self.wrote = true;
        Ok(())
    }
}

pub(crate) fn invalid(text: &'static str) -> Fail {
    Fail::refused_because(R_INVALID, text)
}

const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// Opened HTTP transport plugin instance.
#[derive(Debug)]
pub struct Http {
    settings: Settings,
}

/// Active server or client HTTP connection session.
pub enum Session {
    /// Accepted inbound connection (`ROLE_SERVER`).
    Server(ServerSession),
    /// Dialled outbound connection (`ROLE_CLIENT`).
    Client(ClientSession),
}

impl Plugin for Http {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        Ok(Http {
            settings: settings::load(settings)?,
        })
    }
}

const WALL_CACHE_NS: u64 = 100_000_000;

thread_local! {
    static WALL_CACHE: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}

#[inline]
fn cached_wall_s_with(now_ns: u64, fetch: impl FnOnce() -> u64) -> u64 {
    if now_ns == 0 {
        return fetch();
    }
    WALL_CACHE.with(|cell| {
        let (last_mono, last_wall) = cell.get();
        if last_mono != 0 && now_ns >= last_mono && now_ns - last_mono < WALL_CACHE_NS {
            return last_wall;
        }
        let wall = fetch();
        cell.set((now_ns, wall));
        wall
    })
}

#[inline]
fn cached_wall_s(cx: Ctx<'_>, now_ns: u64) -> u64 {
    cached_wall_s_with(now_ns, || cx.services().now_s())
}

#[cfg(test)]
#[test]
fn cached_wall_s_reuses_within_100ms_and_refreshes_on_expiry_zero_or_rollback() {
    let calls = std::cell::Cell::new(0u64);
    let next = || {
        let n = calls.get() + 1;
        calls.set(n);
        1_700_000_000 + n
    };
    WALL_CACHE.with(|c| c.set((0, 0)));
    assert_eq!(cached_wall_s_with(0, next), 1_700_000_001);
    assert_eq!(cached_wall_s_with(1_000_000_000, next), 1_700_000_002);
    assert_eq!(cached_wall_s_with(1_050_000_000, next), 1_700_000_002);
    assert_eq!(calls.get(), 2);
    assert_eq!(cached_wall_s_with(1_100_000_000, next), 1_700_000_003);
    assert_eq!(cached_wall_s_with(500_000_000, next), 1_700_000_004);
    assert_eq!(calls.get(), 4);
}

impl Transport for Http {
    type Session = Session;

    fn declare(d: &mut Declare<'_, '_>) {
        d.methods(
            Methods::BEGIN | Methods::INGEST | Methods::EMIT | Methods::TIMER | Methods::OFFER,
        );
        d.sides(Sides::SERVER | Sides::CLIENT);
        d.listener_slot("listen");
        d.listener_slot("admin_listen");
        d.idle();
        for (name, port, flags) in SCHEMES {
            d.scheme(name, port, flags);
        }
        d.schema(SETTINGS_SCHEMA);
    }

    fn begin(&self, cx: Ctx<'_>, conn: &Conn<'_>, out: &mut Wire<'_, '_>) -> Result<Session, Fail> {
        let now = cx.services().mono_ns();
        let alpn = conn.alpn();
        let tls = carried_by_tls(alpn, conn.sni(), conn.tls_peer_cert());
        match conn.role() {
            Role::Server => ServerSession::begin(alpn, tls, now, out).map(Session::Server),
            Role::Client => {
                ClientSession::begin(alpn, tls, self.settings, now, out).map(Session::Client)
            }
            _ => Err(Fail::refused_because(
                R_UNSUPPORTED,
                "this transport frames streams; it serves no datagram session",
            )),
        }
    }

    fn ingest(
        &self,
        cx: Ctx<'_>,
        s: &mut Session,
        rx: &[u8],
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        // TAKEN must be the first record in every ingest answer; hyper consumes all of `rx`.
        put_taken(out, rx.len())?;
        let now = cx.services().mono_ns();
        match s {
            Session::Server(s) => s.ingest(now, rx, out),
            Session::Client(s) => s.ingest(now, rx, out),
        }
    }

    fn emit(
        &self,
        cx: Ctx<'_>,
        s: &mut Session,
        e: &Emit<'_>,
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        let now = cx.services().mono_ns();
        // At most HEAD, BODY, and TRAILERS carry bytes; END has an empty payload.
        let (lent, n) = e.lend::<3>();
        let args = (e.arg, e.credit);
        match s {
            Session::Server(s) => {
                if e.pieces & (piece::HEAD | piece::END | piece::REFUSE) != 0 {
                    s.wall(cached_wall_s(cx, now));
                }
                s.emit(now, e.stream, e.pieces, args, &lent[..n], out)
            }
            Session::Client(s) => s.emit(now, e.stream, e.pieces, args, &lent[..n], out),
        }
    }

    fn timer(&self, cx: Ctx<'_>, s: &mut Session, out: &mut Wire<'_, '_>) -> Result<(), Fail> {
        put_taken(out, 0)?;
        let now = cx.services().mono_ns();
        match s {
            Session::Server(s) => s.timer(now, out),
            Session::Client(s) => s.timer(now, out),
        }
    }

    fn offer(&self, _cx: Ctx<'_>, role: Role, out: &mut Wire<'_, '_>) -> Result<(), Fail> {
        match role {
            Role::Server => {
                for id in settings::offer_for(false, false) {
                    out.alpn(id)?;
                }
                Ok(())
            }
            Role::Client => {
                for id in
                    settings::offer_for(self.settings.prior_knowledge, self.settings.http1_only)
                {
                    out.alpn(id)?;
                }
                out.line("accept", b"*/*")?;
                Ok(())
            }
            _ => Err(Fail::unsupported()),
        }
    }
}

busbar_plugin_sdk::typed_plugin!(Transport, Http, former_names: "http");

// SDK `Conn` has no explicit TLS flag; infer TLS from handshake-populated fields
// (IP-literal TLS with no ALPN and no peer cert still appears as cleartext).
fn carried_by_tls(alpn: &str, sni: &str, peer_cert: &[u8]) -> bool {
    !alpn.is_empty() || !sni.is_empty() || !peer_cert.is_empty()
}

#[cfg(test)]
#[path = "tests/common.rs"]
mod common;
#[cfg(test)]
#[path = "tests/dial_fast_path_tests.rs"]
mod dial_fast_path_tests;
#[cfg(test)]
#[path = "tests/fast_path_tests.rs"]
mod fast_path_tests;
#[cfg(test)]
#[path = "tests/output_model_tests.rs"]
mod output_model_tests;
#[cfg(test)]
#[path = "tests/rc1_promises.rs"]
mod rc1_promises;
#[cfg(test)]
#[path = "tests/sdk_timer_tests.rs"]
mod sdk_timer_tests;
#[cfg(test)]
#[path = "tests/session_tests.rs"]
mod session_tests;
#[cfg(test)]
#[path = "tests/settings_tests.rs"]
mod settings_tests;
#[cfg(test)]
#[path = "tests/target_tests.rs"]
mod target_tests;
#[cfg(test)]
#[path = "tests/wire_tests.rs"]
mod wire_tests;

/// Declared URL schemes `(name, default_port, scheme_flags)`.
pub const SCHEMES: [(&str, u32, u32); 2] = [("http", 80, 0), ("https", 443, scheme::TLS)];
