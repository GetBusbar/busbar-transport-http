// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `http` transport: HTTP/1.1 and HTTP/2 framing on the MIN-3 interface (ABI-MIN3-INTERFACE §8.7). A
//! `kind: transport` plugin is a framer: core owns listeners, sockets, TLS, ALPN, accept and dial, the route and
//! auth of every request, and the refusal decisions. This plugin turns the bytes of an accepted conn into
//! streams (`ROLE_SERVER`) and the streams of a dialled conn into bytes (`ROLE_CLIENT`), driving hyper's server
//! and client over the SDK's in-plugin `MemIo`.
//!
//! * `offer` states the ALPN ids per side (h2 and http/1.1 on a listener; h2 only, http/1.1 only or both on a
//!   dial, from the two `advanced.*` settings) and, on a dial, the one default head line `accept: */*`.
//! * `emit(E_REFUSE)` answers a status response with core's text as its body (a head already sent: an abort).
//! * `emit(E_CLOSE)` is hyper's graceful shutdown: an h2 GOAWAY, nothing on HTTP/1.1.
//! * `emit(E_IDLE)` (stated by D_IDLE): an HTTP/1.1 server session between messages lets go of hyper's
//!   connection, wiped, and makes it again at the next byte; HTTP/2 keeps its connection; a dial refuses it.
//! * UPGRADE is answered only to a 101 head on a stream whose request asked to upgrade (§12.27); this plugin
//!   writes nothing for the 101 and hands over the bytes it read after the request's head.
//! * STREAM_FULL and STREAM_WRITABLE bound a stream's outbound queue (§8.7, round 16).
//! * One output model (transport 2.0): every byte either role writes is a WIRE_PART naming the stream it
//!   belongs to (0: the conn's own control) and its class (control: heads, framing, connection frames;
//!   payload: body bytes the engine gave), in the order hyper encoded it. A sealed header or query value is
//!   never in this image: its place leaves as WIRE_SEALED and the engine writes the bytes. Each stream's
//!   output ends with one WIRE_END (END_FLUSH, END_SHUTDOWN or END_FAILED), stated only after the engine's
//!   END piece. The engine makes no call about delivery; nothing is held or kept on its behalf.
//! * `begin` answers a SESSION record: an HTTP/2 conn states S_MULTIPLEX and its two windows and reopens a
//!   stream's window only by the engine's CONSUMED credit; an HTTP/1.1 conn states neither.
//! * A dial answers STREAM_BUSY when it cannot carry a request now, says NO_NEW_STREAMS when the far end is
//!   closing (GOAWAY, `connection: close`), and marks a reset RESET_NOT_PROCESSED when the far end itself
//!   guarantees it did not act on the stream.
//!
//! The plugin has no data and no older settings shape, so `open`'s migration (IF §7.2) is one marker read that
//! always finds the current shape ([`settings`]).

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
    scheme, Conn, Declare, Emit, HeadBuf, HeadOut, HeadWrite, Methods, Role, Sides, Sink,
    Transport, Wire,
};
use busbar_plugin_sdk::typed::{Ctx, Full, Plugin};

use crate::client::ClientSession;
use crate::hub::put_taken;
use crate::server::ServerSession;
use crate::settings::Settings;

pub use target::{encode_target, REFUSED as TARGET_REFUSED};

/// 1024-byte (8-byte aligned) ASCII padding used to probe remaining sink capacity via `HeadWrite::text`.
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

/// What a framing function needs of the answer it writes: the typed sink, and the SDK's memio record writer
/// (the labelled parts and end marks hyper's bytes leave as). `Wire`, `Backlog` and a plain record buffer all are.
pub(crate) trait Put: Sink + RecordPut<Full = Full> {
    /// Probe whether `need` bytes fit with room for a trailing WAKE_AT or CLOSE (both 16 bytes:
    /// 8-byte record header + 8-byte payload). The outer `trailers_with` record (header + `StreamFlow`)
    /// accounts for those 16 bytes and rolls back the entire probe cleanly on `Err(Full)`.
    fn fits_before_control(&mut self, need: usize) -> bool {
        let Some(mut rem) = need.checked_add(7).map(|n| n & !7) else {
            return false;
        };
        let mut fits = false;
        let _ = self.trailers_with(0, |probe| {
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

    /// Probe a streamed `STREAM_HEAD` written via `head_with` with room for a trailing WAKE_AT or CLOSE.
    /// Outer `trailers_with` accounts for the 16-byte control record; `status(0)` (16 bytes) + `text("")`
    /// (8 bytes) account for `STREAM_HEAD`'s 24-byte header + prefix.
    fn fits_head_with_before_control(
        &mut self,
        fill: impl FnOnce(&mut HeadOut<'_, '_>) -> Result<(), Full>,
    ) -> bool {
        let mut fits = false;
        let _ = self.trailers_with(0, |probe| {
            probe.status(0)?;
            probe.text("")?;
            fill(probe)?;
            fits = true;
            Err(Full)
        });
        fits
    }
}
impl<T: Sink + RecordPut<Full = Full>> Put for T {}

/// Keep a control slot free as MemIo flushes parts and end marks, including on the first write.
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

    /// A fresh wire record can wait for a new answer. If a retry has the entire
    /// answer available and still cannot write anything, another wake cannot help.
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

/// The refusal of input this plugin cannot read or carry (R_INVALID), with `text` as its reason.
pub(crate) fn invalid(text: &'static str) -> Fail {
    Fail::refused_because(R_INVALID, text)
}

/// The settings schema (D_SCHEMA): every shape `check` accepts.
const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// One opened instance: the settings every conn begun under it carries.
#[derive(Debug)]
pub struct Http {
    settings: Settings,
}

/// One conn: an accepted one served, or a dialled one carrying exchanges.
pub enum Session {
    /// `ROLE_SERVER`: core accepted the conn.
    Server(ServerSession),
    /// `ROLE_CLIENT`: core dialled the conn.
    Client(ClientSession),
}

impl Plugin for Http {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    /// Reads the settings. No Need, no data of its own. `check` (the default) is the same parse: this plugin
    /// names no endpoint (core states a transport's client endpoints from its own config,
    /// TRANSPORT-SECURITY-POLICY section 5).
    fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        Ok(Http {
            settings: settings::load(settings)?,
        })
    }
}

impl Transport for Http {
    type Session = Session;

    fn declare(d: &mut Declare<'_, '_>) {
        d.methods(
            Methods::BEGIN | Methods::INGEST | Methods::EMIT | Methods::TIMER | Methods::OFFER,
        );
        // Both roles. A transport that states the client side takes sealed head records and covers every slot.
        d.sides(Sides::SERVER | Sides::CLIENT);
        // The initial stream-listener slots core binds this transport to, one per slot.
        d.listener_slot("listen");
        d.listener_slot("admin_listen");
        // The idle notice (`emit(0, IDLE)`): an HTTP/1.1 server session between messages lets go of
        // hyper's connection and its buffers, and makes it again when bytes next arrive.
        d.idle();
        // The URL schemes this transport dials and serves, with their default ports.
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

    /// The answer's one TAKEN, stated here and nowhere else, first (all of `rx`: hyper reads every byte).
    fn ingest(
        &self,
        cx: Ctx<'_>,
        s: &mut Session,
        rx: &[u8],
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        put_taken(out, rx.len())?;
        let now = cx.services().mono_ns();
        match s {
            Session::Server(s) => {
                s.wall(cx.services().now_s());
                s.ingest(now, rx, out)
            }
            Session::Client(s) => s.ingest(now, rx, out),
        }
    }

    /// `pieces` is a set (HEAD, BODY, TRAILERS, END together in that order; RESET, REFUSE, CONSUMED or
    /// CLOSE alone); the parts hold one entry per piece present that carries bytes, in that order.
    fn emit(
        &self,
        cx: Ctx<'_>,
        s: &mut Session,
        e: &Emit<'_>,
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        let now = cx.services().mono_ns();
        // At most three pieces of a set carry bytes (HEAD, BODY, TRAILERS; END's entry is empty and is
        // not read): borrowed, on the stack.
        let (lent, n) = e.lend::<3>();
        let args = (e.arg, e.credit);
        match s {
            Session::Server(s) => {
                s.wall(cx.services().now_s());
                s.emit(now, e.stream, e.pieces, args, &lent[..n], out)
            }
            Session::Client(s) => s.emit(now, e.stream, e.pieces, args, &lent[..n], out),
        }
    }

    /// A timer has no input: the answer's one TAKEN is 0, stated here, first.
    fn timer(&self, cx: Ctx<'_>, s: &mut Session, out: &mut Wire<'_, '_>) -> Result<(), Fail> {
        put_taken(out, 0)?;
        let now = cx.services().mono_ns();
        match s {
            Session::Server(s) => {
                s.wall(cx.services().now_s());
                s.timer(now, out)
            }
            Session::Client(s) => s.timer(now, out),
        }
    }

    /// Server: what core's listener advertises. Client: what core's TLS dial offers, then the framer's one
    /// default head line (core adds it to a head that lacks it, before auth `outbound` signs).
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

/// Whether core's TLS carried the conn (its requests' scheme is https). The SDK's `Conn` states no TLS bit, so
/// this reads what only a TLS handshake fills: a negotiated ALPN id, the client's SNI or a peer certificate.
/// A TLS conn with none of the three (a client by IP literal, offering no ALPN and no certificate) still reads
/// as cleartext until the SDK passes core's own TLS bit.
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

/// The URL schemes this transport serves: the word, its default port and its SCH_* flags (D_SCHEME).
pub const SCHEMES: [(&str, u32, u32); 2] = [("http", 80, 0), ("https", 443, scheme::TLS)];
