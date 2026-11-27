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

use busbar_plugin_abi::fail::{refused::R_UNSUPPORTED, Fail};
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{tag as generic, Out, Writer};
use busbar_plugin_abi::transport::ConnInfo;
use busbar_plugin_abi::types::{Bytes, Slice};
use busbar_plugin_abi::{transport, Transport};

use crate::client::ClientSession;
use crate::hub::put_taken;
use crate::server::ServerSession;
use crate::settings::Settings;

pub use target::{encode_target, REFUSED as TARGET_REFUSED};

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

impl Transport for Http {
    type Session = Session;

    fn begin(&self, h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<Session, Fail> {
        let now = h.mono_ns();
        let alpn = conn.alpn.get();
        let tls = !alpn.is_empty() || !conn.sni.get().is_empty();
        match conn.role {
            transport::ROLE_SERVER => {
                ServerSession::begin(alpn, tls, now, out).map(Session::Server)
            }
            transport::ROLE_CLIENT => {
                ClientSession::begin(alpn, tls, self.settings, now, out).map(Session::Client)
            }
            _ => Err(Fail::refused_because(
                R_UNSUPPORTED,
                "this transport frames streams; it serves no datagram session",
            )),
        }
    }

    /// Row 18: the answer's one TAKEN, stated here and nowhere else, first (all of `bytes`: hyper reads every byte).
    fn ingest(
        &self,
        h: &Host,
        s: &mut Session,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        put_taken(out, bytes.get().len())?;
        let now = h.mono_ns();
        match s {
            Session::Server(s) => s.ingest(now, bytes.get(), out),
            Session::Client(s) => s.ingest(now, bytes.get(), out),
        }
    }

    /// `pieces` is a set (HEAD, BODY, TRAILERS, END together in that order; RESET, REFUSE, CONSUMED or
    /// CLOSE alone); `blobs` holds one entry per piece present that carries bytes, in that order.
    fn emit(
        &self,
        h: &Host,
        s: &mut Session,
        stream: u64,
        pieces: u32,
        arg: u32,
        credit: u64,
        parts: Slice<'_, Bytes<'_>>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let now = h.mono_ns();
        let blobs = parts.get();
        // At most three pieces of a set carry bytes (HEAD, BODY, TRAILERS; END's entry is empty and is
        // not read): borrowed, on the stack.
        let mut lent: [&[u8]; 3] = [&[]; 3];
        let n = blobs.len().min(lent.len());
        for (slot, blob) in lent.iter_mut().zip(blobs) {
            *slot = blob.get();
        }
        match s {
            Session::Server(s) => s.emit(now, stream, pieces, (arg, credit), &lent[..n], out),
            Session::Client(s) => s.emit(now, stream, pieces, (arg, credit), &lent[..n], out),
        }
    }

    /// Row 18: a timer has no input: the answer's one TAKEN is 0, stated here, first.
    fn timer(&self, h: &Host, s: &mut Session, out: &mut Out<'_>) -> Result<(), Fail> {
        put_taken(out, 0)?;
        let now = h.mono_ns();
        match s {
            Session::Server(s) => s.timer(now, out),
            Session::Client(s) => s.timer(now, out),
        }
    }

    /// ROLE_SERVER: what core's listener advertises. ROLE_CLIENT: what core's TLS dial offers, then the framer's
    /// one default head line (core adds it to a head that lacks it, before auth `outbound` signs).
    fn offer(&self, _h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
        match role {
            transport::ROLE_SERVER => {
                for id in settings::offer_for(false, false) {
                    out.put_text(transport::tag::ALPN, id)?;
                }
                Ok(())
            }
            transport::ROLE_CLIENT => {
                for id in
                    settings::offer_for(self.settings.prior_knowledge, self.settings.http1_only)
                {
                    out.put_text(transport::tag::ALPN, id)?;
                }
                out.put_pair(generic::PAIR, "accept", b"*/*")?;
                Ok(())
            }
            _ => Err(Fail::unsupported()),
        }
    }
}

impl Open for Http {
    /// Reads the settings. No Need, no data of its own.
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let settings = config.with(settings::load)?;
        Ok(Http { settings })
    }

    /// DRY_RUN: the same parse `open` does. This plugin names no endpoint (core states a transport's client
    /// endpoints from its own config, TRANSPORT-SECURITY-POLICY §5).
    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        settings::load(config).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(
            transport::M_BEGIN
                | transport::M_INGEST
                | transport::M_EMIT
                | transport::M_TIMER
                | transport::M_OFFER,
        );
        // Both roles. A transport that states FB_CLIENT takes sealed head records and covers every slot.
        d.facts(transport::FB_SERVER | transport::FB_CLIENT);
        // The initial stream-listener slots core binds this transport to (D_LISTENER_SLOT, one item per slot).
        d.item_text(transport::tag::D_LISTENER_SLOT, "listen");
        d.item_text(transport::tag::D_LISTENER_SLOT, "admin_listen");
        // The idle notice (`emit(0, E_IDLE)`): an HTTP/1.1 server session between messages lets go of
        // hyper's connection and its buffers, and makes it again when bytes next arrive.
        d.item(transport::tag::D_IDLE, &[]);
        // The URL schemes this transport dials and serves, with their default ports (D_SCHEME).
        for (scheme, port, flags) in SCHEMES {
            let mut head = [0u8; 8];
            head[..4].copy_from_slice(&port.to_le_bytes());
            head[4..].copy_from_slice(&flags.to_le_bytes());
            d.item_parts(transport::tag::D_SCHEME, &[&head, scheme.as_bytes()]);
        }
        d.schema(SETTINGS_SCHEMA);
    }
}

busbar_plugin_abi::plugin!(Transport, Http, former_names: "http");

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
#[path = "tests/request_cost_tests.rs"]
mod request_cost_tests;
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
pub const SCHEMES: [(&str, u32, u32); 2] = [("http", 80, 0), ("https", 443, transport::SCH_TLS)];
