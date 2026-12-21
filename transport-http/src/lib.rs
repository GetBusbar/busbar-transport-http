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
    piece, scheme, Conn, Declare, Emit, HeadBuf, HeadWrite, Methods, Role, Sides, Sink, Transport,
    Wire,
};
use busbar_plugin_sdk::typed::{Ctx, Full, Plugin};

use crate::client::ClientSession;
use crate::hub::put_taken;
use crate::server::ServerSession;
use crate::settings::Settings;

pub use target::{encode_target, REFUSED as TARGET_REFUSED};

// 1024-byte (8-byte aligned) padding for probing remaining sink capacity via `HeadWrite::text`.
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

pub(crate) trait Put: Sink + RecordPut<Full = Full> {
    // Probes whether `need` bytes fit plus a 16-byte trailing WAKE_AT/CLOSE; `trailers_with`
    // accounts for the 16-byte reserve and rolls back cleanly on `Err(Full)`.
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
}
impl<T: Sink + RecordPut<Full = Full>> Put for T {}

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
                    s.wall(cx.services().now_s());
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
