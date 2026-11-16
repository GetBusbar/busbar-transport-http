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
//! * UPGRADE is answered only to a 101 head on a stream whose request asked to upgrade (§12.27); this plugin
//!   writes nothing for the 101 and hands over the bytes it read after the request's head.
//! * STREAM_FULL and STREAM_WRITABLE bound a stream's outbound queue (§8.7, round 16).
//!
//! The plugin has no data and no older settings shape, so `open`'s migration (IF §7.2) is one marker read that
//! always finds the current shape ([`settings`]).

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

mod client;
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
use busbar_plugin_abi::types::Bytes;
use busbar_plugin_abi::{transport, Transport};

use crate::client::ClientSession;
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
            transport::ROLE_SERVER => ServerSession::begin(tls, now, out).map(Session::Server),
            transport::ROLE_CLIENT => {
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
        h: &Host,
        s: &mut Session,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let now = h.mono_ns();
        match s {
            Session::Server(s) => s.ingest(now, bytes.get(), out),
            Session::Client(s) => s.ingest(now, bytes.get(), out),
        }
    }

    fn emit(
        &self,
        h: &Host,
        s: &mut Session,
        stream: u64,
        piece: u32,
        arg: u32,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let now = h.mono_ns();
        match s {
            Session::Server(s) => s.emit(now, stream, piece, arg, bytes.get(), out),
            Session::Client(s) => s.emit(now, stream, piece, arg, bytes.get(), out),
        }
    }

    fn timer(&self, h: &Host, s: &mut Session, out: &mut Out<'_>) -> Result<(), Fail> {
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
        d.facts(transport::FB_SERVER | transport::FB_CLIENT);
        d.schema(SETTINGS_SCHEMA);
    }
}

busbar_plugin_abi::plugin!(Transport, Http, former_names: "http");

#[cfg(test)]
#[path = "tests/settings_tests.rs"]
mod settings_tests;
#[cfg(test)]
#[path = "tests/target_tests.rs"]
mod target_tests;
#[cfg(test)]
#[path = "tests/wire_tests.rs"]
mod wire_tests;
