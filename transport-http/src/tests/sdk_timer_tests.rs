// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The same sessions at a stated time past thirty seconds, as an engine that has been up that long states it.

use busbar_plugin_abi::records::{tag as generic, Records, Reply, U32Rec, Writer};
use busbar_plugin_abi::transport::{tag, E_HEAD, SH_END_STREAM};

use crate::client::ClientSession;
use crate::server::ServerSession;
use crate::settings::Settings;

const MINUTE: u64 = 60_000_000_000;
const GET: &[u8] = b"GET /x/entries HTTP/1.1\r\nhost: peer.test\r\n\r\n";

fn tags(reply: &Reply) -> Vec<u16> {
    Records::new(reply.as_bytes())
        .map(|rec| match rec {
            Ok(rec) => rec.tag,
            Err(_) => panic!("an answer is not well-formed records"),
        })
        .collect()
}

fn heads(reply: &Reply) -> usize {
    tags(reply)
        .iter()
        .filter(|t| **t == tag::STREAM_HEAD)
        .count()
}

/// A kept-alive HTTP/1.1 conn accepted a minute after the process's first clock reading serves a second request.
#[test]
fn a_kept_alive_conn_serves_a_second_request_a_minute_in() {
    let mut out = Reply::new();
    let mut s = ServerSession::begin("", false, MINUTE, &mut out).expect("begin");
    let mut out = Reply::new();
    s.ingest(MINUTE + 1_000, GET, &mut out).expect("ingest");
    assert_eq!(heads(&out), 1);
    let mut head = Reply::new();
    head.put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .expect("status");
    let mut out = Reply::new();
    s.emit(
        MINUTE + 2_000,
        1,
        E_HEAD,
        SH_END_STREAM,
        0,
        &[head.as_bytes()],
        &mut out,
    )
    .expect("emit");
    let mut out = Reply::new();
    s.ingest(MINUTE + 3_000, GET, &mut out).expect("ingest");
    assert_eq!(
        heads(&out),
        1,
        "the second request on a kept-alive conn was not served: {:?}",
        tags(&out)
    );
}

/// A request head that arrives in two reads a minute in is served.
#[test]
fn a_head_split_across_two_reads_is_served_a_minute_in() {
    let mut out = Reply::new();
    let mut s = ServerSession::begin("", false, MINUTE, &mut out).expect("begin");
    let (a, b) = GET.split_at(20);
    let mut out = Reply::new();
    s.ingest(MINUTE + 1_000, a, &mut out).expect("ingest");
    let mut out = Reply::new();
    s.ingest(MINUTE + 2_000, b, &mut out).expect("ingest");
    assert_eq!(
        heads(&out),
        1,
        "a head split across two reads was not served: {:?}",
        tags(&out)
    );
}

/// An HTTP/2 dial a minute in keeps its exchange: no keep-alive timeout before any time has passed.
#[test]
fn an_h2_exchange_is_not_reset_by_keep_alive_a_minute_in() {
    let mut out = Reply::new();
    let mut s =
        ClientSession::begin("h2", true, Settings::default(), MINUTE, &mut out).expect("begin");
    let mut head = Reply::new();
    head.put_text(generic::H_METHOD, "GET").expect("fits");
    head.put_text(generic::H_PATH, "/").expect("fits");
    head.put_text(generic::H_AUTHORITY, "peer.test")
        .expect("fits");
    head.put_text(generic::H_SCHEME, "https").expect("fits");
    let mut out = Reply::new();
    s.emit(
        MINUTE + 1_000,
        0,
        E_HEAD,
        SH_END_STREAM,
        0,
        &[head.as_bytes()],
        &mut out,
    )
    .expect("emit");
    let mut seen = tags(&out);
    for step in 2..6u64 {
        let mut out = Reply::new();
        s.timer(MINUTE + step * 1_000, &mut out).expect("timer");
        seen.extend(tags(&out));
    }
    assert!(
        !seen.contains(&tag::STREAM_RESET),
        "the exchange was reset a few microseconds after it opened: {seen:?}"
    );
}
