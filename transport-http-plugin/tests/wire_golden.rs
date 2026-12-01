// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, offer per side, begin per role over HTTP/1.1 and HTTP/2, ingest of requests and
//! responses, emit of every piece set, refuse, reset, consumed credit, idle, close, timer, EOF, refused begins, a
//! refused open; dialled exchanges opened on stream 0 as core opens them, over the fast path and hyper's client, with
//! H_BODY_LEN, sealed values, trailers, the request ceiling, tight answers and backpressure) was recorded from the
//! image before its port to the typed interface, and the image must answer exactly it. A head that states no
//! `date` carries the wall clock of the second it ran in (hyper's own on its connections, the host's on the fast
//! path), which the recorder writes as a fixed placeholder; a `date` the steps state
//! (`golden::SUPPLIED_DATE`) passes through and is recorded as answered.

mod golden;

use busbar_plugin_sdk::records::{tag, Reply, U32Rec, U64Rec, Writer};
use busbar_plugin_sdk::transport::{self as tp, ConnInfo};
use busbar_plugin_sdk::types::{Bytes, Str};
use golden::{transport, Step};

const DATE: &[u8] = golden::SUPPLIED_DATE;

/// One second of the clock the steps hand in (`Step::At`).
const SECOND: u64 = 1_000_000_000;

/// A response head the steps hand the plugin, stating `golden::SUPPLIED_DATE`.
fn response(status: u32, lines: &[(&str, &[u8])]) -> Vec<u8> {
    status_head(status, lines, Some(DATE))
}

/// A response head that states no `date`: the plugin writes its own (the fast path the host's clock).
fn dateless(status: u32, lines: &[(&str, &[u8])]) -> Vec<u8> {
    status_head(status, lines, None)
}

fn status_head(status: u32, lines: &[(&str, &[u8])], date: Option<&[u8]>) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_pod(
        tag::H_STATUS,
        &U32Rec {
            value: status,
            _r: 0,
        },
    )
    .unwrap();
    for (name, value) in lines {
        r.put_pair(tag::PAIR, name, value).unwrap();
    }
    if let Some(date) = date {
        r.put_pair(tag::PAIR, "date", date).unwrap();
    }
    r.as_bytes().to_vec()
}

/// A request head core hands a dial (`emit(0, HEAD)`): method, target, authority, scheme, its lines.
fn request(method: &str, path: &str, lines: &[(&str, &[u8])]) -> Vec<u8> {
    dialled(method, path, lines, &[], None)
}

/// A request head as core writes it for a dial: method, target, authority, scheme; the sealed records
/// (`(tag, name, value length)`: H_SEALED_QUERY or H_SEALED_PAIR, the value never in the head); its lines; then
/// H_BODY_LEN when core holds the body's whole length.
fn dialled(
    method: &str,
    path: &str,
    lines: &[(&str, &[u8])],
    sealed: &[(u16, &str, u32)],
    body_len: Option<u64>,
) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, method).unwrap();
    r.put_text(tag::H_PATH, path).unwrap();
    r.put_text(tag::H_AUTHORITY, "up.test").unwrap();
    r.put_text(tag::H_SCHEME, "http").unwrap();
    for (rec, name, len) in sealed {
        // SealedPairRec (name length u32, value length u32), then the name.
        let name_len = u32::try_from(name.len()).unwrap();
        r.put_parts(
            *rec,
            &[&name_len.to_le_bytes(), &len.to_le_bytes(), name.as_bytes()],
        )
        .unwrap();
    }
    for (name, value) in lines {
        r.put_pair(tag::PAIR, name, value).unwrap();
    }
    if let Some(value) = body_len {
        r.put_pod(tag::H_BODY_LEN, &U64Rec { value }).unwrap();
    }
    r.as_bytes().to_vec()
}

fn trailers() -> Vec<u8> {
    let mut r = Reply::new();
    r.put_pair(tag::PAIR, "x-sum", b"1").unwrap();
    r.as_bytes().to_vec()
}

fn conn<'a>(role: u32, alpn: &'a str) -> ConnInfo<'a> {
    ConnInfo {
        role,
        flags: 0,
        alpn: Str::new(alpn),
        sni: Str::EMPTY,
        peer: Str::new("192.0.2.9:50000"),
        local: Str::new("192.0.2.1:8080"),
        tls_peer_cert: Bytes::EMPTY,
        leftover: Bytes::EMPTY,
        head: Bytes::EMPTY,
        local_fingerprint: Str::EMPTY,
        mono_ns: 1_000_000_000,
    }
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let n = payload.len() as u32;
    let mut f = vec![(n >> 16) as u8, (n >> 8) as u8, n as u8, kind, flags];
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// HPACK for GET http://svc.test<path> (indexed method, scheme, path `/`; authority literal).
fn h2_get() -> Vec<u8> {
    let mut block = vec![0x82, 0x86, 0x84, 0x01, 0x08];
    block.extend_from_slice(b"svc.test");
    frame(1, 0x5, 1, &block)
}

fn h2_get3() -> Vec<u8> {
    let mut block = vec![0x82, 0x86, 0x84, 0x01, 0x08];
    block.extend_from_slice(b"svc.test");
    frame(1, 0x5, 3, &block)
}

fn h2_post5() -> Vec<u8> {
    let mut block = vec![0x83, 0x86, 0x84, 0x01, 0x08];
    block.extend_from_slice(b"svc.test");
    let mut f = frame(1, 0x4, 5, &block);
    f.extend(frame(0, 0x1, 5, b"body"));
    f
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let plugin = &busbar_transport_http::PLUGIN;
    let head200 = response(200, &[("content-length", b"2"), ("x-a", b"1")]);
    let head200_chunked = response(200, &[("x-b", b"2")]);
    let head204 = response(204, &[]);
    let head404 = response(404, &[("content-length", b"0")]);
    let h1_get: &[u8] =
        b"GET /x/entries HTTP/1.1\r\nhost: svc.test\r\nauthorization: Bearer k\r\n\r\n";
    let h1_post_head: &[u8] =
        b"POST /echo HTTP/1.1\r\nhost: svc.test\r\ncontent-length: 5\r\n\r\nhe";
    let h1_chunked: &[u8] = b"POST /c HTTP/1.1\r\nhost: svc.test\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nx-t: 1\r\n\r\n";
    let h1_head_req: &[u8] = b"HEAD /h HTTP/1.1\r\nhost: svc.test\r\n\r\n";
    let h1_close: &[u8] = b"GET /bye HTTP/1.1\r\nhost: svc.test\r\nconnection: close\r\n\r\n";
    let h1_upgrade: &[u8] =
        b"GET /ws HTTP/1.1\r\nhost: svc.test\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\r\n";
    let h1_bad: &[u8] = b"\x16\x03\x01garbage\r\n\r\n";
    let h1_upgrade_leftover = [h1_upgrade, b"\x81\x02hi"].concat();
    let fast200 = dateless(200, &[("content-length", b"2"), ("x-a", b"1")]);
    let client_head = request("GET", "/feed", &[("x-req", b"1")]);
    // H_BODY_LEN: the length line is the plugin's (HTTP/1.1 `content-length`).
    let client_post = dialled("POST", "/up", &[], &[], Some(3));
    let client_chunk = request("POST", "/chunked", &[]);
    // A sealed query value and a sealed header: their places leave as WIRE_SEALED.
    let client_sealed = dialled(
        "GET",
        "/feed?a=1",
        &[("x-req", b"2")],
        &[
            (tag::H_SEALED_QUERY, "key", 5),
            (tag::H_SEALED_PAIR, "x-api-key", 7),
        ],
        None,
    );
    // HTTP/2: a sealed header alone. 1.6.0 refuses a sealed query value on an HTTP/2 dial (R_UNSUPPORTED;
    // the unit test `an_h2_dial_refuses_a_sealed_query_value_and_writes_nothing_of_it`).
    let client_sealed_h2 = dialled(
        "GET",
        "/feed?a=1",
        &[("x-req", b"2")],
        &[(tag::H_SEALED_PAIR, "x-api-key", 7)],
        None,
    );
    // A line that changes how hyper keeps the conn: hyper's client takes it, and what the fast path owes.
    let client_keep = request("GET", "/kept", &[("connection", b"keep-alive")]);
    // A body at the queue's high-water mark (hub::HIGH_WATER, 256 KiB): STREAM_FULL, then STREAM_WRITABLE.
    let big = vec![b'z'; 256 * 1024];
    let client_big = dialled("POST", "/big", &[], &[], Some(256 * 1024));
    let trl = trailers();
    let settings = [PREFACE, &frame(4, 0, 0, &[]), &h2_get()].concat();
    let both = [PREFACE, &frame(4, 0, 0, &[])].concat();
    let h1_ok: &[u8] =
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\nok";
    let h1_trailed: &[u8] = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntrailer: x-t\r\n\r\n3\r\nabc\r\n0\r\nx-t: 1\r\n\r\n";
    // HTTP/2 answers, by the h2 stream each dialled exchange went out on (1, 3, 5, 7).
    let h2_resp = frame(1, 0x5, 1, &[0x88]);
    let mut trailer_block = vec![0x00, 5];
    trailer_block.extend_from_slice(b"x-sum");
    trailer_block.extend_from_slice(&[1, b'1']);
    let h2_resp_trailed = [
        frame(1, 0x4, 3, &[0x88]),
        frame(0, 0, 3, b"ok"),
        frame(1, 0x5, 3, &trailer_block),
    ]
    .concat();
    let h2_resp5 = frame(1, 0x5, 5, &[0x88]);
    let goaway = frame(7, 0, 0, &[0, 0, 0, 7, 0, 0, 0, 0]);
    let h2_server_settings = frame(4, 0, 0, &[]);

    // In parts, each within what a stack array may hold (clippy::large_stack_arrays), then one run on the heap.
    let part1 = [
        Step::Offer(tp::ROLE_SERVER),
        Step::Offer(tp::ROLE_CLIENT),
        Step::Offer(9),
        // HTTP/1.1 server: a bodiless request, answered whole.
        Step::Begin(conn(tp::ROLE_SERVER, "")),
        Step::Ingest(h1_get),
        Step::Emit {
            stream: 1,
            pieces: tp::E_HEAD | tp::E_BODY | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&head200, b"ok"],
        },
        // The next request on the kept-alive conn: a body arriving in pieces, a chunked answer with trailers.
        Step::Ingest(h1_post_head),
        Step::Ingest(b"llo"),
        Step::Emit {
            stream: 2,
            pieces: tp::E_HEAD,
            arg: 0,
            credit: 0,
            parts: &[&head200_chunked],
        },
        Step::Emit {
            stream: 2,
            pieces: tp::E_BODY,
            arg: 0,
            credit: 0,
            parts: &[b"part one"],
        },
        Step::Emit {
            stream: 2,
            pieces: tp::E_BODY | tp::E_TRAILERS | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[b"part two", &trl],
        },
        Step::Ingest(h1_chunked),
        Step::Emit {
            stream: 3,
            pieces: tp::E_HEAD | tp::E_END,
            arg: tp::SH_END_STREAM,
            credit: 0,
            parts: &[&head204],
        },
        Step::Ingest(h1_head_req),
        Step::Emit {
            stream: 4,
            pieces: tp::E_HEAD | tp::E_END,
            arg: tp::SH_END_STREAM,
            credit: 0,
            parts: &[&head404],
        },
        Step::Timer,
        Step::Emit {
            stream: 0,
            pieces: tp::E_IDLE,
            arg: 0,
            credit: 0,
            parts: &[],
        },
        Step::Ingest(h1_get),
        Step::Emit {
            stream: 5,
            pieces: tp::E_RESET,
            arg: 0,
            credit: 0,
            parts: &[],
        },
        Step::Ingest(b"GET /part"),
        Step::Ingest(b"ial HTTP/1.1\r\nhost: svc.test\r\n\r\n"),
        Step::Emit {
            stream: 6,
            pieces: tp::E_CONSUMED,
            arg: 0,
            credit: 100,
            parts: &[],
        },
        Step::Emit {
            stream: 99,
            pieces: tp::E_BODY,
            arg: 0,
            credit: 0,
            parts: &[b"nowhere"],
        },
        Step::Emit {
            stream: 0,
            pieces: tp::E_CLOSE,
            arg: tp::CR_NORMAL,
            credit: 0,
            parts: &[],
        },
        Step::Ingest(b""),
        Step::Drop,
        // HTTP/1.1: a refusal before any head, Connection: close, an upgrade, garbage.
        Step::Begin(conn(tp::ROLE_SERVER, "http/1.1")),
        Step::Ingest(h1_close),
        Step::Emit {
            stream: 1,
            pieces: tp::E_HEAD | tp::E_BODY | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&head200, b"ok"],
        },
        Step::Ingest(b""),
        Step::Begin(conn(tp::ROLE_SERVER, "")),
        // The bytes after the request's head go with the upgrade (LEFTOVER).
        Step::Ingest(&h1_upgrade_leftover),
        Step::Emit {
            stream: 1,
            pieces: tp::E_HEAD,
            arg: 0,
            credit: 0,
            parts: &[&response(101, &[])],
        },
        Step::Begin(conn(tp::ROLE_SERVER, "")),
        Step::Ingest(h1_bad),
        Step::Begin(conn(tp::ROLE_SERVER, "")),
        Step::Ingest(h1_get),
        Step::Emit {
            stream: 1,
            pieces: tp::E_HEAD,
            arg: 7,
            credit: 0,
            parts: &[&head200],
        },
        Step::Emit {
            stream: 1,
            pieces: tp::E_REFUSE,
            arg: 299,
            credit: 0,
            parts: &[b"bad status"],
        },
        Step::Emit {
            stream: 1,
            pieces: tp::E_REFUSE,
            arg: 503 | tp::E_REFUSE_HEAD_SENT,
            credit: 0,
            parts: &[b"busy"],
        },
    ];
    let part2 = [
        // HTTP/2 server: two streams, a body on the third, refuse, reset, credit, GOAWAY.
        Step::Begin(conn(tp::ROLE_SERVER, "h2")),
        Step::Ingest(&settings),
        Step::Emit {
            stream: 1,
            pieces: tp::E_HEAD | tp::E_BODY | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&head200, b"ok"],
        },
        Step::Ingest(&h2_get3()),
        Step::Emit {
            stream: 3,
            pieces: tp::E_REFUSE,
            arg: 503,
            credit: 0,
            parts: &[b"busy"],
        },
        Step::Ingest(&h2_post5()),
        Step::Emit {
            stream: 5,
            pieces: tp::E_CONSUMED,
            arg: 0,
            credit: 4,
            parts: &[],
        },
        Step::Emit {
            stream: 5,
            pieces: tp::E_HEAD,
            arg: 0,
            credit: 0,
            parts: &[&head200_chunked],
        },
        Step::Emit {
            stream: 5,
            pieces: tp::E_RESET,
            arg: 8,
            credit: 0,
            parts: &[],
        },
        Step::Timer,
        Step::Emit {
            stream: 0,
            pieces: tp::E_CLOSE,
            arg: tp::CR_NORMAL,
            credit: 0,
            parts: &[],
        },
        Step::Begin(conn(tp::ROLE_SERVER, "h2")),
        Step::Ingest(&both),
        Step::Ingest(b"junk"),
    ];
    let part3 = [
        // HTTP/1.1 server, the fast path: an answer that states no date (the fast path writes the host's), a
        // refusal before any head (a status response, its date the fast path's), a head out and its body not,
        // then CLOSE with CR_REVOKED (the conn ends at once, the stream failed).
        Step::Begin(conn(tp::ROLE_SERVER, "")),
        Step::Ingest(h1_get),
        Step::Emit {
            stream: 1,
            pieces: tp::E_HEAD | tp::E_BODY | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&fast200, b"ok"],
        },
        Step::Ingest(h1_get),
        Step::Emit {
            stream: 2,
            pieces: tp::E_REFUSE,
            arg: 503,
            credit: 0,
            parts: &[b"busy"],
        },
        Step::Ingest(h1_get),
        Step::Emit {
            stream: 3,
            pieces: tp::E_HEAD,
            arg: 0,
            credit: 0,
            parts: &[&fast200],
        },
        Step::Emit {
            stream: 0,
            pieces: tp::E_CLOSE,
            arg: tp::CR_REVOKED,
            credit: 0,
            parts: &[],
        },
        // HTTP/1.1 client. Every request head opens its exchange on stream 0 (STREAM_OPENED names it): a
        // bodiless request and its answer, a body with H_BODY_LEN, sealed values and an answer with trailers
        // (the fast path's), then a request of unknown length that makes hyper's client (chunked, trailers).
        Step::Begin(conn(tp::ROLE_CLIENT, "")),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&client_head],
        },
        Step::Ingest(h1_ok),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD | tp::E_BODY | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&client_post, b"abc"],
        },
        Step::Ingest(b"HTTP/1.1 204 No Content\r\n\r\n"),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD,
            arg: tp::SH_END_STREAM,
            credit: 0,
            parts: &[&client_sealed],
        },
        Step::Ingest(h1_trailed),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD,
            arg: 0,
            credit: 0,
            parts: &[&client_chunk],
        },
        Step::Emit {
            stream: 4,
            pieces: tp::E_BODY,
            arg: 0,
            credit: 0,
            parts: &[b"data"],
        },
        Step::Emit {
            stream: 4,
            pieces: tp::E_TRAILERS | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&trl],
        },
        Step::Ingest(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"),
        Step::Timer,
        Step::Emit {
            stream: 0,
            pieces: tp::E_IDLE,
            arg: 0,
            credit: 0,
            parts: &[],
        },
        // hyper's conn: a request reset by core, garbage from the far end, the goodbye.
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&client_head],
        },
        Step::Emit {
            stream: 5,
            pieces: tp::E_RESET,
            arg: 0,
            credit: 0,
            parts: &[],
        },
        Step::Ingest(b"garbage"),
        Step::Emit {
            stream: 0,
            pieces: tp::E_CLOSE,
            arg: tp::CR_NORMAL,
            credit: 0,
            parts: &[],
        },
        // A request the far end ends the conn under.
        Step::Begin(conn(tp::ROLE_CLIENT, "")),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD,
            arg: tp::SH_END_STREAM,
            credit: 0,
            parts: &[&client_head],
        },
        Step::Ingest(b""),
    ];
    let part4 = [
        // Answers funded tight: the fast path's bytes wait; the next request is hyper's, which takes what the
        // fast path still owed (its Backlog) and sends it first.
        Step::Begin(conn(tp::ROLE_CLIENT, "")),
        Step::Room(48),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&client_head],
        },
        Step::Ingest(h1_ok),
        Step::Room(1 << 24),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&client_keep],
        },
        Step::Timer,
        Step::Ingest(h1_ok),
        Step::Timer,
        // A body at the high-water mark on hyper's conn, into answers of 2 KiB: STREAM_FULL with the head,
        // STREAM_WRITABLE once hyper took the queue; the bytes left wait in the pipe.
        Step::Begin(conn(tp::ROLE_CLIENT, "")),
        Step::Room(2048),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD | tp::E_BODY,
            arg: 0,
            credit: 0,
            parts: &[&client_big, &big],
        },
        Step::Timer,
        Step::Room(1 << 24),
        Step::Drop,
    ];
    let part5 = [
        // HTTP/2 client: a bodiless exchange, a sized body answered with trailers, sealed values, an open body
        // (DATA frames), GOAWAY (NO_NEW_STREAMS), a request then BUSY, CLOSE with CR_REVOKED.
        Step::Begin(conn(tp::ROLE_CLIENT, "h2")),
        Step::Ingest(&h2_server_settings),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&client_head],
        },
        Step::Ingest(&h2_resp),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD | tp::E_BODY | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&client_post, b"abc"],
        },
        Step::Ingest(&h2_resp_trailed),
        // A sealed query value on an HTTP/2 dial: refused (R_UNSUPPORTED), nothing of it on the wire.
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD,
            arg: tp::SH_END_STREAM,
            credit: 0,
            parts: &[&client_sealed],
        },
        // A sealed header alone on the same dial: its place leaves as WIRE_SEALED.
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD,
            arg: tp::SH_END_STREAM,
            credit: 0,
            parts: &[&client_sealed_h2],
        },
        Step::Ingest(&h2_resp5),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD,
            arg: 0,
            credit: 0,
            parts: &[&client_chunk],
        },
        Step::Emit {
            stream: 4,
            pieces: tp::E_BODY,
            arg: 0,
            credit: 0,
            parts: &[b"data"],
        },
        Step::Ingest(&goaway),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&client_head],
        },
        Step::Emit {
            stream: 0,
            pieces: tp::E_CLOSE,
            arg: tp::CR_REVOKED,
            credit: 0,
            parts: &[],
        },
        // The request ceiling (limits.upstream_request_timeout_secs, 300 s): a fast-path exchange and one of
        // hyper's, each with no answer, and the clock past it.
        Step::Begin(conn(tp::ROLE_CLIENT, "")),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&client_head],
        },
        Step::At(SECOND + 301 * SECOND),
        Step::Timer,
        Step::Begin(conn(tp::ROLE_CLIENT, "")),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD,
            arg: 0,
            credit: 0,
            parts: &[&client_chunk],
        },
        Step::At(SECOND + 602 * SECOND),
        Step::Timer,
        Step::At(SECOND),
        Step::Begin(conn(tp::ROLE_DATAGRAM, "")),
    ];
    let steps: Vec<Step<'_>> = part1
        .into_iter()
        .chain(part2)
        .chain(part3)
        .chain(part4)
        .chain(part5)
        .collect();
    let mut wire = transport(plugin, b"{}", &steps);
    let prior = [
        Step::Offer(tp::ROLE_SERVER),
        Step::Offer(tp::ROLE_CLIENT),
        Step::Begin(conn(tp::ROLE_CLIENT, "")),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD | tp::E_END,
            arg: tp::SH_END_STREAM,
            credit: 0,
            parts: &[&client_head],
        },
    ];
    wire += &transport(
        plugin,
        br#"{"advanced.upstream_h2_prior_knowledge":true}"#,
        &prior,
    );
    wire += &transport(
        plugin,
        br#"{"advanced.upstream_http1_only":true}"#,
        &prior[..2],
    );
    wire += &transport(plugin, br#"{"bogus":1}"#, &[]);
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
