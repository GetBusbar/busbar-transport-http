// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The rc1 promise suite's checks for this plugin. PROM-8ccbc40996eecf3a: "The framer for HTTP and HTTPS,
//! including server-sent events." Each test drives a session the way core does (`begin`, `ingest`, `emit`,
//! `timer`) and reads the answer record by record: cleartext HTTP, HTTPS (a conn core accepted over TLS,
//! on HTTP/1.1 and on HTTP/2), and a server-sent event stream that leaves, and arrives, event by event.

// Test names read `promise_<what>__<clause>`: the double underscore separates the promise from its clause.
#![allow(non_snake_case)]

use busbar_plugin_sdk::memio::records::piece;
use busbar_plugin_sdk::records::{tag as generic, Rec, Records, Reply, U32Rec, Writer};
use busbar_plugin_sdk::transport::{tag, SCH_TLS, SH_END_STREAM};

use crate::client::ClientSession;
use crate::server::ServerSession;
use crate::settings::{offer_for, Settings};

/// One answer: `(tag, body)` per record, in order.
type Answer = Vec<(u16, Vec<u8>)>;

const GET: &[u8] = b"GET /x/entries HTTP/1.1\r\nhost: peer.test\r\n\r\n";

/// What an HTTP/2 client opens with: the preface and an empty SETTINGS frame.
const H2_OPENING: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

const H2_DATA: u8 = 0x0;
const H2_HEADERS: u8 = 0x1;
const H2_END_STREAM: u8 = 0x1;

fn read(reply: &Reply) -> Answer {
    Records::new(reply.as_bytes())
        .map(|rec| match rec {
            Ok(rec) => (rec.tag, rec.body.to_vec()),
            Err(_) => panic!("an answer is not well-formed records"),
        })
        .collect()
}

/// The stream a STREAM_* record names (its body's first eight bytes).
fn stream(body: &[u8]) -> u64 {
    u64::from_le_bytes(
        body[..8]
            .try_into()
            .expect("a stream record names its stream"),
    )
}

/// Every byte an answer writes to the conn, in order (each WIRE_PART's bytes after its 16-byte label).
fn written(answer: &Answer) -> Vec<u8> {
    answer
        .iter()
        .flat_map(|(t, body)| match *t {
            tag::WIRE_PART => &body[16..],
            _ => &[][..],
        })
        .copied()
        .collect()
}

fn count(answer: &Answer, t: u16) -> usize {
    answer.iter().filter(|(got, _)| *got == t).count()
}

/// The nested head records of the STREAM_HEAD for `id` (after its 16-byte stream and flags).
fn head_records(answer: &Answer, id: u64) -> Answer {
    let (_, body) = answer
        .iter()
        .find(|(t, body)| *t == tag::STREAM_HEAD && stream(body) == id)
        .expect("core was told the stream's head");
    Records::new(&body[16..])
        .map(|rec| {
            let rec = rec.expect("well-formed head records");
            (rec.tag, rec.body.to_vec())
        })
        .collect()
}

/// The text of head record `which`.
fn text_of(head: &Answer, which: u16) -> Option<String> {
    head.iter()
        .find(|(t, _)| *t == which)
        .map(|(_, body)| String::from_utf8_lossy(body).into_owned())
}

/// The value of head line `name`.
fn pair_of(head: &Answer, name: &str) -> Option<Vec<u8>> {
    head.iter()
        .filter(|(t, _)| *t == generic::PAIR)
        .find_map(|(_, body)| {
            let (n, v) = Rec {
                tag: generic::PAIR,
                body,
            }
            .pair()
            .expect("a pair");
            n.eq_ignore_ascii_case(name).then(|| v.to_vec())
        })
}

/// The STREAM_BODY bytes core was told for `id`, joined.
fn body_told(answer: &Answer, id: u64) -> Vec<u8> {
    answer
        .iter()
        .filter(|(t, body)| *t == tag::STREAM_BODY && stream(body) == id)
        .flat_map(|(_, body)| body[16..].iter().copied())
        .collect()
}

/// A response head stating `status` and the given lines.
fn status(status: u32, lines: &[(&str, &str)]) -> Reply {
    let mut w = Reply::new();
    w.put_pod(
        generic::H_STATUS,
        &U32Rec {
            value: status,
            _r: 0,
        },
    )
    .expect("status");
    for (name, value) in lines {
        w.put_pair(generic::PAIR, name, value.as_bytes())
            .expect("line");
    }
    w
}

/// An accepted conn: `alpn` as core's TLS agreed it ("" for cleartext), `tls` whether it came in over TLS;
/// with the bytes its `begin` wrote (an HTTP/2 conn's SETTINGS).
fn accepted(alpn: &str, tls: bool) -> (ServerSession, Vec<u8>) {
    let mut out = Reply::new();
    let s = ServerSession::begin(alpn, tls, 1, &mut out).expect("an accepted conn begins");
    (s, written(&read(&out)))
}

/// The wire with hyper's `date:` line taken out (its value is the wall clock).
fn dateless(wire: &[u8]) -> String {
    String::from_utf8_lossy(wire)
        .split_inclusive("\r\n")
        .filter(|line| !line.starts_with("date: "))
        .collect()
}

/// One `ingest`, then the `timer` call that carries what the conn's tasks wrote after the answer was cut.
fn ingest(s: &mut ServerSession, now: u64, bytes: &[u8]) -> Answer {
    let mut out = Reply::new();
    s.ingest(now, bytes, &mut out).expect("ingest");
    let mut answer = read(&out);
    answer.extend(pump(s, now));
    answer
}

/// One `emit` of `pieces` (one blob per piece that carries bytes), then the `timer` call after it.
fn emit(
    s: &mut ServerSession,
    now: u64,
    id: u64,
    pieces: u32,
    arg: u32,
    blobs: &[&[u8]],
) -> Answer {
    let mut out = Reply::new();
    s.emit(now, id, pieces, (arg, 0), blobs, &mut out)
        .expect("emit");
    let mut answer = read(&out);
    answer.extend(pump(s, now));
    answer
}

/// A `timer` call's answer (none when the session has nothing to run).
fn pump(s: &mut ServerSession, now: u64) -> Answer {
    let mut out = Reply::new();
    match s.timer(now, &mut out) {
        Ok(()) => read(&out),
        Err(_) => Vec::new(),
    }
}

/// HTTP/2 frames of a run of whole frames (a leading client preface skipped): (type, flags, stream, payload).
fn h2_frames(wire: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let mut rest = wire
        .strip_prefix(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .unwrap_or(wire);
    let mut found = Vec::new();
    while rest.len() >= 9 {
        let len = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) as usize;
        assert!(rest.len() >= 9 + len, "a complete frame payload");
        let id = u32::from_be_bytes(rest[5..9].try_into().expect("four bytes")) & 0x7fff_ffff;
        found.push((rest[3], rest[4], id, rest[9..9 + len].to_vec()));
        rest = &rest[9 + len..];
    }
    assert!(rest.is_empty(), "whole frames only");
    found
}

/// The HEADERS frame (END_STREAM, END_HEADERS) of `GET https://test/` on wire stream 1, its block uncompressed
/// static-table entries: `:method GET`, `:scheme https`, `:path /`, `:authority test`.
fn h2_https_get() -> Vec<u8> {
    let mut frame = b"\x00\x00\x09\x01\x05".to_vec();
    frame.extend_from_slice(&1u32.to_be_bytes());
    frame.extend_from_slice(b"\x82\x87\x84\x41\x04test");
    frame
}

// ---- HTTP ----

#[test]
fn promise_http_https_sse_framer__cleartext_http_request_reaches_core_and_its_answer_is_written() {
    let (mut s, _) = accepted("", false);
    let told = ingest(&mut s, 2, GET);
    assert_eq!(count(&told, tag::STREAM_HEAD), 1);
    let head = head_records(&told, 1);
    assert_eq!(text_of(&head, generic::H_METHOD).as_deref(), Some("GET"));
    assert_eq!(
        text_of(&head, generic::H_PATH).as_deref(),
        Some("/x/entries")
    );
    assert_eq!(text_of(&head, generic::H_SCHEME).as_deref(), Some("http"));

    let lines = status(
        200,
        &[("content-type", "text/plain"), ("content-length", "2")],
    );
    let mut wire = written(&emit(&mut s, 3, 1, piece::HEAD, 0, &[lines.as_bytes()]));
    wire.extend(written(&emit(&mut s, 4, 1, piece::BODY, 0, &[b"ok"])));
    wire.extend(written(&emit(&mut s, 5, 1, piece::END, 0, &[])));
    let text = String::from_utf8_lossy(&wire).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(text.ends_with("\r\n\r\nok"), "{text:?}");
}

// ---- HTTPS ----

#[test]
fn promise_http_https_sse_framer__https_is_a_declared_tls_scheme_and_the_listener_offers_h2_and_http1(
) {
    // The URL schemes this framer serves: `http` on 80 and `https` on 443, the latter secured (core does
    // the TLS); a listener advertises both protocols over it.
    assert!(crate::SCHEMES.contains(&("http", 80, 0)));
    assert!(crate::SCHEMES.contains(&("https", 443, SCH_TLS)));
    assert_eq!(offer_for(false, false), ["h2", "http/1.1"]);
}

#[test]
fn promise_http_https_sse_framer__https_http1_request_is_scheme_https_and_answered() {
    let (mut s, _) = accepted("http/1.1", true);
    let told = ingest(&mut s, 2, GET);
    let head = head_records(&told, 1);
    assert_eq!(text_of(&head, generic::H_SCHEME).as_deref(), Some("https"));
    assert_eq!(
        text_of(&head, generic::H_PATH).as_deref(),
        Some("/x/entries")
    );

    let lines = status(200, &[("content-length", "2")]);
    let mut wire = written(&emit(&mut s, 3, 1, piece::HEAD, 0, &[lines.as_bytes()]));
    wire.extend(written(&emit(&mut s, 4, 1, piece::BODY, 0, &[b"ok"])));
    wire.extend(written(&emit(&mut s, 5, 1, piece::END, 0, &[])));
    let text = String::from_utf8_lossy(&wire).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(text.ends_with("\r\n\r\nok"), "{text:?}");
}

#[test]
fn promise_http_https_sse_framer__https_h2_request_is_scheme_https_and_answered_in_http2_frames() {
    let (mut s, mut wire) = accepted("h2", true);
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_https_get());
    let told = ingest(&mut s, 2, &opening);
    let head = head_records(&told, 1);
    assert_eq!(text_of(&head, generic::H_METHOD).as_deref(), Some("GET"));
    assert_eq!(text_of(&head, generic::H_PATH).as_deref(), Some("/"));
    assert_eq!(text_of(&head, generic::H_SCHEME).as_deref(), Some("https"));
    wire.extend(written(&told));

    let lines = status(200, &[("content-length", "2")]);
    let answer = emit(
        &mut s,
        3,
        1,
        piece::HEAD | piece::BODY | piece::END,
        0,
        &[lines.as_bytes(), b"ok"],
    );
    wire.extend(written(&answer));
    wire.extend(written(&pump(&mut s, 4)));
    let frames = h2_frames(&wire);
    assert!(
        frames
            .iter()
            .any(|(kind, _, id, _)| *kind == H2_HEADERS && *id == 1),
        "the answer's head is an HTTP/2 HEADERS frame on the request's stream"
    );
    let data: Vec<u8> = frames
        .iter()
        .filter(|(kind, _, id, _)| *kind == H2_DATA && *id == 1)
        .flat_map(|(_, _, _, payload)| payload.iter().copied())
        .collect();
    assert_eq!(data, b"ok");
    assert!(
        frames
            .iter()
            .any(|(_, flags, id, _)| *id == 1 && flags & H2_END_STREAM != 0),
        "the answer ends its stream"
    );
}

// ---- server-sent events ----

#[test]
fn promise_http_https_sse_framer__an_sse_answer_on_http1_leaves_event_by_event_before_its_end() {
    let (mut s, _) = accepted("", false);
    ingest(&mut s, 2, GET);
    let sse = status(200, &[("content-type", "text/event-stream")]);
    let mut wire = written(&emit(&mut s, 3, 1, piece::HEAD, 0, &[sse.as_bytes()]));
    wire.extend(written(&emit(
        &mut s,
        4,
        1,
        piece::BODY,
        0,
        &[b"data: a\n\n"],
    )));
    // The first event is on the wire, as a chunk of an open stream, while the answer is not ended.
    let text = dateless(&wire);
    assert!(
        text.starts_with(
            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n"
        ),
        "{text:?}"
    );
    assert!(text.ends_with("\r\n\r\n9\r\ndata: a\n\n\r\n"), "{text:?}");
    assert!(!text.contains("\r\n0\r\n\r\n"), "{text:?}");

    wire.extend(written(&emit(
        &mut s,
        5,
        1,
        piece::BODY,
        0,
        &[b"data: b\n\n"],
    )));
    let text = dateless(&wire);
    assert!(
        text.ends_with("9\r\ndata: a\n\n\r\n9\r\ndata: b\n\n\r\n"),
        "{text:?}"
    );

    wire.extend(written(&emit(&mut s, 6, 1, piece::END, 0, &[])));
    let text = dateless(&wire);
    assert!(text.ends_with("9\r\ndata: b\n\n\r\n0\r\n\r\n"), "{text:?}");
}

#[test]
fn promise_http_https_sse_framer__an_sse_answer_on_https_h2_leaves_each_event_as_data_before_its_end(
) {
    let (mut s, mut wire) = accepted("h2", true);
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_https_get());
    let told = ingest(&mut s, 2, &opening);
    assert_eq!(count(&told, tag::STREAM_HEAD), 1);
    wire.extend(written(&told));

    let sse = status(200, &[("content-type", "text/event-stream")]);
    wire.extend(written(&emit(
        &mut s,
        3,
        1,
        piece::HEAD | piece::BODY,
        0,
        &[sse.as_bytes(), b"data: a\n\n"],
    )));
    let frames = h2_frames(&wire);
    let data: Vec<u8> = frames
        .iter()
        .filter(|(kind, _, id, _)| *kind == H2_DATA && *id == 1)
        .flat_map(|(_, _, _, payload)| payload.iter().copied())
        .collect();
    assert_eq!(data, b"data: a\n\n", "the first event left before the end");
    assert!(
        !frames
            .iter()
            .any(|(_, flags, id, _)| *id == 1 && flags & H2_END_STREAM != 0),
        "the event stream is still open"
    );

    wire.extend(written(&emit(
        &mut s,
        4,
        1,
        piece::BODY,
        0,
        &[b"data: b\n\n"],
    )));
    wire.extend(written(&emit(&mut s, 5, 1, piece::END, 0, &[])));
    let frames = h2_frames(&wire);
    let data: Vec<u8> = frames
        .iter()
        .filter(|(kind, _, id, _)| *kind == H2_DATA && *id == 1)
        .flat_map(|(_, _, _, payload)| payload.iter().copied())
        .collect();
    assert_eq!(data, b"data: a\n\ndata: b\n\n");
    assert!(frames
        .iter()
        .any(|(_, flags, id, _)| *id == 1 && flags & H2_END_STREAM != 0));
}

#[test]
fn promise_http_https_sse_framer__a_dialled_sse_answer_reaches_core_event_by_event() {
    let mut out = Reply::new();
    let mut s = ClientSession::begin("", false, Settings::default(), 1, &mut out)
        .expect("a dialled conn begins");
    let mut head = Reply::new();
    head.put_text(generic::H_METHOD, "GET").expect("fits");
    head.put_text(generic::H_PATH, "/events").expect("fits");
    head.put_text(generic::H_AUTHORITY, "peer.test")
        .expect("fits");
    head.put_text(generic::H_SCHEME, "http").expect("fits");
    head.put_pair(generic::PAIR, "accept", b"text/event-stream")
        .expect("fits");
    let mut out = Reply::new();
    s.emit(
        2,
        0,
        piece::HEAD,
        (SH_END_STREAM, 0),
        &[head.as_bytes()],
        &mut out,
    )
    .expect("the head opens an exchange");
    let opened = read(&out);
    let ids: Vec<u64> = opened
        .iter()
        .filter(|(t, _)| *t == tag::STREAM_OPENED)
        .map(|(_, b)| stream(b))
        .collect();
    assert_eq!(ids, [1]);
    let mut wire = written(&opened);
    let mut out = Reply::new();
    s.timer(3, &mut out).expect("timer");
    wire.extend(written(&read(&out)));
    let text = String::from_utf8_lossy(&wire).into_owned();
    assert!(text.starts_with("GET /events HTTP/1.1\r\n"), "{text:?}");

    // The far end's event stream: its head and first event arrive, and core has both, with no end.
    let mut out = Reply::new();
    s.ingest(
        4,
        b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n9\r\ndata: a\n\n\r\n",
        &mut out,
    )
    .expect("ingest");
    let first = read(&out);
    let head = head_records(&first, 1);
    assert_eq!(
        pair_of(&head, "content-type").as_deref(),
        Some(&b"text/event-stream"[..])
    );
    assert_eq!(body_told(&first, 1), b"data: a\n\n");
    assert_eq!(count(&first, tag::STREAM_END), 0);

    // The next event reaches core on its own, still with no end.
    let mut out = Reply::new();
    s.ingest(5, b"9\r\ndata: b\n\n\r\n", &mut out)
        .expect("ingest");
    let second = read(&out);
    assert_eq!(body_told(&second, 1), b"data: b\n\n");
    assert_eq!(count(&second, tag::STREAM_END), 0);

    // The last chunk ends the stream.
    let mut out = Reply::new();
    s.ingest(6, b"0\r\n\r\n", &mut out).expect("ingest");
    let last = read(&out);
    assert_eq!(count(&last, tag::STREAM_END), 1);
}
