// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! End-to-end session tests for cleartext HTTP, HTTPS (HTTP/1.1 and HTTP/2), and SSE streaming.

// Test names use `__` to separate subject from clause.
#![allow(non_snake_case)]

use busbar_plugin_sdk::memio::records::piece;
use busbar_plugin_sdk::records::{tag as generic, Rec, Records, Reply, Writer};
use busbar_plugin_sdk::transport::{tag, SCH_TLS, SH_END_STREAM};

use crate::client::ClientSession;
use crate::common::{count, dateless, read, status, stream, written, Answer, H2_OPENING};
use crate::server::ServerSession;
use crate::settings::{offer_for, Settings};

const GET: &[u8] = b"GET /x/entries HTTP/1.1\r\nhost: peer.test\r\n\r\n";

const H2_DATA: u8 = 0x0;
const H2_HEADERS: u8 = 0x1;
const H2_END_STREAM: u8 = 0x1;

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

fn text_of(head: &Answer, which: u16) -> Option<String> {
    head.iter()
        .find(|(t, _)| *t == which)
        .map(|(_, body)| String::from_utf8_lossy(body).into_owned())
}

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

fn body_told(answer: &Answer, id: u64) -> Vec<u8> {
    answer
        .iter()
        .filter(|(t, body)| *t == tag::STREAM_BODY && stream(body) == id)
        .flat_map(|(_, body)| body[16..].iter().copied())
        .collect()
}

fn accepted(alpn: &str, tls: bool) -> (ServerSession, Vec<u8>) {
    let mut out = Reply::new();
    let s = ServerSession::begin(alpn, tls, 1, &mut out).expect("an accepted conn begins");
    (s, written(&read(&out)))
}

fn ingest(s: &mut ServerSession, now: u64, bytes: &[u8]) -> Answer {
    let mut out = Reply::new();
    s.ingest(now, bytes, &mut out).expect("ingest");
    let mut answer = read(&out);
    answer.extend(pump(s, now));
    answer
}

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

fn pump(s: &mut ServerSession, now: u64) -> Answer {
    let mut out = Reply::new();
    s.timer(now, &mut out).expect("timer");
    read(&out)
}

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

fn h2_https_get() -> Vec<u8> {
    let mut frame = b"\x00\x00\x09\x01\x05".to_vec();
    frame.extend_from_slice(&1u32.to_be_bytes());
    frame.extend_from_slice(b"\x82\x87\x84\x41\x04test");
    frame
}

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

#[test]
fn promise_http_https_sse_framer__https_is_a_declared_tls_scheme_and_the_listener_offers_h2_and_http1(
) {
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

    let mut out = Reply::new();
    s.ingest(5, b"9\r\ndata: b\n\n\r\n", &mut out)
        .expect("ingest");
    let second = read(&out);
    assert_eq!(body_told(&second, 1), b"data: b\n\n");
    assert_eq!(count(&second, tag::STREAM_END), 0);

    let mut out = Reply::new();
    s.ingest(6, b"0\r\n\r\n", &mut out).expect("ingest");
    let last = read(&out);
    assert_eq!(count(&last, tag::STREAM_END), 1);
}
