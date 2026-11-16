// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Engine behavior against handwritten far ends, compared with the 1.5.5 reqwest 0.12 client.

use super::*;

#[test]
fn credential_flags_reach_the_final_header_values_after_partial_head_reparse() {
    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H2, posture(300), 0).unwrap();
    let bytes = b"POST /x HTTP/1.1\r\nX-Api-Key: dummy-one\r\nx-api-key: dummy-two\r\nx-public: visible\r\nContent-Length: 0\r\n\r\n";
    let fields = SensitiveFields::new(vec!["x-api-key".into()]).unwrap();
    f.emit_sensitive(1, &bytes[..7], false, 0, 0, &fields)
        .unwrap();
    f.emit(
        3,
        b"GET /public HTTP/1.1\r\nx-api-key: public\r\n\r\n",
        true,
        0,
        0,
    )
    .unwrap();
    f.emit(1, &bytes[7..], true, 0, 0).unwrap();
    let Stage::Queued(request, _) = &f.exchanges[&1_u64] else {
        panic!("the real HTTP request was not built")
    };
    let values: Vec<_> = request.headers().get_all("x-api-key").iter().collect();
    assert_eq!(values.len(), 2);
    assert!(values.iter().all(|value| value.is_sensitive()));
    assert!(!request.headers()["x-public"].is_sensitive());
    let Stage::Queued(public, _) = &f.exchanges[&3_u64] else {
        panic!("the public request was not built")
    };
    assert!(!public.headers()["x-api-key"].is_sensitive());
}

#[test]
fn an_empty_opening_emit_retains_its_classification_for_the_later_head() {
    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H2, posture(300), 0).unwrap();
    f.emit_sensitive(
        1,
        &[],
        false,
        0,
        0,
        &SensitiveFields::new(vec!["x-key".into()]).unwrap(),
    )
    .unwrap();
    f.emit(
        1,
        b"GET /x HTTP/1.1\r\nx-key: secret\r\nx-public: visible\r\n\r\n",
        true,
        0,
        0,
    )
    .unwrap();
    let Stage::Queued(request, _) = &f.exchanges[0] else {
        panic!("the request head was not built")
    };
    assert!(request.headers()["x-key"].is_sensitive());
    assert!(!request.headers()["x-public"].is_sensitive());
}

const SEC: u64 = 1_000_000_000;

fn posture(timeout_secs: u64) -> Posture {
    Posture {
        keep_alive_interval: Some(Duration::from_secs(30)),
        keep_alive_timeout: Duration::from_secs(10),
        windows: H2_WINDOWS,
        request_timeout: Duration::from_secs(timeout_secs),
        max_body_bytes: 32 * 1024 * 1024,
    }
}

/// A framing with one GET sent on stream 1, the far end not yet heard from.
fn asked(proto: Proto, timeout_secs: u64) -> Framing {
    let mut f = Framing::dial("http://127.0.0.1:9", proto, posture(timeout_secs), 0).expect("dial");

    f.drive(0, 0);
    f.emit(1, b"GET /x HTTP/1.1\r\n\r\n", true, 0, 0)
        .expect("emit");
    f.drive(0, 0);
    let sent = f.take_wire(usize::MAX);
    assert!(!sent.is_empty(), "the request went out");
    f
}

/// Every body byte handed up on stream 1 (the head piece and failure pieces excluded), and
/// whether the stream ended whole.
fn body(f: &mut Framing) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut whole = false;
    for p in f.pieces().drain(..) {
        if p.stream != 1 || p.status.is_some() || p.failed {
            continue;
        }

        if p.end {
            whole = true;
        }
        out.extend_from_slice(&p.bytes);
    }
    (out, whole)
}

fn failed(f: &mut Framing) -> bool {
    f.failure().is_some() || f.pieces().iter().any(|p| p.failed)
}

/// One HTTP/2 frame.
fn h2(ty: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut v = vec![(n >> 16) as u8, (n >> 8) as u8, n as u8, ty, flags];
    v.extend_from_slice(&stream.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// A literal header field, new name, without indexing, no Huffman.
fn literal(name: &str, value: &str) -> Vec<u8> {
    let mut v = vec![0x00, name.len() as u8];
    v.extend_from_slice(name.as_bytes());
    v.push(value.len() as u8);
    v.extend_from_slice(value.as_bytes());
    v
}

/// Response trailers are excluded from the body, matching the 1.5.5 reqwest data-frame reader.
#[test]
fn an_h1_trailer_section_is_not_body() {
    let mut f = asked(Proto::H1, 300);
    f.ingest(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntrailer: x-t\r\n\r\n\
          5\r\nhello\r\n0\r\nx-t: 1\r\n\r\n",
        false,
    );
    f.drive(SEC, 0);
    let (b, whole) = body(&mut f);
    assert_eq!(
        String::from_utf8_lossy(&b),
        "hello",
        "the body is the payload only"
    );
    assert!(whole, "the response ended whole");
}

/// The same on HTTP/2: a trailing HEADERS frame is not body.
#[test]
fn an_h2_trailer_block_is_not_body() {
    let mut f = asked(Proto::H2, 300);
    let mut far = h2(4, 0, 0, &[]);
    far.extend(h2(1, 0x4, 1, &[0x88]));
    far.extend(h2(0, 0, 1, b"hello"));
    far.extend(h2(1, 0x4 | 0x1, 1, &literal("grpc-status", "0")));
    f.ingest(&far, false);
    f.drive(SEC, 0);
    let (b, whole) = body(&mut f);
    assert_eq!(
        String::from_utf8_lossy(&b),
        "hello",
        "the body is the payload only"
    );
    assert!(whole, "the response ended whole");
}

/// What stream 1's head piece states as the answer's declared body length (`None`: no head yet).
fn declared(f: &mut Framing) -> Option<Option<u64>> {
    f.pieces()
        .iter()
        .find(|p| p.stream == 1 && p.fields)
        .map(|p| p.declared_len)
}

/// The head piece states the body length the answer's head declared (`Content-Length`, busbar
/// #1032's `PIECE_HAS_DECLARED_LEN`), on HTTP/1.1 and on HTTP/2, so the host's pre-body download
/// cap reads it before a body byte; a head that declares none (a chunked answer) states none.
#[test]
fn the_head_piece_states_the_body_length_the_head_declared() {
    let mut f = asked(Proto::H1, 300);
    f.ingest(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello", false);
    f.drive(SEC, 0);
    assert_eq!(declared(&mut f), Some(Some(5)), "h1: the declared length");

    let mut f = asked(Proto::H1, 300);
    f.ingest(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        false,
    );
    f.drive(SEC, 0);
    assert_eq!(declared(&mut f), Some(None), "h1 chunked: none declared");

    let mut f = asked(Proto::H2, 300);
    let mut block = vec![0x88];
    block.extend(literal("content-length", "5"));
    let mut far = h2(4, 0, 0, &[]);
    far.extend(h2(1, 0x4, 1, &block));
    far.extend(h2(0, 0x1, 1, b"hello"));
    f.ingest(&far, false);
    f.drive(SEC, 0);
    assert_eq!(declared(&mut f), Some(Some(5)), "h2: the declared length");
}

/// The length a head declares is read whole or not at all: identical duplicates are one length,
/// and a disagreeing or malformed value declares none.
#[test]
fn a_declared_length_is_one_valid_content_length() {
    let head = |values: &[&str]| {
        let mut h = http::HeaderMap::new();
        for v in values {
            h.append(
                http::header::CONTENT_LENGTH,
                http::HeaderValue::from_str(v).expect("value"),
            );
        }
        declared_len(&h)
    };
    assert_eq!(head(&[]), None);
    assert_eq!(head(&["12"]), Some(12));
    assert_eq!(head(&["12, 12"]), Some(12));
    assert_eq!(head(&["12", "12"]), Some(12));
    assert_eq!(head(&["12", "13"]), None);
    assert_eq!(head(&["+12"]), None);
    assert_eq!(head(&[""]), None);
    assert_eq!(head(&["99999999999999999999999"]), None);
}

/// The 1.5.5 total timeout runs from send through the end of the response body.
#[test]
fn a_body_still_arriving_at_the_request_timeout_is_cut_h1() {
    let mut f = asked(Proto::H1, 5);
    f.ingest(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n",
        false,
    );
    f.drive(SEC, 0);
    assert_eq!(body(&mut f).0, b"hello");
    assert_eq!(
        f.next_deadline(),
        Some(5 * SEC),
        "the body wait is bounded by the one request clock"
    );
    f.drive(5 * SEC - 1, 0);
    assert!(!failed(&mut f), "not before the deadline");
    f.drive(5 * SEC, 0);
    assert!(failed(&mut f), "cut at the request timeout");
}

/// ... and on HTTP/2, where it ends that stream alone.
#[test]
fn a_body_still_arriving_at_the_request_timeout_is_cut_h2() {
    let mut f = asked(Proto::H2, 5);
    let mut far = h2(4, 0, 0, &[]);
    far.extend(h2(1, 0x4, 1, &[0x88]));
    far.extend(h2(0, 0, 1, b"hello"));
    f.ingest(&far, false);
    f.drive(SEC, 0);
    assert_eq!(body(&mut f).0, b"hello");
    f.drive(5 * SEC - 1, 0);
    assert!(!failed(&mut f), "not before the deadline");
    f.drive(5 * SEC, 0);
    assert!(
        f.pieces().iter().any(|p| p.stream == 1 && p.failed),
        "the stream is cut at the request timeout"
    );
}

/// Streamed responses are not capped by the request-body limit, matching the 1.5.5 client.
#[test]
fn a_streamed_response_past_the_request_body_cap_passes_through() {
    let mut f = asked(Proto::H1, 300);
    f.ingest(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n",
        false,
    );
    f.drive(SEC, 0);
    let chunk = vec![b'x'; 1024 * 1024];
    let mut seen = 0usize;
    for _ in 0..33 {
        let mut wire = format!("{:x}\r\n", chunk.len()).into_bytes();
        wire.extend_from_slice(&chunk);
        wire.extend_from_slice(b"\r\n");
        f.ingest(&wire, false);
        f.drive(SEC, 0);
        assert!(!failed(&mut f), "cut after {seen} bytes");
        seen += body(&mut f).0.len();
    }
    f.ingest(b"0\r\n\r\n", false);
    f.drive(SEC, 0);
    let (rest, whole) = body(&mut f);
    seen += rest.len();
    assert_eq!(seen, 33 * 1024 * 1024);
    assert!(whole);
}

/// The clock is the ATTEMPT's, stamped before the dial: a connect that took 200s leaves the
/// exchange 100s of a 300s timeout, so a body still arriving at 300s from the attempt's start is
/// cut there, not 300s after the request went out.
#[test]
fn a_slow_connect_and_a_slow_body_share_one_attempt_clock() {
    let connected = 200 * SEC;
    let mut f =
        Framing::dial("http://127.0.0.1:9", Proto::H1, posture(300), connected).expect("dial");
    f.drive(connected, 0);
    f.emit(1, b"GET /x HTTP/1.1\r\n\r\n", true, connected, 300 * SEC)
        .expect("emit");
    f.drive(connected, 0);
    assert!(!f.take_wire(usize::MAX).is_empty(), "the request went out");
    f.ingest(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n",
        false,
    );
    f.drive(connected + SEC, 0);
    assert_eq!(body(&mut f).0, b"hello");
    f.drive(300 * SEC - 1, 0);
    assert!(!failed(&mut f), "not before the attempt's deadline");
    f.drive(300 * SEC, 0);
    assert!(
        failed(&mut f),
        "cut at 300s from the attempt's start, not from the send"
    );
}

/// The request bytes one emitted message puts on the wire, on HTTP/1.1.
fn h1_wire(message: &[u8]) -> String {
    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H1, posture(30), 0).expect("dial");
    f.drive(0, 0);
    f.emit(1, message, true, 0, 0).expect("emit");
    f.drive(0, 0);
    String::from_utf8_lossy(&f.take_wire(usize::MAX)).into_owned()
}

#[test]
fn the_door_adds_no_line_to_the_head_it_is_handed() {
    let bare = h1_wire(b"GET /x HTTP/1.1\r\nx-a: 1\r\n\r\n");
    let lower = bare.to_ascii_lowercase();
    assert!(
        lower.starts_with("get /x http/1.1\r\nx-a: 1\r\n"),
        "{bare:?}"
    );
    assert!(!lower.contains("accept:"), "no accept was handed: {bare:?}");
    assert!(!lower.contains("host:"), "no host was handed: {bare:?}");
    let handed = h1_wire(b"GET /x HTTP/1.1\r\nx-a: 1\r\naccept: */*\r\nhost: 127.0.0.1:9\r\n\r\n");
    assert!(
        handed
            .to_ascii_lowercase()
            .contains("x-a: 1\r\naccept: */*\r\nhost: 127.0.0.1:9\r\n"),
        "the handed head, as handed: {handed:?}"
    );
}

/// What one emit of `message` on `stream` puts on the wire.
fn sent(f: &mut Framing, stream: u64, message: &[u8]) -> String {
    f.emit(stream, message, true, 0, 0).expect("emit");
    f.drive(0, 0);
    String::from_utf8_lossy(&f.take_wire(usize::MAX)).into_owned()
}

/// The far end answers the request in flight, whole, so the line is free for the next one.
fn answered(f: &mut Framing) {
    f.ingest(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false);
    f.drive(0, 0);
    f.pieces().clear();
}

/// A later request on a pooled connection uses its stated target.
#[test]
fn a_pooled_lines_later_request_goes_where_it_says_not_where_the_line_was_dialled() {
    let mut f = Framing::dial("http://127.0.0.1:9/card", Proto::H1, posture(30), 0).expect("dial");
    f.drive(0, 0);
    let unnamed = crate::transport::render_envelope(&[("method", b"GET".as_slice())], b"").unwrap();
    let first = sent(&mut f, 1, &unnamed);
    assert!(
        first.starts_with("GET /card HTTP/1.1\r\n"),
        "the first request names no target: the dial's own path: {first:?}"
    );
    answered(&mut f);
    let root = crate::transport::render_envelope(
        &[
            ("method", b"POST".as_slice()),
            ("path", b"/".as_slice()),
            ("content-length", b"2".as_slice()),
        ],
        b"{}",
    )
    .unwrap();
    let second = sent(&mut f, 2, &root);
    assert!(
        second.starts_with("POST / HTTP/1.1\r\n"),
        "a stated `/` on the pooled line goes to `/`: {second:?}"
    );
    answered(&mut f);
    let third = sent(&mut f, 3, &unnamed);
    assert!(
        third.starts_with("GET / HTTP/1.1\r\n"),
        "a later request naming no target goes to `/`, not the dial's path: {third:?}"
    );
}

#[test]
fn an_ipv4_spelling_goes_out_as_the_address_it_names() {
    for (dial, host) in [
        ("http://127.1:9", "127.0.0.1:9"),
        ("http://2130706433:9", "127.0.0.1:9"),
        ("http://0x7f000001:9", "127.0.0.1:9"),
        ("http://16909060:9", "1.2.3.4:9"),
        ("http://localhost:9", "localhost:9"),
        ("http://127.0.0.1:9", "127.0.0.1:9"),
    ] {
        let stated = client_defaults(&dial.parse().expect("a URL"));
        assert!(
            stated.contains(&format!("host: {host}\r\n")),
            "{dial}: {stated:?}"
        );
    }
}

/// DNS hosts are sent in lowercase, matching the 1.5.5 client.
#[test]
fn a_dns_host_goes_out_lower_case() {
    let target: http::Uri = "http://API.Example.com:8080/x".parse().expect("uri");
    let lines = crate::door::engine::client_defaults(&target);
    assert!(
        lines.contains("host: api.example.com:8080\r\n"),
        "{lines:?}"
    );
}

/// What one emit of an envelope rendered by `encode` does on a fresh HTTP/1.1 framing whose body
/// cap is `cap`: the emit's answer and the bytes the connection wrote.
fn rendered_and_sent(
    cap: usize,
    fields: &[(&str, &[u8])],
    body: &[u8],
) -> (Result<(), Failure>, Vec<u8>) {
    let capped = Posture {
        max_body_bytes: cap,
        ..posture(30)
    };
    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H1, capped, 0).expect("dial");
    f.drive(0, 0);

    let len = body.len().to_string();
    let mut stated = fields.to_vec();
    if !body.is_empty() {
        stated.push(("content-length", len.as_bytes()));
    }
    let message = crate::transport::render_envelope(&stated, body).expect("render");
    let r = f.emit(1, &message, true, 0, 0);
    f.drive(0, 0);
    (r, f.take_wire(usize::MAX))
}

/// `limits.request_body_max_bytes` caps the body; a body at the cap still carries its head.
#[test]
fn a_request_body_at_the_cap_goes_out_with_its_head() {
    let fields: &[(&str, &[u8])] = &[
        ("method", b"POST"),
        ("path", b"/v1/x"),
        ("content-type", b"application/json"),
    ];
    let (r, wire) = rendered_and_sent(16, fields, &[b'x'; 16]);
    assert!(r.is_ok(), "a body at the cap is carried: {r:?}");
    let wire = String::from_utf8_lossy(&wire).into_owned();
    assert!(wire.starts_with("POST /v1/x HTTP/1.1\r\n"), "{wire:?}");
    assert!(wire.ends_with("\r\n\r\nxxxxxxxxxxxxxxxx"), "{wire:?}");
    let (r, _) = rendered_and_sent(16, fields, &[b'x'; 17]);
    assert!(r.is_err(), "a body one byte over the cap is refused");
}

/// A chunked request body is held to `limits.request_body_max_bytes`.
#[test]
fn a_chunked_request_body_is_held_to_the_cap() {
    let chunked = |n: usize| {
        let mut m = b"POST /v1/x HTTP/1.1\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
        m.extend_from_slice(format!("{n:x}\r\n").as_bytes());
        m.extend(std::iter::repeat_n(b'x', n));
        m.extend_from_slice(b"\r\n0\r\n\r\n");
        m
    };
    let send = |message: &[u8]| {
        let capped = Posture {
            max_body_bytes: 16,
            ..posture(30)
        };
        let mut f = Framing::dial("http://127.0.0.1:9", Proto::H1, capped, 0).expect("dial");
        f.drive(0, 0);
        let r = f.emit(1, message, true, 0, 0);
        f.drive(0, 0);
        let wire = String::from_utf8_lossy(&f.take_wire(usize::MAX)).to_ascii_lowercase();
        (r, wire)
    };
    let (at, wire) = send(&chunked(16));
    assert!(at.is_ok(), "a chunked body at the cap is carried: {at:?}");
    assert!(wire.starts_with("post /v1/x http/1.1\r\n"), "{wire:?}");
    assert!(wire.contains("content-length: 16\r\n"), "{wire:?}");
    assert!(!wire.contains("transfer-encoding"), "{wire:?}");
    assert!(wire.ends_with("\r\n\r\nxxxxxxxxxxxxxxxx"), "{wire:?}");
    let (over, _) = send(&chunked(17));
    assert!(
        over.is_err(),
        "a chunked body one byte over the cap is refused"
    );
}

/// Bytes beyond the stated request length are refused before transmission.
#[test]
fn bytes_past_the_stated_length_are_refused_and_nothing_goes_out() {
    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H1, posture(30), 0).expect("dial");
    f.drive(0, 0);
    let r = f.emit(
        1,
        b"POST /x HTTP/1.1\r\ncontent-length: 2\r\n\r\nhiEXTRA",
        true,
        0,
        0,
    );
    f.drive(0, 0);
    let wire = f.take_wire(usize::MAX);
    assert!(
        r.is_err(),
        "bytes past the stated length are refused: {r:?}"
    );
    assert!(
        wire.is_empty(),
        "nothing of the refused message reaches the wire: {:?}",
        String::from_utf8_lossy(&wire)
    );
}

/// The HTTP/2 frame types in `wire` (no connection preface): what a connection wrote.
fn h2_frame_types(wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 9 <= wire.len() {
        let len =
            usize::from(wire[i]) << 16 | usize::from(wire[i + 1]) << 8 | usize::from(wire[i + 2]);
        out.push(wire[i + 3]);
        i += 9 + len;
    }
    out
}

/// Remaining pieces of a refused HTTP/2 request cannot start a fresh request.
#[test]
fn a_refused_h2_stream_reads_no_fresh_request_from_the_rest_of_its_message() {
    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H2, posture(30), 0).expect("dial");
    f.drive(0, 0);

    f.ingest(&h2(4, 0, 0, &[]), false);
    f.drive(0, 0);
    let _preface = f.take_wire(usize::MAX);

    let r = f.emit(
        1,
        b"POST /x HTTP/1.1\r\ncontent-length: 2\r\n\r\nhiX",
        false,
        0,
        0,
    );
    f.drive(0, 0);
    assert!(
        r.is_ok(),
        "an h2 stream's refusal is a failure piece: {r:?}"
    );
    assert!(
        f.pieces().iter().any(|p| p.stream == 1 && p.failed),
        "stream 1 is refused"
    );
    f.pieces().clear();

    let _ = f.emit(
        1,
        b"GET /never-authed HTTP/1.1\r\nx-injected: 1\r\n\r\n",
        true,
        0,
        0,
    );
    f.drive(0, 0);
    let wire = f.take_wire(usize::MAX);
    assert!(
        !h2_frame_types(&wire).contains(&1),
        "no HEADERS frame goes out for the rest of a refused message: {:?}",
        String::from_utf8_lossy(&wire)
    );

    let r = f.emit(
        5,
        b"POST /x HTTP/1.1\r\ncontent-length: 9\r\n\r\nhi",
        true,
        0,
        0,
    );
    f.drive(0, 0);
    assert!(r.is_ok(), "{r:?}");
    assert!(
        f.pieces().iter().any(|p| p.stream == 5 && p.failed),
        "a message that ends short of its stated length is refused"
    );
    assert!(
        !h2_frame_types(&f.take_wire(usize::MAX)).contains(&1),
        "and nothing of it goes out"
    );

    f.emit(3, b"GET /ok HTTP/1.1\r\n\r\n", true, 0, 0)
        .expect("emit");
    f.drive(0, 0);
    assert!(
        h2_frame_types(&f.take_wire(usize::MAX)).contains(&1),
        "a fresh stream's request goes out"
    );
}

/// Refusing an HTTP/1 request drops its exchange and fails the framing.
#[test]
fn a_refused_h1_request_drops_its_exchange_and_fails_the_framing() {
    for message in [
        &b"POST /x HTTP/1.1\r\ncontent-length: 7\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"[..],
        b"POST /x HTTP/1.1\r\ncontent-length: 2\r\n\r\nhiEXTRA",
    ] {
        let mut f = Framing::dial("http://127.0.0.1:9", Proto::H1, posture(30), 0).expect("dial");
        f.drive(0, 0);
        let r = f.emit(1, message, true, 0, 0);
        assert!(r.is_err(), "refused: {r:?}");
        assert!(f.exchanges.is_empty(), "the refused exchange is dropped");
        assert!(f.failure().is_some(), "the framing is failed");
        f.drive(0, 0);
        assert!(f.take_wire(usize::MAX).is_empty(), "nothing goes out");
    }
}

/// Field values retain their wire bytes, including obs-text, as in hyper's 1.5.5 rendering.
#[test]
fn an_obs_text_field_value_goes_out_byte_for_byte() {
    let (r, wire) = rendered_and_sent(
        1024,
        &[
            ("method", b"GET"),
            ("path", b"/x"),
            ("x-name", b"caf\xe9 \x80\xff"),
        ],
        b"",
    );
    assert!(r.is_ok(), "an obs-text value is carried: {r:?}");
    let needle = b"x-name: caf\xe9 \x80\xff\r\n";
    assert!(
        wire.windows(needle.len()).any(|w| w == needle),
        "{:?}",
        String::from_utf8_lossy(&wire)
    );
}

/// Dial authorities use the same normalization as the 1.5.5 URL parser.
#[test]
fn the_dial_authority_is_normalised_as_1_5_5_normalised_it() {
    for (dial, authority) in [
        ("http://API.Example.COM:80/x", "api.example.com"),
        ("https://API.Example.COM:443/x", "api.example.com"),
        ("https://API.Example.COM:8443/x", "api.example.com:8443"),
        ("http://127.1:80/x", "127.0.0.1"),
        ("http://Peer.Test:8080/x", "peer.test:8080"),
    ] {
        let uri = canonical_host(dial.parse().expect("a URL"));
        assert_eq!(
            uri.authority().map(http::uri::Authority::as_str),
            Some(authority),
            "{dial}"
        );
        assert!(
            client_defaults(&dial.parse().expect("a URL"))
                .contains(&format!("host: {authority}\r\n")),
            "{dial}: the host line is the same string"
        );
    }
}

#[test]
fn the_wire_head_is_the_head_the_auth_saw() {
    let seen: &[(&str, &[u8])] = &[
        ("method", b"POST"),
        ("path", b"/v1/x"),
        ("content-type", b"application/json"),
        ("accept", b"*/*"),
        ("host", b"127.0.0.1:9"),
        ("content-length", b"2"),
    ];
    let message = crate::transport::render_envelope(seen, b"hi").expect("render");
    let text = String::from_utf8_lossy(&message).to_ascii_lowercase();
    assert_eq!(text.matches("content-length:").count(), 1, "{text:?}");
    let wire = h1_wire(&message);
    let head: Vec<&str> = wire
        .split("\r\n\r\n")
        .next()
        .expect("a head")
        .split("\r\n")
        .skip(1)
        .collect();
    assert_eq!(
        head,
        [
            "content-type: application/json",
            "accept: */*",
            "host: 127.0.0.1:9",
            "content-length: 2"
        ],
        "the wire head is the head the auth saw: {wire:?}"
    );
    assert!(
        crate::transport::render_envelope(&seen[..5], b"hi").is_err(),
        "a body with no stated length is refused"
    );

    let get: &[(&str, &[u8])] = &[
        ("method", b"GET"),
        ("path", b"/x"),
        ("host", b"127.0.0.1:9"),
    ];
    let bare = h1_wire(&crate::transport::render_envelope(get, b"").expect("render"));
    assert!(
        !bare.to_ascii_lowercase().contains("content-length"),
        "{bare:?}"
    );
}

/// What an HTTP/2 far end reads off `wire`, a client connection's bytes: its first request's
/// field lines in order, pseudo-fields aside, and its `:authority`.
fn h2_far_end_reads(wire: Vec<u8>) -> (Vec<(String, String)>, String) {
    use tokio::io::AsyncWriteExt;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let (mut client, server) = tokio::io::duplex(1 << 20);
        client.write_all(&wire).await.expect("the wire");
        let mut conn = h2::server::handshake(server).await.expect("handshake");
        let (req, _answer) = conn
            .accept()
            .await
            .expect("a request")
            .expect("an HTTP/2 request");
        let lines = req
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_owned(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let authority = req.uri().authority().map(ToString::to_string);
        drop(client);
        (lines, authority.unwrap_or_default())
    })
}

#[test]
fn the_head_on_the_wire_is_every_line_the_auth_saw() {
    let seen: &[(&str, &[u8])] = &[
        ("method", b"POST"),
        ("path", b"/v1/x"),
        ("authorization", b"Bearer signed-over-the-whole-head"),
        ("content-type", b"application/json"),
        ("x-plane", b"1"),
        ("accept", b"*/*"),
        ("host", b"127.0.0.1:9"),
        ("content-length", b"2"),
    ];
    let lines: Vec<(String, String)> = seen[2..]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), String::from_utf8_lossy(v).into_owned()))
        .collect();
    let message = crate::transport::render_envelope(seen, b"hi").expect("render");

    let wire = h1_wire(&message);
    let head: Vec<(String, String)> = wire
        .split("\r\n\r\n")
        .next()
        .expect("a head")
        .split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_owned()))
        .collect();
    assert_eq!(
        head, lines,
        "h1: the wire head is every line the auth saw, and no other"
    );

    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H2, posture(30), 0).expect("dial");
    f.drive(0, 0);
    let mut wire = f.take_wire(usize::MAX);
    f.ingest(&h2(4, 0, 0, &[]), false);
    f.drive(0, 0);
    f.emit(1, &message, true, 0, 0).expect("emit");
    f.drive(0, 0);
    wire.extend(f.take_wire(usize::MAX));
    let (got, authority) = h2_far_end_reads(wire);
    let want: Vec<(String, String)> = lines.iter().filter(|(k, _)| k != "host").cloned().collect();
    assert_eq!(
        got, want,
        "h2: the field lines are every line the auth saw, and no other"
    );
    assert_eq!(
        authority, "127.0.0.1:9",
        "h2: the auth's host line is the :authority"
    );
}

/// A refused HTTP/1 emit fails the framing and retains no exchange.
#[test]
fn a_refused_h1_emit_fails_the_framing_and_keeps_nothing() {
    let capped = Posture {
        max_body_bytes: 4,
        ..posture(30)
    };
    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H1, capped, 0).expect("dial");
    f.drive(0, 0);
    let r = f.emit(
        1,
        b"POST /x HTTP/1.1\r\ncontent-length: 9\r\n\r\n123456789",
        true,
        0,
        0,
    );
    assert!(r.is_err(), "a body over the cap is refused");
    assert!(
        f.failure().is_some(),
        "the refusal fails the HTTP/1.1 framing"
    );
    assert!(
        f.exchanges.is_empty(),
        "nothing of the refused message is kept"
    );
}

/// Request trailer fields are kept separate from the header section, as RFC 9110 requires.
#[test]
fn a_request_trailer_never_joins_the_header_section() {
    let wire = h1_wire(
        b"POST /x HTTP/1.1\r\nhost: 127.0.0.1:9\r\ntransfer-encoding: chunked\r\n\r\n\
          3\r\nabc\r\n0\r\nhost: elsewhere\r\nconnection: close\r\nx-t: 1\r\n\r\n",
    );
    let lower = wire.to_ascii_lowercase();
    assert!(lower.starts_with("post /x http/1.1\r\n"), "{wire:?}");
    assert_eq!(lower.matches("\r\nhost:").count(), 1, "{wire:?}");
    assert!(lower.contains("host: 127.0.0.1:9\r\n"), "{wire:?}");
    assert!(!lower.contains("elsewhere"), "{wire:?}");
    assert!(!lower.contains("connection: close"), "{wire:?}");
    assert!(!lower.contains("x-t:"), "{wire:?}");
    assert!(lower.ends_with("\r\n\r\nabc"), "{wire:?}");
}

/// A request target outside origin form is refused rather than rewritten.
#[test]
fn a_target_not_in_origin_form_is_refused_not_rewritten() {
    for target in ["?a=1", "#f", "v1/chat", "http://other/x", "*"] {
        let message = format!("GET {target} HTTP/1.1\r\n\r\n");
        let mut f = Framing::dial("http://127.0.0.1:9", Proto::H1, posture(30), 0).expect("dial");
        f.drive(0, 0);
        let r = f.emit(1, message.as_bytes(), true, 0, 0);
        f.drive(0, 0);
        let wire = String::from_utf8_lossy(&f.take_wire(usize::MAX)).into_owned();
        assert!(r.is_err(), "h1 {target}: refused: {wire:?}");
        assert!(
            !wire.contains("HTTP/1.1"),
            "h1 {target}: nothing sent: {wire:?}"
        );

        let mut f = Framing::dial("http://127.0.0.1:9", Proto::H2, posture(30), 0).expect("dial");
        f.drive(0, 0);
        f.emit(1, message.as_bytes(), true, 0, 0)
            .expect("h2 answers per stream");
        assert!(
            f.pieces().iter().any(|p| p.stream == 1 && p.failed),
            "h2 {target}: the stream fails at its emit"
        );
        assert!(f.exchanges.is_empty(), "h2 {target}: nothing kept");
    }
    let ok = h1_wire(b"GET /v1/chat?a=1 HTTP/1.1\r\n\r\n");
    assert!(ok.starts_with("GET /v1/chat?a=1 HTTP/1.1\r\n"), "{ok:?}");
}

/// The body bytes queued in `out` on stream 1.
fn queued(f: &mut Framing) -> usize {
    f.pieces()
        .iter()
        .filter(|p| p.stream == 1 && !p.fields)
        .map(|p| p.bytes.len())
        .sum()
}

/// HTTP/2 body reads advance only as far as the host has consumed.
#[test]
fn an_h2_body_is_pulled_only_as_far_as_the_host_has_taken() {
    let mut f = asked(Proto::H2, 300);
    let frame = vec![b'x'; 16_000];
    let mut far = h2(4, 0, 0, &[]);
    far.extend(h2(1, 0x4, 1, &[0x88]));
    for _ in 0..4 {
        far.extend(h2(0, 0, 1, &frame));
    }
    f.ingest(&far, false);
    f.drive(SEC, 0);
    let held = queued(&mut f);

    assert!(
        held <= 48 * 1024,
        "{held} body bytes queued for a host that has taken none"
    );
    let mut seen = 0;
    for _ in 0..16 {
        seen += body(&mut f).0.len();
        if seen == 4 * 16_000 {
            break;
        }
        assert!(
            f.next_deadline().is_some(),
            "a held stream asks to be called again once the host has taken its bytes"
        );
        f.drive(SEC, 0);
    }
    assert_eq!(seen, 4 * 16_000, "the whole body arrives");
}

/// An `sse` dial writes the same wire bytes as its `http` equivalent.
#[test]
fn an_sse_dial_puts_its_http_twins_bytes_on_the_wire() {
    let message =
        b"GET /events?alt=sse HTTP/1.1\r\naccept: text/event-stream\r\nhost: peer.test\r\n\r\n";
    for (label, proto) in [("h1", Proto::H1), ("h2", Proto::H2)] {
        let wire = |target: &str| {
            let mut f = Framing::dial(target, proto, posture(30), 0).expect("dial");
            f.drive(0, 0);
            let mut wire = f.take_wire(usize::MAX);
            if proto == Proto::H2 {
                f.ingest(&h2(4, 0, 0, &[]), false);
                f.drive(0, 0);
                wire.extend(f.take_wire(usize::MAX));
            }
            f.emit(1, message, true, 0, 0).expect("emit");
            f.drive(0, 0);
            wire.extend(f.take_wire(usize::MAX));
            wire
        };
        assert_eq!(
            wire("sse://peer.test:80/events"),
            wire("http://peer.test:80/events"),
            "{label}"
        );
    }
}

/// A framing that fails in the same drive that queued output (a body shorter than its declared
/// length, the far end closing) states the failure on the stream after what was handed up: the
/// host never calls a connection again once it ended, so the failure text rides a piece.
#[test]
fn a_framing_failing_with_output_owed_fails_each_live_stream_after_it() {
    let mut f = asked(Proto::H1, 300);
    f.ingest(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nhello", true);
    f.drive(0, 0);
    let why = f.failure().expect("the framing failed").0.clone();
    assert!(why.contains("error reading a body"), "{why}");
    let ps: Vec<_> = f.pieces().iter().filter(|p| p.stream == 1).collect();
    let last = ps.last().expect("pieces on stream 1");
    assert!(last.failed, "the last piece is the failure");
    assert!(
        String::from_utf8_lossy(&last.bytes).contains("error reading a body"),
        "the failure piece carries the text"
    );
    assert!(ps.iter().all(|p| !p.end), "the stream did not end whole");
    assert_eq!(ps.iter().filter(|p| p.failed).count(), 1, "stated once");
    assert_eq!(body(&mut f).0, b"hello", "the body went up before it");
}

/// The request timeout preserves body data queued before the deadline and fails after it.
#[test]
fn a_request_timeout_with_body_queued_fails_the_stream_after_it() {
    let mut f = asked(Proto::H1, 1);
    f.ingest(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nhello", false);
    f.drive(SEC - 1, 0);
    assert!(
        f.failure().is_none(),
        "not expired while the body is queued"
    );
    assert!(
        f.pieces().iter().any(|p| p.bytes == b"hello"[..]),
        "body output is owed before the deadline"
    );
    f.drive(SEC, 0);
    assert!(f.failure().is_some(), "the framing failed");
    let ps: Vec<_> = f.pieces().iter().filter(|p| p.stream == 1).collect();
    let last = ps.last().expect("pieces on stream 1");
    assert!(last.failed, "the last piece is the failure");
    assert!(ps.iter().all(|p| !p.end));
    assert_eq!(ps.iter().filter(|p| p.failed).count(), 1, "stated once");
    assert_eq!(body(&mut f), (b"hello".to_vec(), false));
}

/// A ready response first polled at the deadline cannot outrun the attempt's clock.
#[test]
fn a_request_timeout_precedes_ready_response_data() {
    let mut f = asked(Proto::H1, 1);
    f.ingest(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello", false);
    f.drive(SEC, 0);
    assert_eq!(
        f.failure().expect("the framing failed").0,
        "the request timeout passed before the response was whole"
    );
    assert!(f.pieces().is_empty(), "no expired response is handed up");
}

/// With nothing owed, no piece is pushed: the door answers FAILED at once.
#[test]
fn a_framing_failing_with_nothing_owed_pushes_no_failure_piece() {
    let mut f = asked(Proto::H1, 5);
    f.ingest(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n",
        false,
    );
    f.drive(SEC, 0);
    assert_eq!(body(&mut f).0, b"hello");
    f.drive(5 * SEC, 0);
    assert!(f.failure().is_some(), "the framing failed");
    assert!(
        f.pieces().iter().all(|p| !p.failed),
        "no failure piece: nothing was owed"
    );
}

/// A refused request message names its cause.
#[test]
fn a_refused_request_message_names_its_cause() {
    let capped = Posture {
        max_body_bytes: 4,
        ..posture(30)
    };
    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H1, capped, 0).expect("dial");
    f.drive(0, 0);
    let over = f
        .emit(
            1,
            b"POST /x HTTP/1.1\r\ncontent-length: 9\r\n\r\n123456789",
            false,
            0,
            0,
        )
        .expect_err("a body over the cap is refused");
    assert!(over.0.contains("body cap"), "{over:?}");

    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H1, posture(30), 0).expect("dial");
    f.drive(0, 0);
    let target = f
        .emit(1, b"GET v1/chat HTTP/1.1\r\n\r\n", false, 0, 0)
        .expect_err("a target not in origin form is refused");
    assert!(target.0.contains("origin form"), "{target:?}");

    assert!(!target.0.contains("v1/chat"), "{target:?}");

    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H1, posture(30), 0).expect("dial");
    f.drive(0, 0);
    let keyed = f
        .emit(1, b"GET v1/chat?key=SECRET HTTP/1.1\r\n\r\n", false, 0, 0)
        .expect_err("a target not in origin form is refused");
    assert!(!keyed.0.contains("v1/chat"), "{keyed:?}");
    assert!(!keyed.0.contains("SECRET"), "{keyed:?}");
}

/// Failure text exposes no byte of the dial target or request path.
#[test]
fn a_failure_text_repeats_no_byte_of_the_dial_or_the_path() {
    let Err(dial) = Framing::dial("http://SECRETD host/", Proto::H1, posture(30), 0) else {
        panic!("a dial that is not a URI is refused");
    };
    assert!(!dial.0.contains("SECRETD"), "{dial:?}");
    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H1, posture(30), 0).expect("dial");
    f.drive(0, 0);
    let path = f
        .emit(1, b"GET v1/SECRETP HTTP/1.1\r\n\r\n", false, 0, 0)
        .expect_err("a target not in origin form is refused");
    assert!(!path.0.contains("SECRETP"), "{path:?}");
}

/// A failed first request leaves the dial URI's path available for the next request.
#[test]
fn a_first_request_that_fails_to_build_keeps_the_dial_path_for_the_next() {
    let unnamed = crate::transport::render_envelope(&[("method", b"GET".as_slice())], b"").unwrap();
    let dial = || {
        let mut f =
            Framing::dial("http://127.0.0.1:9/card", Proto::H2, posture(30), 0).expect("dial");
        f.drive(0, 0);
        f.take_wire(usize::MAX);
        f
    };

    let mut reference = dial();
    reference.emit(3, &unnamed, false, 0, 0).expect("emit");
    reference.drive(0, 0);
    let expected = reference.take_wire(usize::MAX);
    assert!(!expected.is_empty(), "the reference request went out");

    let mut f = dial();
    f.emit(1, b"GET /x HTTP/1.1\r\nx-a: \x01\r\n\r\n", false, 0, 0)
        .expect("h2 answers per stream");
    assert!(
        f.pieces().iter().any(|p| p.stream == 1 && p.failed),
        "the first request fails to build"
    );
    f.emit(3, &unnamed, false, 0, 0).expect("emit");
    f.drive(0, 0);
    assert_eq!(
        f.take_wire(usize::MAX),
        expected,
        "the next request naming no target goes to the dial's path"
    );
}

/// A `Transfer-Encoding` response reports no declared length, as RFC 9112 requires.
#[test]
fn a_transfer_encoding_answer_states_no_declared_length() {
    let mut f = asked(Proto::H1, 300);
    f.ingest(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ncontent-length: 50000000\r\n\r\n\
          5\r\nhello\r\n0\r\n\r\n",
        false,
    );
    f.drive(SEC, 0);
    assert_eq!(declared(&mut f), Some(None), "chunked beats content-length");
}

/// The head allowance bounds the complete request head.
#[test]
fn a_request_head_over_its_allowance_is_refused() {
    let mut head = b"GET /x HTTP/1.1\r\n".to_vec();
    while head.len() <= HEAD_MAX_BYTES {
        head.extend_from_slice(b"x-pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    let mut open = head.clone();
    let mut whole = head;
    whole.extend_from_slice(b"\r\n");

    for (what, message) in [("terminated", &mut whole), ("unterminated", &mut open)] {
        let mut f = Framing::dial("http://127.0.0.1:9", Proto::H1, posture(30), 0).expect("dial");
        f.drive(0, 0);
        let r = f.emit(1, message, false, 0, 0).expect_err(what);
        assert!(
            r.0.contains("request head over its allowance"),
            "{what}: {r:?}"
        );
        assert!(
            f.failure().is_some(),
            "{what}: the refusal fails the framing"
        );
    }
}

/// A framing with one `method` request sent on stream 1, the far end not yet heard from.
fn asked_with(proto: Proto, method: &str) -> Framing {
    let mut f = Framing::dial("http://127.0.0.1:9", proto, posture(300), 0).expect("dial");
    f.drive(0, 0);
    let message = format!("{method} /x HTTP/1.1\r\n\r\n");
    f.emit(1, message.as_bytes(), true, 0, 0).expect("emit");
    f.drive(0, 0);
    assert!(!f.take_wire(usize::MAX).is_empty(), "the request went out");
    f
}

/// Responses that carry no body report no declared body length.
#[test]
fn an_answer_with_no_body_states_no_declared_length() {
    for (method, head) in [
        (
            "HEAD",
            &b"HTTP/1.1 200 OK\r\ncontent-length: 5368709120\r\n\r\n"[..],
        ),
        (
            "GET",
            b"HTTP/1.1 304 Not Modified\r\ncontent-length: 5\r\n\r\n",
        ),
        (
            "GET",
            b"HTTP/1.1 204 No Content\r\ncontent-length: 5\r\n\r\n",
        ),
    ] {
        let mut f = asked_with(Proto::H1, method);
        f.ingest(head, false);
        f.drive(SEC, 0);
        assert_eq!(
            declared(&mut f),
            Some(None),
            "{method} {:?}: no body, so no declared length",
            String::from_utf8_lossy(&head[..12])
        );
    }
    let mut f = asked_with(Proto::H2, "HEAD");
    let mut block = vec![0x88];
    block.extend(literal("content-length", "5368709120"));
    let mut far = h2(4, 0, 0, &[]);
    far.extend(h2(1, 0x4 | 0x1, 1, &block));
    f.ingest(&far, false);
    f.drive(SEC, 0);
    assert_eq!(declared(&mut f), Some(None), "h2 HEAD: no declared length");

    let mut f = asked_with(Proto::H1, "GET");
    f.ingest(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", false);
    f.drive(SEC, 0);
    assert_eq!(
        declared(&mut f),
        Some(Some(0)),
        "an empty body's length stands"
    );
}

/// Dropping an HTTP/2 framing releases its client connection.
#[test]
fn a_dropped_h2_framing_frees_its_connection() {
    let f = asked(Proto::H2, 300);
    let task = Arc::downgrade(&f.conn_err);
    drop(f);
    assert!(
        task.upgrade().is_none(),
        "the connection task went with the framing"
    );
}

/// A connection failure does not report a second failure for an already refused stream.
#[test]
fn a_connection_failure_states_no_second_failure_on_a_refused_stream() {
    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H2, posture(30), 0).expect("dial");
    f.drive(0, 0);
    f.ingest(&h2(4, 0, 0, &[]), false);
    f.drive(0, 0);
    f.emit(1, b"GET /x HTTP/1.1\r\n\r\n", true, 0, 0)
        .expect("emit");
    f.drive(0, 0);

    f.emit(
        3,
        b"POST /x HTTP/1.1\r\ncontent-length: 2\r\n\r\nhiX",
        false,
        0,
        0,
    )
    .expect("an h2 stream's refusal is a failure piece");

    f.ingest(&h2(0, 0, 0, b"x"), false);
    f.drive(SEC, 0);
    let failed_on = |s: u64, f: &mut Framing| {
        f.pieces()
            .iter()
            .filter(|p| p.stream == s && p.failed)
            .count()
    };
    assert_eq!(failed_on(1, &mut f), 1, "the live stream is told once");
    assert_eq!(failed_on(3, &mut f), 1, "the refused stream is told once");
}

#[test]
fn ipv6_authorities_use_the_url_serialization_before_auth_and_on_both_wires() {
    for (dial, authority) in [
        ("https://[0:0:0:0:0:0:0:1]:443/x", "[::1]"),
        (
            "https://[2001:0DB8:0:0:0:1:0:1]:8443/x",
            "[2001:db8::1:0:1]:8443",
        ),
        ("http://[2001:0:0:1:0:0:1:1]/x", "[2001::1:0:0:1:1]"),
        ("https://[::FFFF:192.0.2.1]/x", "[::ffff:c000:201]"),
        ("http://[0:0:0:0:0:0:0:0]/x", "[::]"),
    ] {
        assert_eq!(
            canonical_host(dial.parse().unwrap())
                .authority()
                .unwrap()
                .as_str(),
            authority
        );
        assert_eq!(
            client_defaults(&dial.parse().unwrap()),
            format!("accept: */*\r\nhost: {authority}\r\n")
        );
        for proto in [Proto::H1, Proto::H2] {
            let framing = Framing::dial(dial, proto, posture(30), 0).unwrap();
            assert_eq!(framing.dial.authority().unwrap().as_str(), authority);
        }
    }
}

#[test]
fn a_task_spawned_in_the_last_round_runs_without_an_unrelated_host_wake() {
    let io = HostIo::new(0);
    let tasks = Tasks::default();
    let ran = Arc::new(AtomicBool::new(false));
    let child_ran = Arc::clone(&ran);
    let spawn = tasks.spawner();
    tasks.spawner().execute(async move {
        spawn.execute(async move {
            child_ran.store(true, Ordering::Release);
        });
    });
    io.rounds(|cx| {
        tasks.run(cx);
        Ok::<(), Failure>(())
    })
    .unwrap();
    assert!(
        ran.load(Ordering::Acquire),
        "the spawned child is driven on the same host operation"
    );
}

#[test]
fn queued_request_body_ownership_is_wiped_when_the_framing_is_dropped() {
    for chunked in [false, true] {
        crate::wipe_probe::Probe::run(b"request-secret", || {
            let mut framing =
                Framing::dial("http://peer.test/", Proto::H2, posture(30), 0).unwrap();
            let request: &[u8] = if chunked {
                b"POST / HTTP/1.1\r\nhost: peer.test\r\ntransfer-encoding: chunked\r\n\r\ne\r\nrequest-secret\r\n0\r\n\r\n"
            } else {
                b"POST / HTTP/1.1\r\nhost: peer.test\r\ncontent-length: 14\r\n\r\nrequest-secret"
            };
            framing.emit(1, request, true, 0, 0).unwrap();
            assert!(matches!(framing.exchanges[0], Stage::Queued(..)));
            drop(framing);
        })
        .assert_wiped(&[if chunked {
            "chunk decoded"
        } else {
            "queued request body"
        }]);
    }
}

#[test]
fn an_incomplete_request_arms_and_obeys_its_timeout() {
    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H1, posture(1), 0).unwrap();
    f.emit(
        1,
        b"POST / HTTP/1.1\r\ncontent-length: 10\r\n\r\nx",
        false,
        0,
        0,
    )
    .unwrap();
    assert!(f.next_deadline().is_some_and(|at| at <= SEC));
    f.drive(2 * SEC, 0);
    assert!(failed(&mut f));
}

#[test]
fn a_ready_response_cannot_bypass_an_expired_attempt() {
    let mut f = asked(Proto::H1, 1);
    f.ingest(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok", false);
    f.drive(2 * SEC, 0);
    assert!(failed(&mut f));
    assert!(!body(&mut f).1);
}

#[test]
fn an_expired_h2_request_discards_remaining_fragments_until_end() {
    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H2, posture(1), 0).unwrap();
    f.drive(0, 0);
    f.ingest(&h2(4, 0, 0, &[]), false);
    f.drive(0, 0);
    let _ = f.take_wire(usize::MAX);
    f.emit(
        1,
        b"POST / HTTP/1.1\r\ncontent-length: 1000\r\n\r\nx",
        false,
        0,
        0,
    )
    .unwrap();
    f.drive(2 * SEC, 0);
    assert!(matches!(f.exchanges[0], Stage::Refused));
    assert_eq!(f.pieces().iter().filter(|piece| piece.failed).count(), 1);
    f.emit(
        1,
        b"GET /never-authed HTTP/1.1\r\nx-injected: 1\r\n\r\n",
        true,
        2 * SEC,
        0,
    )
    .unwrap();
    f.drive(2 * SEC, 0);
    assert!(f.exchanges.is_empty());
    assert!(!h2_frame_types(&f.take_wire(usize::MAX)).contains(&1));
    assert_eq!(f.pieces().iter().filter(|piece| piece.failed).count(), 1);
}

/// LINT-RULES R27 `head-parsed-twice` (LR-126): an HTTP request head is parsed once per message,
/// however many `emit` calls it arrives in; the request built for the far end reads that parse.
#[test]
fn head_parsed_once() {
    let message: &[u8] =
        b"POST /x?q=1 HTTP/1.1\r\nHost: h\r\nx-one: 1\r\nContent-Length: 2\r\n\r\nhi";
    for cuts in [vec![message.len()], vec![5, 30, message.len()]] {
        let mut f = Framing::dial("http://127.0.0.1:9", Proto::H1, posture(30), 0).expect("dial");
        crate::raw::HEAD_PARSES.with(|n| n.set(0));
        let mut from = 0;
        for (i, to) in cuts.iter().enumerate() {
            f.emit(1, &message[from..*to], i + 1 == cuts.len(), 0, 0)
                .expect("emit");
            from = *to;
        }
        assert_eq!(
            crate::raw::HEAD_PARSES.with(std::cell::Cell::get),
            1,
            "one head, one parse (cuts {cuts:?})"
        );
        let Stage::Queued(request, _) = &f
            .exchanges
            .iter()
            .find(|(stream, _)| **stream == 1)
            .expect("the exchange")
            .1
        else {
            panic!("the request was not built")
        };
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(request.uri().path_and_query().unwrap().as_str(), "/x?q=1");
        assert_eq!(request.headers()["x-one"], "1");
    }
}

/// The HTTP/2 frames in `wire` as (type, flags, stream, payload), the client connection preface
/// skipped when `wire` starts with it.
fn h2_frames(wire: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let wire = wire.strip_prefix(PREFACE).unwrap_or(wire);
    let mut out = Vec::new();
    let mut i = 0;
    while i + 9 <= wire.len() {
        let len =
            usize::from(wire[i]) << 16 | usize::from(wire[i + 1]) << 8 | usize::from(wire[i + 2]);
        let stream =
            u32::from_be_bytes([wire[i + 5], wire[i + 6], wire[i + 7], wire[i + 8]]) & 0x7fff_ffff;
        let end = (i + 9 + len).min(wire.len());
        out.push((wire[i + 3], wire[i + 4], stream, wire[i + 9..end].to_vec()));
        i += 9 + len;
    }
    out
}

/// The posture the door dials with: its declared defaults, as `open` reads an empty settings blob.
fn door_posture() -> Posture {
    crate::door::read_settings(b"{}").expect("defaults").0
}

/// DD-82 (TRANSPORT-TLS T3): an HTTP/2 dial declares static flow-control windows, 1 MiB per
/// stream (`SETTINGS_INITIAL_WINDOW_SIZE`, id 4) and 4 MiB per connection (one `WINDOW_UPDATE` on
/// stream 0 raising 65 535 to 4 194 304), in place of hyper's adaptive (BDP) window.
#[test]
fn dial_sends_static_windows_settings() {
    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H2, door_posture(), 0).expect("dial");
    f.drive(0, 0);
    let mut wire = f.take_wire(usize::MAX);
    f.ingest(&h2(4, 0, 0, &[]), false);
    f.drive(0, 0);
    wire.extend(f.take_wire(usize::MAX));
    let frames = h2_frames(&wire);

    let settings = frames
        .iter()
        .position(|(ty, flags, _, _)| *ty == 4 && flags & 0x1 == 0)
        .expect("the dial sends its SETTINGS");
    let window = frames[settings]
        .3
        .as_chunks::<6>()
        .0
        .iter()
        .find(|p| u16::from_be_bytes([p[0], p[1]]) == 4)
        .map(|p| u32::from_be_bytes([p[2], p[3], p[4], p[5]]));
    assert_eq!(
        window,
        Some(1 << 20),
        "SETTINGS_INITIAL_WINDOW_SIZE is 1 MiB: {frames:?}"
    );

    let update = frames
        .iter()
        .position(|(ty, _, stream, _)| *ty == 8 && *stream == 0)
        .expect("the dial raises its connection window");
    assert!(update > settings, "the WINDOW_UPDATE follows the SETTINGS");
    let p = &frames[update].3;
    assert_eq!(
        u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff,
        (4 << 20) - 65_535,
        "the connection window is raised to 4 MiB"
    );
}

/// DD-82 (TRANSPORT-TLS T3): with static windows there is no BDP probe, so three full DATA
/// frames of a response (accepted: no GOAWAY or RST_STREAM goes out) draw no PING.
#[test]
fn dial_no_bdp_ping_after_three_frames() {
    let mut f = Framing::dial("http://127.0.0.1:9", Proto::H2, door_posture(), 0).expect("dial");
    f.drive(0, 0);
    f.ingest(&h2(4, 0, 0, &[]), false);
    f.drive(0, 0);
    f.emit(1, b"GET /x HTTP/1.1\r\n\r\n", true, 0, 0)
        .expect("emit");
    f.drive(0, 0);
    let sent = h2_frames(&f.take_wire(usize::MAX));
    assert!(
        sent.iter()
            .any(|(ty, _, stream, _)| *ty == 1 && *stream == 1),
        "the request went out: {sent:?}"
    );

    let mut far = h2(4, 0x1, 0, &[]);
    far.extend(h2(1, 0x4, 1, &[0x88]));
    for _ in 0..3 {
        far.extend(h2(0, 0, 1, &[b'x'; 16_384]));
    }
    f.ingest(&far, false);
    // The host takes what is queued between drives, so the body is never held (`BODY_HOLD`).
    let (mut b, mut wire) = (Vec::new(), Vec::new());
    for _ in 0..4 {
        f.drive(SEC, 0);
        b.extend(body(&mut f).0);
        wire.extend(f.take_wire(usize::MAX));
    }
    let after = h2_frames(&wire);

    assert_eq!(b.len(), 3 * 16_384, "the three frames reached the host");
    assert!(
        !after.iter().any(|(ty, _, _, _)| *ty == 7 || *ty == 3),
        "the connection took the frames (no GOAWAY or RST_STREAM): {after:?}"
    );
    assert!(
        !after.iter().any(|(ty, _, _, _)| *ty == 6),
        "no BDP PING after three DATA frames: {after:?}"
    );
}
