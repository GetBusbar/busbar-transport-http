// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SR6, THE HTTP/1.1 KEEP-ALIVE FAST PATH of the accepted side.
//!
//! * THE COST PIN: a warm kept-alive request takes no hub lock, spawns no task on the conn's executor and
//!   walks each head once (the request's bytes once, the engine's head records once), counted by the
//!   test-only counters in `hub::cost`.
//! * THE GOLDENS: every scenario below is driven, call for call and at the same stated times, on a session
//!   that serves with hyper (`hyper_only`, the serializer every conformance suite was pinned against) and
//!   on an ordinary session. Every answer must be the same record for record and byte for byte (the value
//!   of hyper's `date:` line aside, which is the wall clock): wire bytes, labels, end marks, events,
//!   WAKE_AT and CLOSE. Failures must be the same failure.

use busbar_plugin_abi::kinds::transport::transport::{
    CR_REVOKED, E_REFUSE_HEAD_SENT, SH_END_STREAM,
};
use busbar_plugin_abi::memio::records::piece;
use busbar_plugin_abi::records::{tag as generic, Records, Reply, U32Rec, Writer};

use crate::hub::cost;
use crate::server::ServerSession;

const HEAD: u32 = piece::HEAD;
const BODY: u32 = piece::BODY;
const TRAILERS: u32 = piece::TRAILERS;
const END: u32 = piece::END;
const RESET: u32 = piece::RESET;
const REFUSE: u32 = piece::REFUSE;
const CLOSE: u32 = piece::CLOSE;
const SECOND: u64 = 1_000_000_000;

const GET: &[u8] = b"GET /x/entries HTTP/1.1\r\nhost: peer.test\r\nauthorization: Bearer k\r\n\r\n";

/// A response head stating `status` and the given lines.
fn status(status: u32, lines: &[(&str, &str)]) -> Vec<u8> {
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
    w.as_bytes().to_vec()
}

/// Trailers: PAIR records.
fn pairs(lines: &[(&str, &str)]) -> Vec<u8> {
    let mut w = Reply::new();
    for (name, value) in lines {
        w.put_pair(generic::PAIR, name, value.as_bytes())
            .expect("pair");
    }
    w.as_bytes().to_vec()
}

/// One call as core makes it.
enum Call {
    Ingest(Vec<u8>),
    Eof,
    Timer,
    Idle,
    /// `(stream, pieces, arg, blobs)`.
    Emit(u64, u32, u32, Vec<Vec<u8>>),
}

fn ingest(bytes: &[u8]) -> Call {
    Call::Ingest(bytes.to_vec())
}

fn emit(stream: u64, pieces: u32, arg: u32, blobs: &[&[u8]]) -> Call {
    Call::Emit(
        stream,
        pieces,
        arg,
        blobs.iter().map(|b| b.to_vec()).collect(),
    )
}

/// An answer's records, the value of every `date:` line blanked (29 bytes, hyper's IMF-fixdate).
fn records(answer: &[u8]) -> Vec<(u16, Vec<u8>)> {
    Records::new(answer)
        .map(|rec| {
            let rec = rec.expect("an answer is well-formed records");
            let mut body = rec.body.to_vec();
            let needle = b"\r\ndate: ";
            let mut at = 0;
            while let Some(i) = body[at..]
                .windows(needle.len())
                .position(|w| w == needle)
                .map(|i| i + at)
            {
                let from = i + needle.len();
                let to = (from + 29).min(body.len());
                for b in &mut body[from..to] {
                    *b = b'X';
                }
                at = to;
            }
            (rec.tag, body)
        })
        .collect()
}

/// What one call answered: its records, or the failure's code and text.
fn answered(result: Result<(), busbar_plugin_abi::fail::Fail>, out: &Reply) -> String {
    match result {
        Ok(()) => format!("{:?}", records(out.as_bytes())),
        Err(fail) => format!("FAIL {} {fail:?}", fail.code()),
    }
}

fn call(s: &mut ServerSession, now: u64, c: &Call) -> String {
    let mut out = Reply::new();
    let result = match c {
        Call::Ingest(bytes) => s.ingest(now, bytes, &mut out),
        Call::Eof => s.ingest(now, &[], &mut out),
        Call::Timer => s.timer(now, &mut out),
        Call::Idle => s.emit(now, 0, piece::IDLE, (0, 0), &[], &mut out),
        Call::Emit(stream, pieces, arg, blobs) => {
            let lent: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
            s.emit(now, *stream, *pieces, (*arg, 0), &lent, &mut out)
        }
    };
    answered(result, &out)
}

/// Drives `script` (each call at its stated time) on a hyper-only session and on an ordinary one, and
/// requires every answer to be the same.
fn golden(name: &str, alpn: &str, tls: bool, script: &[(u64, Call)]) {
    let mut a = Reply::new();
    let mut b = Reply::new();
    let hyper = ServerSession::begin(alpn, tls, 1, &mut a);
    let fast = ServerSession::begin(alpn, tls, 1, &mut b);
    let (Ok(hyper), Ok(fast)) = (hyper, fast) else {
        panic!("{name}: a session did not begin");
    };
    assert_eq!(answered(Ok(()), &b), answered(Ok(()), &a), "{name}: begin");
    let mut hyper = hyper.hyper_only();
    let mut fast = fast;
    for (i, (now, c)) in script.iter().enumerate() {
        let want = call(&mut hyper, *now, c);
        let got = call(&mut fast, *now, c);
        assert_eq!(got, want, "{name}: call {i} at {now} differs from hyper's");
    }
}

/// THE COST PIN. Two requests warm the conn; the third (a GET answered with a two-byte body, as core
/// answers it today: HEAD, BODY and END each alone) and the fourth (a POST whose body is in hand) are
/// counted.
#[test]
fn a_warm_kept_alive_request_takes_no_hub_lock_spawns_no_task_and_walks_each_head_once() {
    let mut out = Reply::new();
    let mut s = ServerSession::begin("", false, 1, &mut out).expect("begin");
    let head = status(200, &[("content-length", "2")]);
    let mut now = 2;
    let mut serve = |s: &mut ServerSession, stream: u64, request: &[u8]| {
        for c in [
            ingest(request),
            emit(stream, HEAD, 0, &[&head]),
            emit(stream, BODY, 0, &[b"ok"]),
            emit(stream, END, 0, &[]),
        ] {
            let answer = call(s, now, &c);
            assert!(!answer.starts_with("FAIL"), "{answer}");
            now += 1;
        }
    };
    serve(&mut s, 1, GET);
    serve(&mut s, 2, GET);
    let _ = cost::take();
    serve(&mut s, 3, GET);
    let get = cost::take();
    serve(
        &mut s,
        4,
        b"POST /x/echo HTTP/1.1\r\nhost: peer.test\r\ncontent-length: 2\r\n\r\nhi",
    );
    let post = cost::take();
    assert_eq!(
        (get.hub_locks, post.hub_locks),
        (0, 0),
        "hub lock takes by a warm kept-alive GET and POST: {get:?} {post:?}"
    );
    assert_eq!(
        (get.spawned_tasks, post.spawned_tasks),
        (0, 0),
        "tasks spawned by a warm kept-alive GET and POST: {get:?} {post:?}"
    );
    assert_eq!(
        (get.inbound_head_walks, get.outbound_head_walks),
        (1, 1),
        "head walks per direction of a warm kept-alive GET: {get:?}"
    );
}

#[test]
fn golden_a_length_stated_answer_given_piece_by_piece() {
    let head = status(
        200,
        &[("content-type", "text/plain"), ("content-length", "2")],
    );
    golden(
        "cl piece by piece",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD, 0, &[&head])),
            (4, emit(1, BODY, 0, &[b"ok"])),
            (5, emit(1, END, 0, &[])),
            (6, Call::Timer),
            (7, ingest(GET)),
            (8, emit(2, HEAD | BODY | END, 0, &[&head, b"ok"])),
            (9, Call::Timer),
        ],
    );
}

#[test]
fn golden_a_chunked_answer_and_a_whole_one() {
    let sse = status(200, &[("content-type", "text/event-stream")]);
    golden(
        "chunked",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD, 0, &[&sse])),
            (4, emit(1, BODY, 0, &[b"data: a\n\n"])),
            (5, emit(1, BODY, 0, &[b""])),
            (6, emit(1, BODY, 0, &[b"data: b\n\n"])),
            (7, emit(1, END, 0, &[])),
            (8, Call::Timer),
            (9, ingest(GET)),
            (10, emit(2, HEAD | BODY | END, 0, &[&sse, b"tail"])),
            (11, ingest(GET)),
            (12, emit(3, HEAD, SH_END_STREAM, &[&status(200, &[])])),
            (13, ingest(GET)),
            (14, emit(4, HEAD | END, 0, &[&status(404, &[("x-a", "1")])])),
            (15, ingest(GET)),
            (16, emit(5, HEAD | BODY | END, 0, &[&sse, b""])),
            (17, Call::Timer),
        ],
    );
}

#[test]
fn golden_heads_complete_alone_are_kept_until_end() {
    let head_req = b"HEAD /x HTTP/1.1\r\nhost: t\r\n\r\n";
    golden(
        "complete alone",
        "",
        false,
        &[
            (2, ingest(GET)),
            (
                3,
                emit(1, HEAD, 0, &[&status(204, &[("content-length", "3")])]),
            ),
            (4, emit(1, BODY, 0, &[b"dropped"])),
            (5, emit(1, END, 0, &[])),
            (6, ingest(head_req)),
            (
                7,
                emit(2, HEAD, 0, &[&status(200, &[("content-length", "5")])]),
            ),
            (8, emit(2, BODY, 0, &[b"hello"])),
            (9, emit(2, END, 0, &[])),
            (10, ingest(GET)),
            (
                11,
                emit(3, HEAD, 0, &[&status(200, &[("content-length", "0")])]),
            ),
            (12, emit(3, END, 0, &[])),
            (13, ingest(GET)),
            (
                14,
                emit(4, HEAD | END, 0, &[&status(304, &[("etag", "\"a\"")])]),
            ),
            (15, ingest(head_req)),
            (
                16,
                emit(5, HEAD | BODY | END, 0, &[&status(200, &[]), b"xyz"]),
            ),
            (17, Call::Timer),
        ],
    );
}

#[test]
fn golden_lines_are_grouped_lowered_and_framing_lines_are_hypers() {
    let mixed = status(
        201,
        &[
            ("X-A", "1"),
            ("x-b", "2"),
            ("x-a", "3"),
            ("Content-Type", "text/plain"),
            ("date", "Mon, 01 Jan 2024 00:00:00 GMT"),
            ("Content-Length", "2"),
            ("content-length", "2"),
        ],
    );
    let te = status(
        200,
        &[("transfer-encoding", "gzip"), ("connection", "keep-alive")],
    );
    golden(
        "lines",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | BODY | END, 0, &[&mixed, b"ok"])),
            (4, ingest(GET)),
            (5, emit(2, HEAD | BODY | END, 0, &[&te, b"zz"])),
            (6, ingest(GET)),
            (
                7,
                emit(
                    3,
                    HEAD | BODY | END,
                    0,
                    &[&status(599, &[("x-c", "")]), b"q"],
                ),
            ),
            (8, Call::Timer),
        ],
    );
}

#[test]
fn golden_bodies_that_miss_their_stated_length() {
    let two = status(200, &[("content-length", "2")]);
    let four = status(200, &[("content-length", "4")]);
    golden(
        "cut",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD, 0, &[&two])),
            (4, emit(1, BODY, 0, &[b"okay"])),
            (5, emit(1, END, 0, &[])),
            (6, ingest(GET)),
            (7, emit(2, HEAD, 0, &[&four])),
            (8, emit(2, BODY, 0, &[b"ok"])),
            (9, emit(2, END, 0, &[])),
            (10, Call::Timer),
            (11, Call::Timer),
        ],
    );
    golden(
        "short at end together",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | BODY | END, 0, &[&four, b"ok"])),
            (4, Call::Timer),
        ],
    );
}

#[test]
fn golden_refusals_and_resets() {
    let two = status(200, &[("content-length", "2")]);
    let sse = status(200, &[]);
    golden(
        "refuse",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, REFUSE, 503, &[b"no healthy upstream"])),
            (4, Call::Timer),
            (5, ingest(b"HEAD /h HTTP/1.1\r\nhost: t\r\n\r\n")),
            (6, emit(2, REFUSE, 429, &[b"budget"])),
            (7, ingest(GET)),
            (8, emit(3, REFUSE, 500, &[b""])),
            (9, ingest(GET)),
            (10, emit(4, REFUSE, 200, &[b"bad status"])),
            (11, emit(4, REFUSE, 400 | E_REFUSE_HEAD_SENT, &[b"late"])),
            (12, Call::Timer),
        ],
    );
    golden(
        "reset unanswered",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, RESET, 0, &[])),
            (4, Call::Timer),
            (5, Call::Timer),
        ],
    );
    golden(
        "reset mid-body",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | BODY, 0, &[&sse, b"part"])),
            (4, emit(1, RESET, 8, &[])),
            (5, Call::Timer),
        ],
    );
    golden(
        "reset after the wire finished",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | BODY, 0, &[&two, b"ok"])),
            (4, emit(1, RESET, 0, &[])),
            (5, Call::Timer),
            (6, ingest(GET)),
            (7, emit(2, HEAD | BODY | END, 0, &[&two, b"ok"])),
        ],
    );
    golden(
        "reset of a held head",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD, 0, &[&status(204, &[])])),
            (4, emit(1, RESET, 0, &[])),
            (5, Call::Timer),
        ],
    );
    golden(
        "refuse after head",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD, 0, &[&sse])),
            (4, emit(1, REFUSE, 502, &[b"late"])),
            (5, Call::Timer),
        ],
    );
}

#[test]
fn golden_engine_heads_hyper_refuses_to_encode() {
    let bad_len = status(200, &[("content-length", "abc")]);
    let two_lens = status(200, &[("content-length", "2"), ("content-length", "3")]);
    let te_after_len = status(
        200,
        &[("content-length", "2"), ("transfer-encoding", "chunked")],
    );
    for (name, head) in [
        ("bad length", bad_len),
        ("two lengths", two_lens),
        ("te after length", te_after_len),
    ] {
        golden(
            name,
            "",
            false,
            &[
                (2, ingest(GET)),
                (3, emit(1, HEAD, 0, &[&head])),
                (4, emit(1, BODY, 0, &[b"ok"])),
                (5, Call::Timer),
                (6, Call::Timer),
            ],
        );
    }
    golden(
        "malformed heads",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD, 0, &[&status(200, &[("bad name", "1")])])),
            (4, emit(1, HEAD, 0, &[&status(200, &[("x", "a\x01")])])),
            (5, emit(1, HEAD, 0, &[&status(99, &[])])),
            (6, emit(1, HEAD, 0, &[&status(101, &[])])),
            (7, emit(1, HEAD, 0, &[b"not records"])),
            (8, emit(9, HEAD, 0, &[&status(200, &[])])),
            (9, emit(1, HEAD | END, 0, &[&status(200, &[])])),
            (10, emit(1, HEAD | END, 0, &[&status(200, &[])])),
            (11, emit(1, BODY, 0, &[b"late"])),
            (12, emit(1, END, 0, &[])),
            (13, emit(1, HEAD, 0, &[])),
        ],
    );
}

#[test]
fn golden_trailers_only_when_the_request_takes_them() {
    let head = status(200, &[("trailer", "x-sum, Content-Type")]);
    let sums = pairs(&[("x-sum", "7"), ("content-type", "no"), ("x-other", "1")]);
    let takes = b"GET /t HTTP/1.1\r\nhost: t\r\nte: trailers\r\n\r\n";
    golden(
        "trailers",
        "",
        false,
        &[
            (2, ingest(takes)),
            (3, emit(1, HEAD | BODY, 0, &[&head, b"abc"])),
            (4, emit(1, TRAILERS | END, 0, &[&sums])),
            (5, ingest(GET)),
            (6, emit(2, HEAD | BODY, 0, &[&head, b"abc"])),
            (7, emit(2, TRAILERS | END, 0, &[&sums])),
            (8, ingest(takes)),
            (
                9,
                emit(3, HEAD | BODY | TRAILERS | END, 0, &[&head, b"x", &sums]),
            ),
            (10, ingest(takes)),
            (
                11,
                emit(4, HEAD | TRAILERS | END, 0, &[&status(200, &[]), &sums]),
            ),
            (12, ingest(takes)),
            (13, emit(5, HEAD, 0, &[&head])),
            (14, emit(5, TRAILERS, 0, &[&pairs(&[("bad name", "1")])])),
            (15, emit(5, TRAILERS, 0, &[&sums])),
            (16, emit(5, END, 0, &[])),
            (17, Call::Timer),
        ],
    );
}

#[test]
fn golden_requests_with_bodies_and_the_ones_hyper_keeps() {
    golden(
        "bodies",
        "",
        false,
        &[
            (
                2,
                ingest(b"POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nX-Y: a\r\nx-y: b\r\n\r\nhello"),
            ),
            (3, emit(1, HEAD | END, 0, &[&status(200, &[])])),
            (4, ingest(b"PUT /p?q=1&r=%20 HTTP/1.1\r\nhost: t\r\ncontent-length: 0\r\n\r\n")),
            (5, emit(2, HEAD | END, 0, &[&status(200, &[])])),
            // The body is not all here: hyper's.
            (6, ingest(b"POST /p HTTP/1.1\r\nhost: t\r\ncontent-length: 4\r\n\r\nab")),
            (7, ingest(b"cd")),
            (8, emit(3, HEAD | END, 0, &[&status(200, &[])])),
            (9, Call::Timer),
            (10, Call::Idle),
            // Chunked, an expectation, a close: hyper's.
            (
                11,
                ingest(b"POST /c HTTP/1.1\r\nhost: t\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"),
            ),
            (12, emit(4, HEAD | END, 0, &[&status(200, &[])])),
            (13, Call::Timer),
            (14, Call::Idle),
            (15, ingest(GET)),
            (16, emit(5, HEAD | END, 0, &[&status(200, &[])])),
            (
                17,
                ingest(b"GET /close HTTP/1.1\r\nhost: t\r\nconnection: close\r\n\r\n"),
            ),
            (18, emit(6, HEAD | END, 0, &[&status(200, &[])])),
            (19, Call::Timer),
        ],
    );
}

#[test]
fn golden_what_the_fast_path_hands_to_hyper() {
    golden(
        "split head",
        "",
        false,
        &[
            (2, ingest(b"GET /a HTTP/1.1\r\nho")),
            (3, ingest(b"st: t\r\n\r\n")),
            (4, emit(1, HEAD | END, 0, &[&status(200, &[])])),
            (5, Call::Timer),
            (6, Call::Idle),
            (7, ingest(GET)),
        ],
    );
    golden(
        "not http",
        "",
        false,
        &[
            (2, ingest(b"\x01\x02 this is not http\r\n\r\n")),
            (3, Call::Timer),
        ],
    );
    golden(
        "h2 preface",
        "",
        false,
        &[(
            2,
            ingest(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"),
        )],
    );
    golden(
        "http/1.0",
        "",
        false,
        &[
            (2, ingest(b"GET / HTTP/1.0\r\n\r\n")),
            (3, emit(1, HEAD | BODY | END, 0, &[&status(200, &[]), b"x"])),
            (4, Call::Timer),
        ],
    );
    golden(
        "pipelined pair",
        "",
        false,
        &[
            (2, ingest(&[GET, GET].concat())),
            (3, emit(1, HEAD | END, 0, &[&status(200, &[])])),
            (4, Call::Timer),
            (5, emit(2, HEAD | END, 0, &[&status(200, &[])])),
            (6, Call::Timer),
            (7, Call::Idle),
            (8, ingest(GET)),
        ],
    );
    golden(
        "upgrade",
        "",
        false,
        &[
            (
                2,
                ingest(b"GET /ws HTTP/1.1\r\nhost: t\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\nframe"),
            ),
            (3, emit(1, HEAD, 0, &[&status(101, &[])])),
        ],
    );
    golden(
        "upgrade on a later request",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | END, 0, &[&status(200, &[])])),
            (
                4,
                ingest(b"GET /ws HTTP/1.1\r\nhost: t\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\n"),
            ),
            (5, emit(2, HEAD, 0, &[&status(101, &[])])),
        ],
    );
}

#[test]
fn golden_the_conn_between_messages() {
    let ok = status(200, &[("content-length", "2")]);
    golden(
        "idle timeout",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (4, Call::Timer),
            (20 * SECOND, Call::Timer),
            (33 * SECOND + 3, Call::Timer),
        ],
    );
    golden(
        "idle notice then a request",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (4, Call::Idle),
            (5, ingest(GET)),
            (6, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (7, Call::Idle),
            (40 * SECOND, Call::Timer),
        ],
    );
    golden(
        "eof between messages",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (4, Call::Eof),
        ],
    );
    golden(
        "eof while answering",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, Call::Eof),
            (4, emit(1, HEAD | BODY, 0, &[&ok, b"ok"])),
            (5, emit(1, END, 0, &[])),
            (6, Call::Timer),
        ],
    );
    golden("eof first", "", false, &[(2, Call::Eof), (3, Call::Timer)]);
    golden(
        "goodbye with a stream open",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | BODY, 0, &[&ok, b"o"])),
            (4, emit(0, CLOSE, 0, &[])),
        ],
    );
    golden(
        "revoked with a stream unanswered",
        "",
        false,
        &[(2, ingest(GET)), (3, emit(0, CLOSE, CR_REVOKED, &[]))],
    );
    golden(
        "goodbye between messages",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (4, emit(0, CLOSE, 0, &[])),
        ],
    );
    golden(
        "consumed refused",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, Call::Emit(1, piece::CONSUMED, 0, Vec::new())),
            (4, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
        ],
    );
}

#[test]
fn golden_negotiated_http1_and_tls() {
    let ok = status(200, &[("content-length", "2")]);
    for (alpn, tls) in [("http/1.1", true), ("", true)] {
        golden(
            "tls",
            alpn,
            tls,
            &[
                (2, ingest(GET)),
                (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
                (4, ingest(GET)),
                (5, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            ],
        );
    }
}

#[test]
fn golden_a_body_over_the_high_water_mark() {
    let big = vec![b'b'; 300 * 1024];
    golden(
        "high water",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD, 0, &[&status(200, &[])])),
            (4, emit(1, BODY, 0, &[&big])),
            (5, Call::Timer),
            (6, Call::Timer),
            (7, emit(1, END, 0, &[])),
            (8, Call::Timer),
        ],
    );
}
