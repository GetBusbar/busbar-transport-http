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

use busbar_plugin_sdk::kinds::transport::transport::{
    CR_REVOKED, E_REFUSE_HEAD_SENT, SH_END_STREAM,
};
use busbar_plugin_sdk::memio::records::piece;
use busbar_plugin_sdk::records::{tag as generic, Records, Reply, U32Rec, Writer};

use crate::common::pairs;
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
    crate::common::status(status, lines).as_bytes().to_vec()
}

/// One call as core makes it.
#[derive(Clone)]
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
                body[from..to].fill(b'X');
                at = to;
            }
            (rec.tag, body)
        })
        .collect()
}

/// What one call answered: its records, or the failure's code and text.
fn answered(result: Result<(), busbar_plugin_sdk::fail::Fail>, out: &Reply) -> String {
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
    let (Ok(hyper), Ok(mut fast)) = (hyper, fast) else {
        panic!("{name}: a session did not begin");
    };
    assert_eq!(answered(Ok(()), &b), answered(Ok(()), &a), "{name}: begin");
    let mut hyper = hyper.hyper_only();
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
fn a_short_final_body_discards_only_the_current_calls_unflushed_bytes() {
    let head = status(200, &[("content-length", "4")]);
    for (name, script) in [
        (
            "head and final body together",
            vec![
                (2, ingest(GET)),
                (3, emit(1, HEAD | BODY | END, 0, &[&head, b"ok"])),
            ],
        ),
        (
            "head previously flushed",
            vec![
                (2, ingest(GET)),
                (3, emit(1, HEAD, 0, &[&head])),
                (4, emit(1, BODY | END, 0, &[b"ok"])),
            ],
        ),
        (
            "head and earlier body previously flushed",
            vec![
                (2, ingest(GET)),
                (3, emit(1, HEAD | BODY, 0, &[&head, b"a"])),
                (4, emit(1, BODY | END, 0, &[b"b"])),
            ],
        ),
    ] {
        let mut script = script;
        script.push((5, Call::Timer));
        script.push((6, Call::Timer));
        golden(name, "", false, &script);
    }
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

// ---------------------------------------------------------------------------------------------------------
// CONFORMANCE ADDITIONS (SR6 conformance partner): the framing cases of RFC 9112 the goldens above do not
// reach, each driven on hyper and on the fast path with byte equality required.
// ---------------------------------------------------------------------------------------------------------

const HEAD_REQ: &[u8] = b"HEAD /x HTTP/1.1\r\nhost: peer.test\r\n\r\n";
const TRAILERS_REQ: &[u8] = b"GET /t HTTP/1.1\r\nhost: t\r\nte: trailers\r\n\r\n";

/// What follows a scenario: the conn's next requests, served (when the conn lives) or refused alike.
fn then_next() -> Vec<(u64, Call)> {
    vec![
        (20, ingest(GET)),
        (
            21,
            emit(2, HEAD | BODY | END, 0, &[&status(200, &[]), b"z"]),
        ),
        (22, Call::Timer),
        (23, Call::Idle),
        (24, ingest(GET)),
        (25, emit(3, HEAD | END, 0, &[&status(200, &[])])),
        (26, Call::Timer),
    ]
}

/// One answer given in every shape the engine gives one: whole in one call, by piece, the head with the end
/// (alone, or held until END), the head and then the body with the end.
fn every_shape(name: &str, request: &[u8], head: &[u8], body: &[u8]) {
    let shapes: Vec<(&str, Vec<(u64, Call)>)> = vec![
        (
            "whole",
            vec![
                (2, ingest(request)),
                (3, emit(1, HEAD | BODY | END, 0, &[head, body])),
            ],
        ),
        (
            "by piece",
            vec![
                (2, ingest(request)),
                (3, emit(1, HEAD, 0, &[head])),
                (4, emit(1, BODY, 0, &[body])),
                (5, emit(1, END, 0, &[])),
            ],
        ),
        (
            "head and end",
            vec![(2, ingest(request)), (3, emit(1, HEAD | END, 0, &[head]))],
        ),
        (
            "head, then end",
            vec![
                (2, ingest(request)),
                (3, emit(1, HEAD, 0, &[head])),
                (4, emit(1, END, 0, &[])),
            ],
        ),
        (
            "head, then body and end",
            vec![
                (2, ingest(request)),
                (3, emit(1, HEAD, 0, &[head])),
                (4, emit(1, BODY | END, 0, &[body])),
            ],
        ),
        (
            "head and body, then end",
            vec![
                (2, ingest(request)),
                (3, emit(1, HEAD | BODY, 0, &[head, body])),
                (4, emit(1, END, 0, &[])),
            ],
        ),
    ];
    for (shape, mut script) in shapes {
        script.extend(then_next());
        golden(&format!("{name} ({shape})"), "", false, &script);
    }
}

/// Engine heads whose framing is the point: statuses, bodiless ones, `connection`, `transfer-encoding`,
/// `content-length`, `trailer`, `date`, line order and bytes.
fn framing_heads() -> Vec<(&'static str, Vec<u8>)> {
    let mut many: Vec<(String, String)> = Vec::new();
    for i in 0..40 {
        many.push((format!("x-n{}", (i * 7) % 40), format!("v{i}")));
        if i % 3 == 0 {
            many.push((format!("X-N{}", (i * 7 + 14) % 40), format!("w{i}")));
        }
    }
    let many_lines: Vec<(&str, &str)> =
        many.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
    vec![
        ("205", status(205, &[("content-length", "2")])),
        ("205 plain", status(205, &[])),
        ("299 no reason", status(299, &[])),
        ("418", status(418, &[("x-a", "1")])),
        ("226", status(226, &[("content-length", "2")])),
        ("200 empty lines", status(200, &[])),
        ("304 with length", status(304, &[("content-length", "5")])),
        (
            "304 with coding",
            status(304, &[("transfer-encoding", "chunked"), ("etag", "\"a\"")]),
        ),
        (
            "204 with coding and length",
            status(
                204,
                &[("transfer-encoding", "chunked"), ("content-length", "2")],
            ),
        ),
        ("204 with trailer", status(204, &[("trailer", "x-sum")])),
        ("204 plain", status(204, &[])),
        ("close", status(200, &[("connection", "close")])),
        ("Close mixed", status(200, &[("Connection", "Close")])),
        (
            "close token list",
            status(200, &[("connection", "keep-alive, close")]),
        ),
        (
            "close second line",
            status(
                200,
                &[("connection", "keep-alive"), ("connection", "close")],
            ),
        ),
        ("keep-alive", status(200, &[("connection", "keep-alive")])),
        (
            "closed is no token",
            status(200, &[("connection", "closed")]),
        ),
        ("upgrade token", status(200, &[("connection", "upgrade")])),
        (
            "close with length",
            status(200, &[("connection", "close"), ("content-length", "2")]),
        ),
        (
            "close with chunked",
            status(
                200,
                &[("connection", "close"), ("transfer-encoding", "chunked")],
            ),
        ),
        ("close on 204", status(204, &[("connection", "close")])),
        ("close on 500", status(500, &[("connection", "close")])),
        (
            "te chunked",
            status(200, &[("transfer-encoding", "chunked")]),
        ),
        (
            "te Chunked mixed",
            status(200, &[("Transfer-Encoding", "Chunked")]),
        ),
        (
            "te gzip then chunked",
            status(200, &[("transfer-encoding", "gzip, chunked")]),
        ),
        (
            "te two lines gzip chunked",
            status(
                200,
                &[
                    ("transfer-encoding", "gzip"),
                    ("transfer-encoding", "chunked"),
                ],
            ),
        ),
        (
            "te two lines chunked gzip",
            status(
                200,
                &[
                    ("transfer-encoding", "chunked"),
                    ("transfer-encoding", "gzip"),
                ],
            ),
        ),
        (
            "te identity",
            status(200, &[("transfer-encoding", "identity")]),
        ),
        ("te empty", status(200, &[("transfer-encoding", "")])),
        (
            "length after te",
            status(
                200,
                &[("transfer-encoding", "chunked"), ("content-length", "2")],
            ),
        ),
        (
            "te after length",
            status(
                200,
                &[("content-length", "2"), ("transfer-encoding", "chunked")],
            ),
        ),
        (
            "te between others",
            status(
                200,
                &[
                    ("x-a", "1"),
                    ("transfer-encoding", "gzip"),
                    ("x-b", "2"),
                    ("transfer-encoding", "chunked"),
                ],
            ),
        ),
        ("length 02", status(200, &[("content-length", "02")])),
        ("length +2", status(200, &[("content-length", "+2")])),
        ("length space 2", status(200, &[("content-length", " 2")])),
        ("length 2 space", status(200, &[("content-length", "2 ")])),
        ("length list", status(200, &[("content-length", "2, 2")])),
        ("length empty", status(200, &[("content-length", "")])),
        (
            "length u64 max",
            status(200, &[("content-length", "18446744073709551615")]),
        ),
        (
            "length past u64",
            status(200, &[("content-length", "18446744073709551616")]),
        ),
        ("length 0", status(200, &[("content-length", "0")])),
        ("length 00", status(200, &[("content-length", "00")])),
        ("length 1", status(200, &[("content-length", "1")])),
        ("length 5", status(200, &[("content-length", "5")])),
        (
            "length Mixed",
            status(200, &[("Content-Length", "5"), ("x-a", "1")]),
        ),
        (
            "equal lengths",
            status(
                200,
                &[
                    ("content-length", "5"),
                    ("x-a", "1"),
                    ("content-length", "5"),
                ],
            ),
        ),
        (
            "differing lengths apart",
            status(
                200,
                &[
                    ("content-length", "5"),
                    ("x-a", "1"),
                    ("content-length", "6"),
                ],
            ),
        ),
        (
            "length 0 and 5",
            status(200, &[("content-length", "0"), ("content-length", "5")]),
        ),
        (
            "trailer with length",
            status(200, &[("trailer", "x-sum"), ("content-length", "5")]),
        ),
        ("trailer alone", status(200, &[("trailer", "x-sum")])),
        (
            "trailer two lines",
            status(
                200,
                &[
                    ("trailer", "x-sum"),
                    ("x-a", "1"),
                    ("Trailer", "X-Other, bad name"),
                ],
            ),
        ),
        ("trailer empty", status(200, &[("trailer", "")])),
        (
            "trailer forbidden names",
            status(200, &[("trailer", "content-length, x-sum, set-cookie, te")]),
        ),
        (
            "trailer with coding",
            status(
                200,
                &[("transfer-encoding", "chunked"), ("trailer", "x-sum")],
            ),
        ),
        (
            "date given",
            status(200, &[("date", "Mon, 01 Jan 2024 00:00:00 GMT")]),
        ),
        ("Date mixed", status(200, &[("Date", "x")])),
        ("date empty", status(200, &[("date", "")])),
        (
            "date twice",
            status(200, &[("date", "a"), ("x-a", "1"), ("date", "b")]),
        ),
        (
            "names and bytes",
            status(
                200,
                &[
                    ("x.y", "1"),
                    ("x_y", "2"),
                    ("X!#$%&'*+-.^_`|~", "3"),
                    ("x-tab", "a\tb"),
                    ("x-pad", "  padded  "),
                    ("x-obs", "caf\u{e9}"),
                    ("x-empty", ""),
                    ("x-quote", "\"q\"; a=b"),
                ],
            ),
        ),
        (
            "interleaved",
            status(
                200,
                &[
                    ("b", "1"),
                    ("a", "2"),
                    ("B", "3"),
                    ("c", "4"),
                    ("a", "5"),
                    ("c", "6"),
                    ("b", "7"),
                ],
            ),
        ),
        ("forty names", status(200, &many_lines)),
        ("status 100", status(100, &[])),
        ("status 102", status(102, &[])),
        ("status 199", status(199, &[])),
        ("status 600", status(600, &[])),
        ("status 999", status(999, &[])),
        ("status 0", status(0, &[])),
        ("status 1000", status(1000, &[])),
        ("status past u16", status(65_536, &[])),
        ("status 599", status(599, &[("content-length", "5")])),
        ("status 200 repeated record", {
            let mut w = Reply::new();
            for code in [500u32, 200] {
                w.put_pod(generic::H_STATUS, &U32Rec { value: code, _r: 0 })
                    .expect("status");
            }
            w.as_bytes().to_vec()
        }),
    ]
}

#[test]
fn golden_framing_of_every_engine_head_on_a_get() {
    for (name, head) in framing_heads() {
        every_shape(name, GET, &head, b"hello");
    }
}

#[test]
fn golden_framing_of_every_engine_head_on_a_head() {
    for (name, head) in framing_heads() {
        every_shape(&format!("HEAD {name}"), HEAD_REQ, &head, b"hello");
    }
}

#[test]
fn golden_framing_of_every_engine_head_on_a_request_that_takes_trailers() {
    for (name, head) in framing_heads() {
        every_shape(&format!("TE {name}"), TRAILERS_REQ, &head, b"hello");
    }
}

#[test]
fn golden_framing_with_an_empty_or_a_larger_body() {
    let big = vec![b'q'; 70_000];
    for (name, head) in framing_heads() {
        every_shape(&format!("empty {name}"), GET, &head, b"");
        every_shape(&format!("big {name}"), GET, &head, &big);
    }
}

#[test]
fn golden_trailers_in_every_shape() {
    let announced = status(200, &[("trailer", "x-sum, X-Two")]);
    let with_length = status(200, &[("trailer", "x-sum"), ("content-length", "3")]);
    let sums = pairs(&[
        ("x-sum", "7"),
        ("X-Two", "2"),
        ("x-sum", "8"),
        ("x-other", "1"),
    ]);
    let none_kept = pairs(&[("x-other", "1"), ("content-type", "no")]);
    let empty = pairs(&[]);
    let requests: [(&str, &[u8]); 6] = [
        ("takes", TRAILERS_REQ),
        (
            "Trailers",
            b"GET /t HTTP/1.1\r\nhost: t\r\nte: Trailers\r\n\r\n",
        ),
        (
            "list",
            b"GET /t HTTP/1.1\r\nhost: t\r\nte: gzip, trailers\r\n\r\n",
        ),
        (
            "two lines",
            b"GET /t HTTP/1.1\r\nhost: t\r\nte: gzip\r\nte: trailers\r\n\r\n",
        ),
        (
            "parameter",
            b"GET /t HTTP/1.1\r\nhost: t\r\nte: trailers;q=1\r\n\r\n",
        ),
        (
            "deflate only",
            b"GET /t HTTP/1.1\r\nhost: t\r\nte: deflate\r\n\r\n",
        ),
    ];
    for (name, request) in requests {
        golden(
            &format!("trailers, te {name}"),
            "",
            false,
            &[
                (2, ingest(request)),
                (3, emit(1, HEAD | BODY, 0, &[&announced, b"abc"])),
                (4, emit(1, TRAILERS | END, 0, &[&sums])),
                (5, ingest(request)),
                (6, emit(2, HEAD | BODY, 0, &[&announced, b"abc"])),
                (7, emit(2, TRAILERS | END, 0, &[&none_kept])),
                (8, ingest(request)),
                (9, emit(3, HEAD | BODY, 0, &[&announced, b"abc"])),
                (10, emit(3, TRAILERS | END, 0, &[&empty])),
                (11, ingest(request)),
                (12, emit(4, HEAD | BODY, 0, &[&with_length, b"abc"])),
                (13, emit(4, TRAILERS | END, 0, &[&sums])),
                (14, ingest(request)),
                (15, emit(5, HEAD, 0, &[&announced])),
                (16, emit(5, BODY, 0, &[b"a"])),
                (17, emit(5, TRAILERS, 0, &[&sums])),
                (18, emit(5, TRAILERS, 0, &[&none_kept])),
                (19, emit(5, END, 0, &[])),
                (20, ingest(request)),
                (21, emit(6, HEAD, 0, &[&announced])),
                (22, emit(6, TRAILERS, 0, &[&sums])),
                (23, emit(6, BODY, 0, &[b"late"])),
                (24, emit(6, END, 0, &[])),
                (25, Call::Timer),
            ],
        );
    }
    golden(
        "trailers on a HEAD and a 204",
        "",
        false,
        &[
            (
                2,
                ingest(b"HEAD /t HTTP/1.1\r\nhost: t\r\nte: trailers\r\n\r\n"),
            ),
            (3, emit(1, HEAD | TRAILERS | END, 0, &[&announced, &sums])),
            (4, ingest(TRAILERS_REQ)),
            (
                5,
                emit(
                    2,
                    HEAD | TRAILERS | END,
                    0,
                    &[&status(204, &[("trailer", "x-sum")]), &sums],
                ),
            ),
            (6, Call::Timer),
        ],
    );
}

#[test]
fn golden_a_body_that_misses_or_passes_its_length_in_every_shape() {
    for (name, lines, body) in [
        ("over", "2", b"okay".as_slice()),
        ("short", "4", b"ok".as_slice()),
        ("none", "4", b"".as_slice()),
        ("zero with body", "0", b"x".as_slice()),
        ("exact", "2", b"ok".as_slice()),
    ] {
        let head = status(200, &[("content-length", lines)]);
        every_shape(&format!("length {name}"), GET, &head, body);
        every_shape(&format!("HEAD length {name}"), HEAD_REQ, &head, body);
    }
    // A body sent in several pieces over its length, and over a length the first piece meets.
    let two = status(200, &[("content-length", "4")]);
    golden(
        "pieces over a length",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | BODY, 0, &[&two, b"ab"])),
            (4, emit(1, BODY, 0, &[b"cd"])),
            (5, emit(1, BODY, 0, &[b"ef"])),
            (6, emit(1, END, 0, &[])),
            (7, Call::Timer),
            (8, ingest(GET)),
            (9, emit(2, HEAD | BODY, 0, &[&two, b"abcdef"])),
            (10, emit(2, END, 0, &[])),
            (11, Call::Timer),
        ],
    );
    let chunked = status(200, &[]);
    golden(
        "many chunks",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | BODY, 0, &[&chunked, &vec![b'a'; 255]])),
            (4, emit(1, BODY, 0, &[&vec![b'b'; 256]])),
            (5, emit(1, BODY, 0, &[&vec![b'c'; 4095]])),
            (6, emit(1, BODY, 0, &[&vec![b'd'; 4096]])),
            (7, emit(1, BODY, 0, &[&vec![b'e'; 65_535]])),
            (8, emit(1, BODY, 0, &[b"f"])),
            (9, emit(1, END, 0, &[])),
            (10, Call::Timer),
        ],
    );
}

/// A request the fast path may or may not take, answered whole; then the conn's next requests.
fn serves(name: &str, request: &[u8]) {
    let ok = status(200, &[("content-length", "2")]);
    let mut script = vec![
        (2, ingest(request)),
        (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
        (4, Call::Timer),
    ];
    script.extend(then_next());
    golden(name, "", false, &script);
    // The same request on a conn that has served one, and one whose answer comes by piece.
    let mut script = vec![
        (2, ingest(GET)),
        (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
        (4, ingest(request)),
        (5, emit(2, HEAD, 0, &[&status(200, &[])])),
        (6, emit(2, BODY, 0, &[b"ok"])),
        (7, emit(2, END, 0, &[])),
        (8, Call::Timer),
    ];
    script.extend(then_next());
    golden(&format!("{name} (second)"), "", false, &script);
}

#[test]
fn golden_request_lines_and_hosts() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("no host", b"GET /x HTTP/1.1\r\n\r\n".to_vec()),
        ("two hosts", b"GET /x HTTP/1.1\r\nhost: a\r\nhost: b\r\n\r\n".to_vec()),
        ("Host mixed", b"GET /x HTTP/1.1\r\nHOST: a\r\n\r\n".to_vec()),
        ("host empty", b"GET /x HTTP/1.1\r\nhost:\r\n\r\n".to_vec()),
        ("host obs-text", b"GET /x HTTP/1.1\r\nhost: caf\xe9\r\n\r\n".to_vec()),
        ("host then obs-text host", b"GET /x HTTP/1.1\r\nhost: a\r\nhost: caf\xe9\r\n\r\n".to_vec()),
        ("obs-text host then host", b"GET /x HTTP/1.1\r\nhost: caf\xe9\r\nhost: a\r\n\r\n".to_vec()),
        ("host with a tab", b"GET /x HTTP/1.1\r\nhost: a\tb\r\n\r\n".to_vec()),
        ("host port and path chars", b"GET /x HTTP/1.1\r\nhost: [::1]:8080\r\n\r\n".to_vec()),
        ("host between lines", b"GET /x HTTP/1.1\r\nx-a: 1\r\nhost: h\r\nx-a: 2\r\nx-b: 3\r\n\r\n".to_vec()),
        ("bare LF", b"GET /x HTTP/1.1\nhost: t\n\n".to_vec()),
        ("bare LF then CRLF", b"GET /x HTTP/1.1\nhost: t\r\n\r\n".to_vec()),
        ("space before colon", b"GET /x HTTP/1.1\r\nhost : t\r\n\r\n".to_vec()),
        ("obs fold", b"GET /x HTTP/1.1\r\nhost: t\r\nx-a: 1\r\n  2\r\n\r\n".to_vec()),
        ("empty value", b"GET /x HTTP/1.1\r\nhost: t\r\nx-e:\r\n\r\n".to_vec()),
        ("blank value", b"GET /x HTTP/1.1\r\nhost: t\r\nx-e:   \r\n\r\n".to_vec()),
        ("padded value", b"GET /x HTTP/1.1\r\nhost: t\r\nx-e:  a b \t \r\n\r\n".to_vec()),
        ("tab in value", b"GET /x HTTP/1.1\r\nhost: t\r\nx-e: a\tb\r\n\r\n".to_vec()),
        ("obs-text value", b"GET /x HTTP/1.1\r\nhost: t\r\nx-e: caf\xe9\r\n\r\n".to_vec()),
        ("NUL in value", b"GET /x HTTP/1.1\r\nhost: t\r\nx-e: a\x00b\r\n\r\n".to_vec()),
        ("DEL in value", b"GET /x HTTP/1.1\r\nhost: t\r\nx-e: a\x7fb\r\n\r\n".to_vec()),
        ("CTL in value", b"GET /x HTTP/1.1\r\nhost: t\r\nx-e: a\x01b\r\n\r\n".to_vec()),
        ("lone CR in value", b"GET /x HTTP/1.1\r\nhost: t\r\nx-e: a\rb\r\n\r\n".to_vec()),
        ("underscore name", b"GET /x HTTP/1.1\r\nhost: t\r\nx_e: 1\r\n\r\n".to_vec()),
        ("dotted name", b"GET /x HTTP/1.1\r\nhost: t\r\nx.e: 1\r\n\r\n".to_vec()),
        ("symbol name", b"GET /x HTTP/1.1\r\nhost: t\r\nx!e: 1\r\n\r\n".to_vec()),
        ("mixed-case names", b"GET /x HTTP/1.1\r\nhost: t\r\nX-Mixed-CASE: 1\r\nx-mixed-case: 2\r\nX-MIXED-case: 3\r\n\r\n".to_vec()),
        ("interleaved names", b"GET /x HTTP/1.1\r\nb: 1\r\nhost: t\r\na: 2\r\nB: 3\r\nc: 4\r\na: 5\r\n\r\n".to_vec()),
        ("keep-alive", b"GET /x HTTP/1.1\r\nhost: t\r\nconnection: keep-alive\r\n\r\n".to_vec()),
        ("connection upgrade alone", b"GET /x HTTP/1.1\r\nhost: t\r\nconnection: upgrade\r\n\r\n".to_vec()),
        ("upgrade alone", b"GET /x HTTP/1.1\r\nhost: t\r\nupgrade: websocket\r\n\r\n".to_vec()),
        ("h2c upgrade", b"GET /x HTTP/1.1\r\nhost: t\r\nconnection: upgrade, http2-settings\r\nupgrade: h2c\r\nhttp2-settings: AAMAAABkAAQAAP__\r\n\r\n".to_vec()),
        ("Close mixed", b"GET /x HTTP/1.1\r\nhost: t\r\nConnection: Close\r\n\r\n".to_vec()),
        ("close in a list", b"GET /x HTTP/1.1\r\nhost: t\r\nconnection: keep-alive, close\r\n\r\n".to_vec()),
        ("close on a second line", b"GET /x HTTP/1.1\r\nhost: t\r\nconnection: keep-alive\r\nconnection: close\r\n\r\n".to_vec()),
        ("closed is no token", b"GET /x HTTP/1.1\r\nhost: t\r\nconnection: closed\r\n\r\n".to_vec()),
        ("close with a body", b"POST /x HTTP/1.1\r\nhost: t\r\nconnection: close\r\ncontent-length: 2\r\n\r\nhi".to_vec()),
        ("expect 100", b"POST /x HTTP/1.1\r\nhost: t\r\nexpect: 100-continue\r\ncontent-length: 2\r\n\r\nhi".to_vec()),
        ("expect 100 head only", b"POST /x HTTP/1.1\r\nhost: t\r\nexpect: 100-continue\r\ncontent-length: 2\r\n\r\n".to_vec()),
        ("Expect mixed", b"POST /x HTTP/1.1\r\nhost: t\r\nExpect: 100-Continue\r\ncontent-length: 2\r\n\r\nhi".to_vec()),
        ("expect other", b"POST /x HTTP/1.1\r\nhost: t\r\nexpect: other\r\ncontent-length: 2\r\n\r\nhi".to_vec()),
        ("expect on a get", b"GET /x HTTP/1.1\r\nhost: t\r\nexpect: 100-continue\r\n\r\n".to_vec()),
        ("te chunked then length", b"POST /x HTTP/1.1\r\nhost: t\r\ntransfer-encoding: chunked\r\ncontent-length: 2\r\n\r\n2\r\nhi\r\n0\r\n\r\n".to_vec()),
        ("length then te chunked", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 2\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n".to_vec()),
        ("te gzip", b"POST /x HTTP/1.1\r\nhost: t\r\ntransfer-encoding: gzip\r\n\r\n".to_vec()),
        ("chunked with trailers", b"POST /x HTTP/1.1\r\nhost: t\r\ntransfer-encoding: chunked\r\ntrailer: x-t\r\n\r\n2\r\nhi\r\n0\r\nx-t: 1\r\n\r\n".to_vec()),
        ("chunked with extension", b"POST /x HTTP/1.1\r\nhost: t\r\ntransfer-encoding: chunked\r\n\r\n2;ext=1\r\nhi\r\n0\r\n\r\n".to_vec()),
        ("chunked head only", b"POST /x HTTP/1.1\r\nhost: t\r\ntransfer-encoding: chunked\r\n\r\n".to_vec()),
    ];
    for (name, request) in &cases {
        serves(&format!("request: {name}"), request);
    }
}

#[test]
fn golden_request_content_lengths() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("05", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 05\r\n\r\nhello".to_vec()),
        ("plus", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: +5\r\n\r\nhello".to_vec()),
        ("trailing space", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 5 \r\n\r\nhello".to_vec()),
        ("two digits spaced", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 5 5\r\n\r\nhello".to_vec()),
        ("list", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 5, 5\r\n\r\nhello".to_vec()),
        ("empty", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length:\r\n\r\nhello".to_vec()),
        ("equal twice", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 5\r\ncontent-length: 5\r\n\r\nhello".to_vec()),
        ("differing", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 5\r\ncontent-length: 6\r\n\r\nhello".to_vec()),
        ("past u64", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 18446744073709551616\r\n\r\nhello".to_vec()),
        ("huge", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 18446744073709551615\r\n\r\nhello".to_vec()),
        ("mixed case name", b"POST /x HTTP/1.1\r\nhost: t\r\nContent-LENGTH: 5\r\n\r\nhello".to_vec()),
        ("zero on a post", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 0\r\n\r\n".to_vec()),
        ("zero with bytes after", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 0\r\n\r\nGET /y HTTP/1.1\r\nhost: t\r\n\r\n".to_vec()),
        ("short body", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 9\r\n\r\nhello".to_vec()),
        ("long body", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 3\r\n\r\nhello".to_vec()),
        ("body on a get", b"GET /x HTTP/1.1\r\nhost: t\r\ncontent-length: 5\r\n\r\nhello".to_vec()),
        ("body on a head", b"HEAD /x HTTP/1.1\r\nhost: t\r\ncontent-length: 5\r\n\r\nhello".to_vec()),
        ("no length, bytes after", b"GET /x HTTP/1.1\r\nhost: t\r\n\r\nhello".to_vec()),
        ("binary body", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 6\r\n\r\n\x00\r\n\xff\r\n".to_vec()),
        ("body that looks like a request", b"POST /x HTTP/1.1\r\nhost: t\r\ncontent-length: 32\r\n\r\nGET /y HTTP/1.1\r\nhost: t\r\n\r\nxxxx".to_vec()),
    ];
    for (name, request) in cases {
        serves(&format!("length {name}"), &request);
    }
}

#[test]
fn golden_request_methods_targets_and_versions() {
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    for method in [
        "GET",
        "HEAD",
        "POST",
        "PUT",
        "DELETE",
        "PATCH",
        "OPTIONS",
        "TRACE",
        "CONNECT",
        "PURGE",
        "get",
        "Get",
        "M-SEARCH",
        "G.T",
        "X!#$%&'*+-.^_`|~",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    ] {
        cases.push((
            format!("method {method}"),
            format!("{method} /x HTTP/1.1\r\nhost: t\r\n\r\n").into_bytes(),
        ));
    }
    for target in [
        "/",
        "//",
        "//x",
        "/a//b",
        "/a/../b",
        "/a/./b",
        "/%zz",
        "/%",
        "/a%2Fb",
        "/?",
        "/??",
        "/a?b?c",
        "/a?",
        "/?a=1&b=2;c=3",
        "/a:b@c",
        "/a;b=c",
        "/a,b",
        "/a=b",
        "/a+b",
        "/a(b)",
        "/a'b'",
        "/a*b",
        "/a!b",
        "/a$b",
        "/a&b",
        "/_-.~",
        "/~user",
        "*",
        "x",
        "",
        "http://h/x",
        "http://h",
        "h:80",
        "/a b",
        "/a#f",
        "/a[b]",
        "/a|b",
        "/a{b}",
        "/a\"b",
        "/a<b>",
        "/a\\b",
        "/a`b",
        "/a^b",
        "/caf\u{e9}",
        "/a\tb",
    ] {
        cases.push((
            format!("target {target:?}"),
            format!("GET {target} HTTP/1.1\r\nhost: t\r\n\r\n").into_bytes(),
        ));
    }
    cases.push((
        "options star".into(),
        b"OPTIONS * HTTP/1.1\r\nhost: t\r\n\r\n".to_vec(),
    ));
    cases.push((
        "connect authority".into(),
        b"CONNECT h:443 HTTP/1.1\r\nhost: h:443\r\n\r\n".to_vec(),
    ));
    cases.push((
        "absolute form".into(),
        b"GET http://other.test/x?y=1 HTTP/1.1\r\nhost: t\r\n\r\n".to_vec(),
    ));
    cases.push((
        "long target".into(),
        format!("GET /{} HTTP/1.1\r\nhost: t\r\n\r\n", "a".repeat(8000)).into_bytes(),
    ));
    cases.push((
        "target past a read".into(),
        format!("GET /{} HTTP/1.1\r\nhost: t\r\n\r\n", "a".repeat(8300)).into_bytes(),
    ));
    cases.push((
        "target past hyper's limit".into(),
        format!("GET /{} HTTP/1.1\r\nhost: t\r\n\r\n", "a".repeat(70_000)).into_bytes(),
    ));
    for version in [
        "HTTP/1.0", "HTTP/1.2", "HTTP/2.0", "HTTP/0.9", "HTTP/1.", "http/1.1", "HTTP/11",
    ] {
        cases.push((
            format!("version {version}"),
            format!("GET /x {version}\r\nhost: t\r\n\r\n").into_bytes(),
        ));
    }
    cases.push((
        "keep-alive on 1.0".into(),
        b"GET /x HTTP/1.0\r\nconnection: keep-alive\r\n\r\n".to_vec(),
    ));
    cases.push((
        "double space".into(),
        b"GET  /x HTTP/1.1\r\nhost: t\r\n\r\n".to_vec(),
    ));
    cases.push((
        "tab separators".into(),
        b"GET\t/x\tHTTP/1.1\r\nhost: t\r\n\r\n".to_vec(),
    ));
    cases.push((
        "leading CRLF".into(),
        b"\r\nGET /x HTTP/1.1\r\nhost: t\r\n\r\n".to_vec(),
    ));
    cases.push((
        "leading LF".into(),
        b"\nGET /x HTTP/1.1\r\nhost: t\r\n\r\n".to_vec(),
    ));
    cases.push(("lone line".into(), b"GET /x HTTP/1.1\r\n".to_vec()));
    cases.push(("no CRLF at all".into(), b"GET /x HTTP/1.1".to_vec()));
    cases.push((
        "request line only, blank".into(),
        b"GET /x HTTP/1.1\r\n\r\n".to_vec(),
    ));
    cases.push((
        "NUL first".into(),
        b"\x00GET /x HTTP/1.1\r\nhost: t\r\n\r\n".to_vec(),
    ));
    cases.push((
        "TLS hello on a plain conn".into(),
        b"\x16\x03\x01\x00\x05hello".to_vec(),
    ));
    cases.push(("SOCKS-like".into(), b"\x05\x01\x00".to_vec()));
    cases.push((
        "PRI without the rest".into(),
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(),
    ));
    cases.push(("PRI partial".into(), b"PRI * HTTP/2.0\r\n\r\nSM".to_vec()));
    for (name, request) in &cases {
        serves(&format!("request: {name}"), request);
    }
}

/// The whole of one request, a POST of `body_len` bytes, in exactly `total` bytes.
fn padded(total: usize, body_len: usize) -> Vec<u8> {
    let head = |pad: usize| {
        format!(
            "POST /pad HTTP/1.1\r\nhost: t\r\ncontent-length: {body_len}\r\nx-pad: {}\r\n\r\n",
            "a".repeat(pad)
        )
    };
    let fixed = head(0).len() + body_len;
    assert!(
        total >= fixed,
        "{total} bytes cannot hold a head and {body_len} of body"
    );
    let mut bytes = head(total - fixed).into_bytes();
    bytes.resize(bytes.len() + body_len, b'b');
    bytes
}

#[test]
fn golden_requests_around_hyper_first_read() {
    for total in [
        8190usize, 8191, 8192, 8193, 8194, 8200, 9000, 16_384, 20_000, 400_000,
    ] {
        serves(&format!("padded body {total}"), &padded(total, 100));
        serves(
            &format!("padded big body {total}"),
            &padded(total, total - 100),
        );
        // A head of `total` bytes alone (the body is empty).
        let mut head = format!(
            "GET /pad HTTP/1.1\r\nhost: t\r\nx-pad: {}",
            "a".repeat(total - 39)
        );
        head.push_str("\r\n\r\n");
        serves(&format!("padded head {total}"), head.as_bytes());
    }
}

/// hyper's read buffer grows when a read fills it (INIT 8192, doubled), and a hyper connection kept for the
/// conn's life reads the next big request in one piece, where a hyper connection made again reads 8192 first.
#[test]
fn golden_a_request_of_exactly_one_read_then_a_larger_one() {
    let ok = status(200, &[("content-length", "2")]);
    for (first, second) in [
        (8192usize, 9000usize),
        (8192, 16_384),
        (8192, 20_000),
        (8191, 9000),
    ] {
        golden(
            &format!("exact read {first} then {second}"),
            "",
            false,
            &[
                (2, ingest(&padded(first, 50))),
                (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
                (4, ingest(&padded(second, 5000))),
                (5, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])),
                (6, Call::Timer),
                (7, ingest(&padded(second, 5000))),
                (8, emit(3, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            ],
        );
    }
}

#[test]
fn golden_request_header_counts() {
    for n in [1usize, 2, 63, 64, 65, 99, 100, 101, 150] {
        let mut request = String::from("GET /x HTTP/1.1\r\nhost: t\r\n");
        for i in 0..n.saturating_sub(1) {
            request.push_str(&format!("x-h{i}: v{i}\r\n"));
        }
        request.push_str("\r\n");
        serves(&format!("{n} lines"), request.as_bytes());
    }
    for name_len in [1usize, 63, 64, 65, 200] {
        serves(
            &format!("a {name_len}-byte name"),
            format!(
                "GET /x HTTP/1.1\r\nhost: t\r\n{}: v\r\n\r\n",
                "n".repeat(name_len)
            )
            .as_bytes(),
        );
    }
}

#[test]
fn golden_pipelining_in_every_shape() {
    let ok = status(200, &[("content-length", "2")]);
    let post = b"POST /p HTTP/1.1\r\nhost: t\r\ncontent-length: 4\r\n\r\nbody";
    // A request that arrives, whole or in parts, while a stream is open.
    golden(
        "second request during the first",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, ingest(GET)),
            (4, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (5, Call::Timer),
            (6, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (7, Call::Timer),
        ],
    );
    golden(
        "second request in parts during the first",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, ingest(&GET[..10])),
            (4, ingest(&GET[10..])),
            (5, emit(1, HEAD, 0, &[&ok])),
            (6, emit(1, BODY, 0, &[b"ok"])),
            (7, emit(1, END, 0, &[])),
            (8, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (9, Call::Timer),
        ],
    );
    golden(
        "a post during the first",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, ingest(post)),
            (4, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (5, emit(2, HEAD | END, 0, &[&status(200, &[])])),
            (6, Call::Timer),
        ],
    );
    golden(
        "three requests during the first",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, ingest(GET)),
            (4, ingest(GET)),
            (5, ingest(GET)),
            (6, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (7, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (8, emit(3, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (9, emit(4, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (10, Call::Timer),
        ],
    );
    golden(
        "junk during the first",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, ingest(b"\x01\x02 junk\r\n\r\n")),
            (4, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (5, Call::Timer),
            (6, Call::Timer),
        ],
    );
    golden(
        "a closing request during the first",
        "",
        false,
        &[
            (2, ingest(GET)),
            (
                3,
                ingest(b"GET /c HTTP/1.1\r\nhost: t\r\nconnection: close\r\n\r\n"),
            ),
            (4, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (5, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (6, Call::Timer),
        ],
    );
    golden(
        "eof after a second request during the first",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, ingest(GET)),
            (4, Call::Eof),
            (5, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (6, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (7, Call::Timer),
        ],
    );
    golden(
        "a pipelined pair, then more",
        "",
        false,
        &[
            (2, ingest(&[GET, GET, GET].concat())),
            (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (4, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (5, emit(3, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (6, Call::Timer),
            (7, Call::Idle),
            (8, ingest(GET)),
            (9, emit(4, HEAD | BODY | END, 0, &[&ok, b"ok"])),
        ],
    );
    golden(
        "a pair with a post first",
        "",
        false,
        &[
            (2, ingest(&[post.as_slice(), GET].concat())),
            (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (4, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (5, Call::Timer),
        ],
    );
    golden(
        "a pair split mid second head",
        "",
        false,
        &[
            (2, ingest(&[GET, &GET[..12]].concat())),
            (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (4, ingest(&GET[12..])),
            (5, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (6, Call::Timer),
        ],
    );
    // A flood while the first answer is slow: hyper stops reading past its buffer's bound.
    let flood = vec![b'F'; 600 * 1024];
    golden(
        "a flood during the first",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, ingest(&flood)),
            (4, ingest(&flood)),
            (5, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (6, Call::Timer),
            (7, Call::Timer),
        ],
    );
    let flood_of_requests: Vec<u8> = GET.repeat(2000);
    golden(
        "a flood of requests during the first",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, ingest(&flood_of_requests)),
            (4, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (5, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (6, Call::Timer),
        ],
    );
}

#[test]
fn golden_the_next_head_deadline_and_idle_in_every_position() {
    let ok = status(200, &[("content-length", "2")]);
    let served = |end: u64| -> Vec<(u64, Call)> {
        vec![
            (2, ingest(GET)),
            (end, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
        ]
    };
    // A request at, just before and just after the deadline, with a timer call first or not.
    for (at, timer_first) in [
        (30 * SECOND + 2, false),
        (30 * SECOND + 3, false),
        (30 * SECOND + 4, false),
        (30 * SECOND + 3, true),
        (29 * SECOND, true),
        (31 * SECOND, true),
        (31 * SECOND, false),
    ] {
        let mut script = served(3);
        if timer_first {
            script.push((at, Call::Timer));
        }
        script.push((at + 1, ingest(GET)));
        script.push((at + 2, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])));
        script.push((at + 3, Call::Timer));
        golden(
            &format!("request at {at} (timer first {timer_first})"),
            "",
            false,
            &script,
        );
    }
    // The deadline runs from the message's end, not from a partial head after it.
    for partial_at in [5 * SECOND, 25 * SECOND, 29 * SECOND] {
        let mut script = served(3);
        script.push((partial_at, ingest(b"GET /a HTTP/1.1\r\nho")));
        script.push((partial_at + 1, Call::Timer));
        script.push((33 * SECOND, Call::Timer));
        script.push((34 * SECOND, ingest(b"st: t\r\n\r\n")));
        script.push((35 * SECOND, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])));
        script.push((36 * SECOND, Call::Timer));
        golden(&format!("partial head at {partial_at}"), "", false, &script);
    }
    // A partial head on a fresh conn, and the first request long after the accept.
    golden(
        "a fresh conn waits",
        "",
        false,
        &[
            (40 * SECOND, Call::Timer),
            (41 * SECOND, ingest(GET)),
            (42 * SECOND, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (43 * SECOND, Call::Timer),
            (80 * SECOND, Call::Timer),
        ],
    );
    golden(
        "a partial first head",
        "",
        false,
        &[
            (2, ingest(b"GET /a HTTP/1.1\r\nho")),
            (20 * SECOND, Call::Timer),
            (31 * SECOND, Call::Timer),
            (32 * SECOND, ingest(b"st: t\r\n\r\n")),
            (33 * SECOND, Call::Timer),
        ],
    );
    // Idle notices between messages and while one is being answered.
    golden(
        "idle in every position",
        "",
        false,
        &[
            (2, Call::Idle),
            (3, ingest(GET)),
            (4, Call::Idle),
            (5, emit(1, HEAD, 0, &[&ok])),
            (6, Call::Idle),
            (7, emit(1, BODY, 0, &[b"ok"])),
            (8, Call::Idle),
            (9, Call::Timer),
            (10, Call::Idle),
            (11, ingest(GET)),
            (12, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (13, Call::Idle),
            (14, Call::Idle),
            (15, ingest(b"GET /a HTTP/1.1\r\nho")),
            (16, Call::Idle),
            (17, ingest(b"st: t\r\n\r\n")),
            (18, emit(3, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (40 * SECOND, Call::Timer),
        ],
    );
    // A connection: close answer and the timer, eof, idle and a request after it.
    let closing = status(200, &[("connection", "close"), ("content-length", "2")]);
    golden(
        "after a closing answer",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | BODY | END, 0, &[&closing, b"ok"])),
            (4, Call::Idle),
            (5, ingest(GET)),
            (6, Call::Timer),
            (7, Call::Eof),
            (8, Call::Timer),
        ],
    );
    golden(
        "a closing answer sent in pieces",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD, 0, &[&closing])),
            (4, Call::Timer),
            (5, emit(1, BODY, 0, &[b"ok"])),
            (6, Call::Timer),
            (7, Call::Timer),
        ],
    );
    golden(
        "a closing chunked answer",
        "",
        false,
        &[
            (2, ingest(GET)),
            (
                3,
                emit(
                    1,
                    HEAD | BODY,
                    0,
                    &[&status(200, &[("connection", "close")]), b"ab"],
                ),
            ),
            (4, emit(1, BODY, 0, &[b"cd"])),
            (5, emit(1, END, 0, &[])),
            (6, Call::Timer),
            (7, Call::Timer),
        ],
    );
    golden(
        "eof between the head and the body",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD, 0, &[&ok])),
            (4, Call::Eof),
            (5, emit(1, BODY, 0, &[b"ok"])),
            (6, emit(1, END, 0, &[])),
            (7, Call::Timer),
        ],
    );
    golden(
        "eof after a half-sent request",
        "",
        false,
        &[
            (
                2,
                ingest(b"POST /p HTTP/1.1\r\nhost: t\r\ncontent-length: 4\r\n\r\nab"),
            ),
            (3, Call::Eof),
            (4, Call::Timer),
        ],
    );
}

#[test]
fn golden_resets_refusals_and_closes_in_every_position() {
    let ok = status(200, &[("content-length", "2")]);
    let chunked = status(200, &[]);
    let positions: Vec<(&str, Vec<(u64, Call)>)> = vec![
        (
            "reset after a head with the end",
            vec![
                (3, emit(1, HEAD | END, 0, &[&ok])),
                (4, emit(1, RESET, 0, &[])),
            ],
        ),
        (
            "reset after a whole answer",
            vec![
                (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
                (4, emit(1, RESET, 0, &[])),
            ],
        ),
        (
            "reset with a code",
            vec![
                (3, emit(1, HEAD | BODY, 0, &[&chunked, b"a"])),
                (4, emit(1, RESET, 8, &[])),
            ],
        ),
        (
            "reset twice",
            vec![(3, emit(1, RESET, 0, &[])), (4, emit(1, RESET, 0, &[]))],
        ),
        (
            "reset then end",
            vec![(3, emit(1, RESET, 0, &[])), (4, emit(1, END, 0, &[]))],
        ),
        (
            "reset then a head",
            vec![
                (3, emit(1, RESET, 0, &[])),
                (4, emit(1, HEAD | END, 0, &[&ok])),
            ],
        ),
        (
            "end then reset",
            vec![(3, emit(1, END, 0, &[])), (4, emit(1, RESET, 0, &[]))],
        ),
        ("end unanswered", vec![(3, emit(1, END, 0, &[]))]),
        ("body unanswered", vec![(3, emit(1, BODY, 0, &[b"x"]))]),
        (
            "trailers unanswered",
            vec![(3, emit(1, TRAILERS, 0, &[&pairs(&[("x", "1")])]))],
        ),
        (
            "refuse then end",
            vec![
                (3, emit(1, REFUSE, 503, &[b"no"])),
                (4, emit(1, END, 0, &[])),
            ],
        ),
        (
            "refuse then a head",
            vec![
                (3, emit(1, REFUSE, 503, &[b"no"])),
                (4, emit(1, HEAD, 0, &[&ok])),
            ],
        ),
        (
            "refuse twice",
            vec![
                (3, emit(1, REFUSE, 503, &[b"no"])),
                (4, emit(1, REFUSE, 502, &[b"again"])),
            ],
        ),
        ("refuse 204", vec![(3, emit(1, REFUSE, 204, &[b"body"]))]),
        ("refuse 304", vec![(3, emit(1, REFUSE, 304, &[b"body"]))]),
        ("refuse 101", vec![(3, emit(1, REFUSE, 101, &[b"body"]))]),
        ("refuse 100", vec![(3, emit(1, REFUSE, 100, &[b"body"]))]),
        ("refuse 600", vec![(3, emit(1, REFUSE, 600, &[b"body"]))]),
        ("refuse 0", vec![(3, emit(1, REFUSE, 0, &[b"body"]))]),
        (
            "refuse 400 long text",
            vec![(3, emit(1, REFUSE, 400, &[&vec![b't'; 70_000]]))],
        ),
        ("refuse 404 empty", vec![(3, emit(1, REFUSE, 404, &[b""]))]),
        ("refuse 404 no text", vec![(3, emit(1, REFUSE, 404, &[]))]),
        (
            "refuse head sent",
            vec![
                (3, emit(1, HEAD | BODY, 0, &[&chunked, b"a"])),
                (4, emit(1, REFUSE, 500 | E_REFUSE_HEAD_SENT, &[b"x"])),
            ],
        ),
        (
            "close with a stream open",
            vec![(3, emit(0, CLOSE, 0, &[]))],
        ),
        (
            "close mid body",
            vec![
                (3, emit(1, HEAD | BODY, 0, &[&chunked, b"a"])),
                (4, emit(0, CLOSE, 0, &[])),
            ],
        ),
        (
            "close after the head",
            vec![
                (3, emit(1, HEAD, 0, &[&ok])),
                (4, emit(0, CLOSE, 0, &[])),
                (5, emit(1, BODY, 0, &[b"ok"])),
            ],
        ),
        (
            "revoked mid body",
            vec![
                (3, emit(1, HEAD | BODY, 0, &[&chunked, b"a"])),
                (4, emit(0, CLOSE, CR_REVOKED, &[])),
            ],
        ),
        (
            "a head twice",
            vec![(3, emit(1, HEAD, 0, &[&ok])), (4, emit(1, HEAD, 0, &[&ok]))],
        ),
        (
            "a head after a refusal text",
            vec![
                (3, emit(1, REFUSE, 500, &[b"e"])),
                (4, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            ],
        ),
        (
            "an unknown stream",
            vec![
                (3, emit(7, HEAD | END, 0, &[&ok])),
                (4, emit(7, RESET, 0, &[])),
            ],
        ),
        ("stream zero", vec![(3, emit(0, HEAD | END, 0, &[&ok]))]),
        (
            "an old stream after the next",
            vec![
                (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
                (4, ingest(GET)),
                (5, emit(1, BODY, 0, &[b"late"])),
                (6, emit(2, HEAD | END, 0, &[&status(200, &[])])),
            ],
        ),
    ];
    for (name, steps) in positions {
        let second = on_stream_two(&steps);
        let mut script = vec![(2, ingest(GET))];
        script.extend(steps);
        script.push((30, Call::Timer));
        script.extend(then_next());
        golden(name, "", false, &script);
        // The same on the second request of a conn.
        let mut script = vec![
            (1, ingest(GET)),
            (2, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (3, ingest(GET)),
        ];
        script.extend(second);
        script.push((30, Call::Timer));
        golden(&format!("{name} (second)"), "", false, &script);
    }
}

/// `positions`' own steps rebuilt for the conn's second stream: every stream they name moves up by one (stream 0,
/// the conn, stays), and every call one stated time later, after the first request's call.
fn on_stream_two(steps: &[(u64, Call)]) -> Vec<(u64, Call)> {
    steps
        .iter()
        .map(|(at, c)| {
            let c = match c {
                Call::Emit(stream, pieces, arg, blobs) if *stream != 0 => {
                    Call::Emit(stream + 1, *pieces, *arg, blobs.clone())
                }
                other => other.clone(),
            };
            (at + 1, c)
        })
        .collect()
}

#[test]
fn golden_negotiated_protocols_the_fast_path_never_takes() {
    let ok = status(200, &[("content-length", "2")]);
    golden(
        "alpn h2 with h1 bytes",
        "h2",
        true,
        &[(2, ingest(GET)), (3, Call::Timer)],
    );
    golden(
        "alpn h2 with the preface",
        "h2",
        true,
        &[
            (
                2,
                ingest(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x09\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x04test"),
            ),
            (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (4, Call::Timer),
        ],
    );
    golden(
        "a preface after a fast request",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
            (
                4,
                ingest(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"),
            ),
            (5, Call::Timer),
        ],
    );
    for alpn in ["", "http/1.1"] {
        for tls in [false, true] {
            golden(
                &format!("alpn {alpn:?} tls {tls}"),
                alpn,
                tls,
                &[
                    (2, ingest(GET)),
                    (3, emit(1, HEAD | BODY | END, 0, &[&ok, b"ok"])),
                    (
                        4,
                        ingest(b"POST /p HTTP/1.1\r\nhost: t\r\ncontent-length: 2\r\n\r\nhi"),
                    ),
                    (5, emit(2, HEAD | BODY | END, 0, &[&ok, b"ok"])),
                    (6, Call::Timer),
                ],
            );
        }
    }
}

/// hyper's read buffer bound (`DEFAULT_MAX_BUFFER_SIZE`: 8192 + 4096 * 100): what hyper's connection reads
/// of a conn at most before it gives up on a head.
const HYPER_READ_MAX: usize = 8192 + 4096 * 100;

/// SECURITY (SR6 review): bytes that arrive while a fast stream is open are held for the next message, but
/// never more than hyper would read: past hyper's bound the conn's own byte pipe keeps them, in order, as it
/// does on hyper's path, and the fast path's own block stays bounded.
#[test]
fn bytes_held_while_a_fast_stream_is_open_stay_within_hypers_read_bound() {
    let mut out = Reply::new();
    let mut s = ServerSession::begin("", false, 1, &mut out).expect("begin");
    let flood = vec![b'F'; 600 * 1024];
    for (now, c) in [(2, ingest(GET)), (3, ingest(&flood)), (4, ingest(&flood))] {
        let answer = call(&mut s, now, &c);
        assert!(!answer.starts_with("FAIL"), "{answer}");
    }
    assert!(
        s.fast_held() <= HYPER_READ_MAX,
        "bytes the fast path holds while a stream is open: {} (hyper reads at most {HYPER_READ_MAX})",
        s.fast_held()
    );
}

/// A RESET of a stream that is whole on the wire and waits for its END takes back only that stream's records
/// (as the hub's abort does): the next stream's STREAM_WRITABLE, owed behind it, still leaves.
#[test]
fn golden_a_reset_of_a_finishing_stream_keeps_the_next_streams_records() {
    let big = vec![b'b'; 300 * 1024];
    let len = big.len().to_string();
    golden(
        "reset of a finishing stream",
        "",
        false,
        &[
            (2, ingest(GET)),
            (
                3,
                emit(
                    1,
                    HEAD | BODY,
                    0,
                    &[&status(200, &[("content-length", "2")]), b"ok"],
                ),
            ),
            (4, ingest(GET)),
            (
                5,
                emit(
                    2,
                    HEAD | BODY,
                    0,
                    &[&status(200, &[("content-length", len.as_str())]), &big],
                ),
            ),
            (6, emit(1, RESET, 0, &[])),
            (7, Call::Timer),
            (8, emit(2, END, 0, &[])),
            (9, Call::Timer),
        ],
    );
}

/// A goodbye whose answer cannot carry every byte still in the conn's pipe fails with F_LIMIT, as
/// `hub::finish` fails it, instead of a CLOSE that drops those bytes and their end marks.
#[test]
fn a_goodbye_that_cannot_carry_the_pending_bytes_fails() {
    let mut out = Reply::new();
    let mut s = ServerSession::begin("", false, 1, &mut out).expect("begin");
    let big = vec![b'b'; 40 << 20];
    let len = big.len().to_string();
    let head = status(200, &[("content-length", len.as_str())]);
    let mut out = Reply::new();
    s.ingest(2, GET, &mut out).expect("ingest");
    let mut out = Reply::new();
    s.emit(3, 1, HEAD | BODY, (0, 0), &[&head, &big], &mut out)
        .expect("emit");
    let mut out = Reply::new();
    let fail = s
        .emit(4, 0, CLOSE, (0, 0), &[], &mut out)
        .expect_err("the goodbye answer cannot carry the pending bytes");
    assert_eq!(fail.code(), busbar_plugin_sdk::fail::failed::F_LIMIT);
}

/// Many distinct and interleaved repeated response fields preserve first-seen name order and
/// per-name value order identically to hyper, while grouping in O(N) name lookups.
#[test]
fn many_distinct_and_repeated_response_headers_group_linearly_and_match_hyper() {
    let mut owned: Vec<(String, String)> = Vec::new();
    for i in 0..100 {
        owned.push((format!("x-hdr-{i}"), format!("v-{i}")));
        if i % 25 == 0 {
            owned.push(("set-cookie".to_string(), format!("c={i}")));
        }
        if i == 10 {
            owned.push(("x-hdr-0".to_string(), "v-0-second".to_string()));
            owned.push(("connection".to_string(), "keep-alive".to_string()));
        }
        if i == 50 {
            owned.push(("connection".to_string(), "x-custom".to_string()));
            owned.push(("x-hdr-0".to_string(), "v-0-third".to_string()));
        }
    }
    owned.push(("content-length".to_string(), "2".to_string()));
    let pairs_ref: Vec<(&str, &str)> = owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let head = status(200, &pairs_ref);
    golden(
        "many-distinct-and-repeated-headers",
        "",
        false,
        &[
            (2, ingest(GET)),
            (3, emit(1, HEAD | BODY | END, 0, &[&head, b"ok"])),
        ],
    );

    // Direct O(N) lookup bound check on `h1::encode_head`.
    struct CountingLines<'a> {
        rows: &'a [(String, String)],
        name_calls: std::cell::Cell<usize>,
    }
    impl crate::h1::LineSet for CountingLines<'_> {
        fn count(&self) -> usize {
            self.rows.len()
        }
        fn name(&self, i: usize) -> &[u8] {
            self.name_calls.set(self.name_calls.get() + 1);
            self.rows[i].0.as_bytes()
        }
        fn value(&self, i: usize) -> &[u8] {
            self.rows[i].1.as_bytes()
        }
    }
    let counting = CountingLines {
        rows: &owned,
        name_calls: std::cell::Cell::new(0),
    };
    let mut dst = Vec::new();
    let mut groups = crate::h1::NameGroups::default();
    crate::h1::encode_head(
        &mut dst,
        http::StatusCode::OK,
        &counting,
        &mut groups,
        crate::h1::BodyLen::Known(2),
        false,
        1_700_000_000,
    )
    .expect("encoded");
    let visits = counting.name_calls.get();
    assert!(
        visits <= owned.len() * 4,
        "expected linear field grouping visits, got {visits} for {} fields",
        owned.len()
    );
}

#[test]
fn deferred_request_drains_one_fitting_prefix_at_a_time() {
    use busbar_plugin_sdk::records::Fixed;
    use busbar_plugin_sdk::transport::tag;
    let mut s = ServerSession::begin("", false, 1, &mut Reply::new()).unwrap();
    let mut post = b"POST / HTTP/1.1\r\nhost: peer.test\r\ncontent-length: 512\r\n\r\n".to_vec();
    post.extend_from_slice(&[b'x'; 512]);
    let mut small = [0; 32];
    s.ingest(2, &post, &mut Fixed::new(&mut small)).unwrap();
    let mut room = [0; 552];
    let mut tags = Vec::new();
    for now in 3..=4 {
        let mut out = Fixed::new(&mut room);
        s.timer(now, &mut out).unwrap();
        tags.extend(records(out.as_bytes()).into_iter().map(|(t, _)| t));
    }
    assert_eq!(
        tags,
        [
            tag::STREAM_HEAD,
            tag::WAKE_AT,
            tag::STREAM_BODY,
            tag::STREAM_END
        ]
    );
}

#[test]
fn a_deferred_request_that_cannot_fit_fails_instead_of_waking_forever() {
    use busbar_plugin_sdk::records::Fixed;
    let mut s = ServerSession::begin("", false, 1, &mut Reply::new()).unwrap();
    let mut room = [0; 32];
    s.ingest(2, GET, &mut Fixed::new(&mut room)).unwrap();
    let err = s.timer(3, &mut Fixed::new(&mut room)).unwrap_err();
    assert_eq!(err.code(), busbar_plugin_sdk::fail::failed::F_LIMIT);
}

#[test]
fn golden_http11_host_cardinality_violations() {
    serves(
        "missing host with body",
        b"POST /x HTTP/1.1\r\ncontent-length: 2\r\n\r\nhi",
    );
    serves(
        "duplicate host with body",
        b"POST /x HTTP/1.1\r\nhost: a\r\nhost: b\r\ncontent-length: 2\r\n\r\nhi",
    );
    golden(
        "pipelined valid then missing host",
        "",
        false,
        &[
            (
                2,
                ingest(&[GET, &b"GET /bad HTTP/1.1\r\n\r\n"[..]].concat()),
            ),
            (3, emit(1, HEAD | END, 0, &[&status(200, &[])])),
            (4, Call::Timer),
        ],
    );
    golden(
        "held duplicate host behind fast request",
        "",
        false,
        &[
            (2, ingest(GET)),
            (
                3,
                ingest(b"GET /bad HTTP/1.1\r\nhost: a\r\nhost: b\r\n\r\n"),
            ),
            (4, emit(1, HEAD | END, 0, &[&status(200, &[])])),
            (5, Call::Timer),
        ],
    );
}
