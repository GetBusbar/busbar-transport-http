// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Client-side HTTP/1.1 keep-alive fast-path cost and hyper-parity golden tests.
//! Compares every call record-for-record against `ClientSession::begin_hyper_only` (coalescing adjacent STREAM_BODY records).

use busbar_plugin_sdk::kinds::transport::transport::{CR_DRAIN, CR_REVOKED, SH_END_STREAM};
use busbar_plugin_sdk::memio::records::piece;
use busbar_plugin_sdk::records::{tag as generic, Fixed, Records, Reply, U64Rec, Writer};
use busbar_plugin_sdk::transport::tag;

use crate::client::ClientSession;
use crate::common::pairs;
use crate::hub::cost;
use crate::settings::Settings;

const HEAD: u32 = piece::HEAD;
const BODY: u32 = piece::BODY;
const TRAILERS: u32 = piece::TRAILERS;
const END: u32 = piece::END;
const RESET: u32 = piece::RESET;
const REFUSE: u32 = piece::REFUSE;
const CONSUMED: u32 = piece::CONSUMED;
const CLOSE: u32 = piece::CLOSE;
const SECOND: u64 = 1_000_000_000;

#[derive(Clone, Copy)]
enum P<'a> {
    Method(&'a str),
    Path(&'a str),
    Authority(&'a str),
    Scheme(&'a str),
    Line(&'a str, &'a str),
    BodyLen(u64),
    SealedPair(&'a str, u32),
    SealedQuery(&'a str, u32),
}

fn sealed(name: &str, len: u32) -> Vec<u8> {
    let mut body = u32::try_from(name.len())
        .expect("a short name")
        .to_le_bytes()
        .to_vec();
    body.extend_from_slice(&len.to_le_bytes());
    body.extend_from_slice(name.as_bytes());
    body
}

fn head(parts: &[P<'_>]) -> Vec<u8> {
    let mut w = Reply::new();
    for p in parts {
        match *p {
            P::Method(m) => w.put_text(generic::H_METHOD, m),
            P::Path(p) => w.put_text(generic::H_PATH, p),
            P::Authority(a) => w.put_text(generic::H_AUTHORITY, a),
            P::Scheme(s) => w.put_text(generic::H_SCHEME, s),
            P::Line(n, v) => w.put_pair(generic::PAIR, n, v.as_bytes()),
            P::BodyLen(n) => w.put_pod(generic::H_BODY_LEN, &U64Rec { value: n }),
            P::SealedPair(n, len) => w.put(generic::H_SEALED_PAIR, &sealed(n, len)),
            P::SealedQuery(n, len) => w.put(generic::H_SEALED_QUERY, &sealed(n, len)),
        }
        .expect("a head record");
    }
    w.as_bytes().to_vec()
}

fn req(method: &str, path: &str) -> Vec<u8> {
    head(&[
        P::Method(method),
        P::Path(path),
        P::Authority("peer.test"),
        P::Scheme("http"),
        P::Line("accept", "*/*"),
    ])
}

fn post(path: &str, len: u64) -> Vec<u8> {
    head(&[
        P::Method("POST"),
        P::Path(path),
        P::Authority("peer.test"),
        P::Scheme("http"),
        P::Line("accept", "*/*"),
        P::Line("content-type", "application/json"),
        P::BodyLen(len),
    ])
}

#[derive(Clone)]
enum Call {
    Ingest(Vec<u8>),
    Eof,
    Timer,
    Emit(u64, u32, u32, Vec<Vec<u8>>),
    Tight(usize, Box<Call>),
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

fn whole(head: &[u8]) -> Call {
    emit(0, HEAD | END, 0, &[head])
}

// Coalesce adjacent STREAM_BODY records for the same stream so read-buffer chunk boundaries do not skew parity checks.
fn records(answer: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let expanded = crate::common::expand_slab_bytes(answer);
    let mut kept: Vec<(u16, Vec<u8>)> = Vec::new();
    for rec in Records::new(&expanded) {
        let rec = rec.expect("an answer is well-formed records");
        if rec.tag == tag::STREAM_BODY {
            if let Some((last, body)) = kept.last_mut() {
                if *last == tag::STREAM_BODY && body[..16] == rec.body[..16] {
                    body.extend_from_slice(&rec.body[16..]);
                    continue;
                }
            }
        }
        kept.push((rec.tag, rec.body.to_vec()));
    }
    kept
}

fn answered(result: Result<(), busbar_plugin_sdk::fail::Fail>, out: &Reply) -> String {
    answered_bytes(result, out.as_bytes())
}

fn answered_bytes(result: Result<(), busbar_plugin_sdk::fail::Fail>, out: &[u8]) -> String {
    match result {
        Ok(()) => format!("{:?}", records(out)),
        Err(fail) => format!("FAIL {} {fail:?}", fail.code()),
    }
}

fn call(s: &mut ClientSession, now: u64, c: &Call) -> String {
    if let Call::Tight(room, c) = c {
        let mut room = vec![0u8; *room];
        let mut out = Fixed::new(&mut room);
        let result = call_into(s, now, c, &mut out);
        return answered_bytes(result, out.as_bytes());
    }
    let mut out = Reply::new();
    let result = call_into(s, now, c, &mut out);
    answered(result, &out)
}

fn call_into(
    s: &mut ClientSession,
    now: u64,
    c: &Call,
    out: &mut impl crate::Put,
) -> Result<(), busbar_plugin_sdk::fail::Fail> {
    match c {
        Call::Ingest(bytes) => s.ingest(now, bytes, out),
        Call::Eof => s.ingest(now, &[], out),
        Call::Timer => s.timer(now, out),
        Call::Emit(stream, pieces, arg, blobs) => {
            let lent: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
            s.emit(now, *stream, *pieces, (*arg, 0), &lent, out)
        }
        Call::Tight(_, c) => call_into(s, now, c, out),
    }
}

fn golden_with(name: &str, alpn: &str, tls: bool, settings: Settings, script: &[(u64, Call)]) {
    let mut a = Reply::new();
    let mut b = Reply::new();
    let hyper = ClientSession::begin_hyper_only(alpn, tls, settings, 1, &mut a);
    let fast = ClientSession::begin(alpn, tls, settings, 1, &mut b);
    let (Ok(mut hyper), Ok(mut fast)) = (hyper, fast) else {
        panic!("{name}: a dial did not begin");
    };
    assert_eq!(answered(Ok(()), &b), answered(Ok(()), &a), "{name}: begin");
    for (i, (now, c)) in script.iter().enumerate() {
        let want = call(&mut hyper, *now, c);
        let got = call(&mut fast, *now, c);
        assert_eq!(got, want, "{name}: call {i} at {now} differs from hyper's");
    }
}

fn golden(name: &str, script: &[(u64, Call)]) {
    golden_with(name, "", false, Settings::default(), script);
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\n\r\nok";
const CHUNKED: &[u8] =
    b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4\r\npart\r\n5\r\nmore!\r\n0\r\n\r\n";
const TRAILED: &[u8] = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntrailer: x-t\r\n\r\n3\r\nabc\r\n0\r\nx-t: 1\r\nX-U: 2\r\nx-t: 3\r\n\r\n";

#[test]
fn a_warm_kept_alive_upstream_request_takes_no_hub_lock_spawns_no_task_and_walks_each_head_once() {
    let mut out = Reply::new();
    let mut s = ClientSession::begin("", false, Settings::default(), 1, &mut out).expect("begin");
    let get = req("GET", "/x/entries");
    let body = post("/x/echo", 2);
    let mut now = 2;
    let mut exchange = |s: &mut ClientSession, c: Call| {
        for c in [c, ingest(OK)] {
            let answer = call(s, now, &c);
            assert!(!answer.starts_with("FAIL"), "{answer}");
            now += 1;
        }
    };
    exchange(&mut s, whole(&get));
    exchange(&mut s, whole(&get));
    let _ = cost::take();
    exchange(&mut s, whole(&get));
    let g = cost::take();
    exchange(&mut s, emit(0, HEAD | BODY | END, 0, &[&body, b"hi"]));
    let p = cost::take();
    assert_eq!(
        (g.hub_locks, p.hub_locks),
        (0, 0),
        "hub lock takes by a warm kept-alive upstream GET and POST: {g:?} {p:?}"
    );
    assert_eq!(
        (g.spawned_tasks, p.spawned_tasks),
        (0, 0),
        "tasks spawned per upstream request (GET, POST): {g:?} {p:?}"
    );
    assert_eq!(
        (
            g.outbound_head_walks,
            g.inbound_head_walks,
            p.outbound_head_walks,
            p.inbound_head_walks
        ),
        (1, 1, 1, 1),
        "head walks per direction of a warm upstream GET and POST: {g:?} {p:?}"
    );
}

#[test]
fn golden_kept_alive_exchanges_in_every_answer_framing() {
    let get = req("GET", "/x/entries/my item1?alt=sse");
    let head_req = req("HEAD", "/h");
    for (name, answer) in [
        ("length", OK),
        ("chunked", CHUNKED),
        ("trailers", TRAILED),
        ("empty length", b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n" as &[u8]),
        ("204", b"HTTP/1.1 204 No Content\r\nx-a: 1\r\n\r\n"),
        ("304", b"HTTP/1.1 304 Not Modified\r\netag: \"e\"\r\n\r\n"),
        ("404 length", b"HTTP/1.1 404 Not Found\r\ncontent-length: 3\r\n\r\nno!"),
        ("chunk extensions", b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4;a=b\r\npart\r\n4 \r\nmore\r\n0;z\r\n\r\n"),
        ("upper hex", b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nA\r\n0123456789\r\n0\r\n\r\n"),
        ("gzip, chunked", b"HTTP/1.1 200 OK\r\ntransfer-encoding: gzip, chunked\r\n\r\n2\r\nzz\r\n0\r\n\r\n"),
        ("two equal lengths", b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\ncontent-length: 2\r\n\r\nok"),
        ("a length list", b"HTTP/1.1 200 OK\r\ncontent-length: 2, 2\r\n\r\nok"),
        ("lines grouped and lowered", b"HTTP/1.1 200 OK\r\nX-A: 1\r\nx-b: 2\r\nx-a: 3\r\nSet-Cookie: a\r\nset-cookie: b\r\nContent-Length: 2\r\n\r\nok"),
        ("obs-text value", b"HTTP/1.1 200 OK\r\nx-a: caf\xc3\xa9\r\ncontent-length: 2\r\n\r\nok"),
        ("odd reason", b"HTTP/1.1 200 Fine Thanks\r\ncontent-length: 2\r\n\r\nok"),
        ("599", b"HTTP/1.1 599 Whatever\r\ncontent-length: 0\r\n\r\n"),
    ] {
        golden(
            name,
            &[
                (2, whole(&get)),
                (3, ingest(answer)),
                (4, Call::Timer),
                (5, whole(&get)),
                (6, ingest(answer)),
                (7, whole(&head_req)),
                (8, ingest(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n")),
                (9, whole(&get)),
                (10, ingest(OK)),
                (11, Call::Timer),
            ],
        );
    }
}

#[test]
fn golden_an_answer_split_at_every_byte() {
    let get = req("GET", "/s");
    for answer in [OK, CHUNKED, TRAILED] {
        for cut in 1..answer.len() {
            golden(
                &format!("{:?} cut at {cut}", String::from_utf8_lossy(answer)),
                &[
                    (2, whole(&get)),
                    (3, ingest(&answer[..cut])),
                    (4, Call::Timer),
                    (5, ingest(&answer[cut..])),
                    (6, whole(&get)),
                    (7, ingest(OK)),
                ],
            );
        }
    }
    let mut script = vec![(2, whole(&get))];
    for (i, b) in TRAILED.iter().enumerate() {
        script.push((3 + i as u64, ingest(&[*b])));
    }
    golden("a byte at a time", &script);
}

#[test]
fn golden_informational_answers_and_an_upgrade() {
    let get = req("GET", "/i");
    let cont = b"HTTP/1.1 100 Continue\r\n\r\n";
    let hints = b"HTTP/1.1 103 Early Hints\r\nlink: </s>\r\n\r\n";
    golden(
        "100 then 200 in one read",
        &[
            (2, whole(&get)),
            (3, ingest(&[&cont[..], OK].concat())),
            (4, whole(&get)),
            (5, ingest(OK)),
        ],
    );
    golden(
        "103 and 100 then 200 in three reads",
        &[
            (2, whole(&get)),
            (3, ingest(hints)),
            (4, ingest(cont)),
            (5, Call::Timer),
            (6, ingest(OK)),
            (7, Call::Timer),
        ],
    );
    golden(
        "103 split",
        &[
            (2, whole(&get)),
            (3, ingest(&hints[..10])),
            (4, ingest(&[&hints[10..], &OK[..20]].concat())),
            (5, ingest(&OK[20..])),
        ],
    );
    golden(
        "an unasked 101",
        &[
            (2, whole(&get)),
            (
                3,
                ingest(b"HTTP/1.1 101 Switching Protocols\r\nupgrade: x\r\nconnection: upgrade\r\n\r\nafter"),
            ),
            (4, Call::Timer),
            (5, whole(&get)),
        ],
    );
}

#[test]
fn golden_answers_that_end_the_conn() {
    let get = req("GET", "/c");
    for (name, answer, then_eof) in [
        (
            "connection: close",
            b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 2\r\n\r\nok" as &[u8],
            false,
        ),
        (
            "Connection: Keep-Alive, Close",
            b"HTTP/1.1 200 OK\r\nConnection: Keep-Alive, Close\r\ncontent-length: 2\r\n\r\nok",
            false,
        ),
        (
            "close on a second connection line",
            b"HTTP/1.1 200 OK\r\nconnection: keep-alive\r\nconnection: close\r\ncontent-length: 2\r\n\r\nok",
            false,
        ),
        (
            "HTTP/1.0",
            b"HTTP/1.0 200 OK\r\ncontent-length: 2\r\n\r\nok",
            false,
        ),
        (
            "close-delimited",
            b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n\r\nuntil the end",
            true,
        ),
        (
            "close-delimited by a coding",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: gzip\r\n\r\nzzzz",
            true,
        ),
        (
            "HTTP/1.0 close-delimited",
            b"HTTP/1.0 200 OK\r\n\r\nold",
            true,
        ),
        ("a 204 that says close", b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n", false),
    ] {
        let mut script = vec![(2, whole(&get)), (3, ingest(answer))];
        if then_eof {
            script.push((4, Call::Eof));
        }
        script.extend([(5, Call::Timer), (6, whole(&get)), (7, ingest(OK))]);
        golden(name, &script);
    }
    golden(
        "connection: close, body later",
        &[
            (2, whole(&get)),
            (
                3,
                ingest(b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 4\r\n\r\nab"),
            ),
            (4, whole(&get)),
            (5, ingest(b"cd")),
            (6, Call::Timer),
        ],
    );
    golden(
        "HTTP/1.0 keep-alive",
        &[
            (2, whole(&get)),
            (
                3,
                ingest(b"HTTP/1.0 200 OK\r\nconnection: keep-alive\r\ncontent-length: 2\r\n\r\nok"),
            ),
            (4, whole(&get)),
            (5, ingest(OK)),
            (6, whole(&get)),
            (7, ingest(OK)),
        ],
    );
}

#[test]
fn golden_answers_hyper_refuses() {
    let get = req("GET", "/e");
    for (name, answer) in [
        ("not http", b"\x01\x02 this is not http\r\n\r\n" as &[u8]),
        (
            "bad length",
            b"HTTP/1.1 200 OK\r\ncontent-length: x\r\n\r\n",
        ),
        (
            "differing lengths",
            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\ncontent-length: 3\r\n\r\nok",
        ),
        (
            "a length past the maximum",
            b"HTTP/1.1 200 OK\r\ncontent-length: 18446744073709551615\r\n\r\n",
        ),
        (
            "HTTP/1.0 chunked",
            b"HTTP/1.0 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "a bad chunk size",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n",
        ),
        (
            "a chunk without its CRLF",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nabX",
        ),
        (
            "a newline in an extension",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2;a\nb\r\n",
        ),
        (
            "a chunk size overflow",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n12345678901234567\r\n",
        ),
        (
            "a bad trailer",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\nbad trailer\r\n\r\n",
        ),
        (
            "a space before a colon",
            b"HTTP/1.1 200 OK\r\nx-a : 1\r\ncontent-length: 0\r\n\r\n",
        ),
        (
            "a folded line",
            b"HTTP/1.1 200 OK\r\nx-a: 1\r\n folded\r\ncontent-length: 0\r\n\r\n",
        ),
        (
            "status 000",
            b"HTTP/1.1 000 Zero\r\ncontent-length: 0\r\n\r\n",
        ),
        ("HTTP/2.0", b"HTTP/2.0 200 OK\r\ncontent-length: 0\r\n\r\n"),
    ] {
        golden(
            name,
            &[
                (2, whole(&get)),
                (3, ingest(answer)),
                (4, Call::Timer),
                (5, whole(&get)),
                (6, Call::Timer),
            ],
        );
    }
    let mut many = String::from("HTTP/1.1 200 OK\r\n");
    for i in 0..100 {
        many.push_str(&format!("x-h{i}: v\r\n"));
    }
    golden(
        "a hundred lines and a length",
        &[
            (2, whole(&get)),
            (
                3,
                ingest(format!("{many}content-length: 0\r\n\r\n").as_bytes()),
            ),
            (4, Call::Timer),
        ],
    );
    let mut ninety_nine = String::from("HTTP/1.1 200 OK\r\n");
    for i in 0..99 {
        ninety_nine.push_str(&format!("x-h{i}: v\r\n"));
    }
    golden(
        "a hundred lines in all",
        &[
            (2, whole(&get)),
            (
                3,
                ingest(format!("{ninety_nine}content-length: 0\r\n\r\n").as_bytes()),
            ),
            (4, whole(&get)),
            (5, ingest(OK)),
        ],
    );
}

#[test]
fn golden_the_end_of_the_conn_in_every_position() {
    let get = req("GET", "/eof");
    golden(
        "eof before the head",
        &[(2, whole(&get)), (3, Call::Eof), (4, Call::Timer)],
    );
    golden(
        "eof in the head",
        &[
            (2, whole(&get)),
            (3, ingest(&OK[..10])),
            (4, Call::Eof),
            (5, Call::Timer),
        ],
    );
    golden(
        "eof in a length body",
        &[
            (2, whole(&get)),
            (3, ingest(&OK[..OK.len() - 1])),
            (4, Call::Eof),
            (5, Call::Timer),
        ],
    );
    golden(
        "eof in a chunked body",
        &[
            (2, whole(&get)),
            (3, ingest(&CHUNKED[..CHUNKED.len() - 4])),
            (4, Call::Eof),
            (5, Call::Timer),
        ],
    );
    golden(
        "eof between exchanges",
        &[
            (2, whole(&get)),
            (3, ingest(OK)),
            (4, Call::Eof),
            (5, whole(&get)),
            (6, Call::Timer),
        ],
    );
    golden(
        "eof before any request",
        &[(2, Call::Eof), (3, whole(&get)), (4, Call::Timer)],
    );
}

#[test]
fn golden_bytes_no_request_asked_for() {
    let get = req("GET", "/u");
    golden(
        "a second answer hidden behind the first",
        &[
            (2, whole(&get)),
            (
                3,
                ingest(&[OK, b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nevil"].concat()),
            ),
            (4, Call::Timer),
            (5, whole(&get)),
        ],
    );
    golden(
        "a byte past a chunked answer",
        &[
            (2, whole(&get)),
            (3, ingest(&[CHUNKED, b"x"].concat())),
            (4, Call::Timer),
        ],
    );
    golden(
        "a body past a 204",
        &[
            (2, whole(&get)),
            (3, ingest(b"HTTP/1.1 204 No Content\r\n\r\nbody")),
            (4, Call::Timer),
        ],
    );
    golden(
        "bytes on an idle conn",
        &[
            (2, whole(&get)),
            (3, ingest(OK)),
            (4, ingest(b"HTTP/1.1 200 OK\r\n")),
            (5, Call::Timer),
            (6, whole(&get)),
        ],
    );
    golden(
        "bytes before any request",
        &[(2, ingest(OK)), (3, Call::Timer), (4, whole(&get))],
    );
}

#[test]
fn golden_the_request_timeout_in_every_position() {
    let tight = Settings {
        request_timeout: std::time::Duration::from_secs(1),
        ..Settings::default()
    };
    let get = req("GET", "/t");
    for (name, first) in [
        ("no answer", None),
        ("half a head", Some(&OK[..10])),
        ("a head and half a body", Some(&OK[..OK.len() - 1])),
        (
            "a chunked body under way",
            Some(&CHUNKED[..CHUNKED.len() - 6]),
        ),
    ] {
        let mut script = vec![(2, whole(&get))];
        if let Some(bytes) = first {
            script.push((3, ingest(bytes)));
        }
        script.extend([
            (SECOND, Call::Timer),
            (SECOND + 1, Call::Timer),
            (SECOND + 2, Call::Timer),
            (SECOND + 3, whole(&get)),
            (SECOND + 4, Call::Timer),
        ]);
        golden_with(name, "", false, tight, &script);
    }
    golden_with(
        "an answer just in time",
        "",
        false,
        tight,
        &[
            (2, whole(&get)),
            (SECOND, ingest(OK)),
            (SECOND + 1, Call::Timer),
            (SECOND + 2, whole(&get)),
            (SECOND + 3, ingest(OK)),
            (3 * SECOND, Call::Timer),
        ],
    );
}

#[test]
fn golden_resets_refusals_and_closes_in_every_position() {
    let get = req("GET", "/r");
    let positions: [(&str, Vec<(u64, Call)>); 4] = [
        ("waiting for the head", vec![(2, whole(&get))]),
        (
            "in the head",
            vec![(2, whole(&get)), (3, ingest(&OK[..10]))],
        ),
        (
            "in the body",
            vec![(2, whole(&get)), (3, ingest(&CHUNKED[..CHUNKED.len() - 6]))],
        ),
        ("after the answer", vec![(2, whole(&get)), (3, ingest(OK))]),
    ];
    for (at, steps) in positions {
        for (what, c) in [
            ("reset", emit(1, RESET, 0, &[])),
            ("reset 8", emit(1, RESET, 8, &[])),
            ("refuse", emit(1, REFUSE, 503, &[b"gone"])),
            ("refuse 500", emit(1, REFUSE, 500, &[b"fault"])),
            ("close", emit(0, CLOSE, 0, &[])),
            ("close drain", emit(0, CLOSE, CR_DRAIN, &[])),
            ("close revoked", emit(0, CLOSE, CR_REVOKED, &[])),
            ("body", emit(1, BODY, 0, &[b"late"])),
            ("trailers", emit(1, TRAILERS, 0, &[&pairs(&[("x-t", "1")])])),
            ("bad trailers", emit(1, TRAILERS, 0, &[b"\x01"])),
            ("end", emit(1, END, 0, &[])),
            ("body and end", emit(1, BODY | END, 0, &[b"late"])),
            ("a piece without its entry", emit(1, BODY, 0, &[])),
            ("unknown stream", emit(7, RESET, 0, &[])),
            ("stream 0 body", emit(0, BODY, 0, &[b"x"])),
            ("consumed", emit(1, CONSUMED, 0, &[])),
            ("idle", emit(0, piece::IDLE, 0, &[])),
            ("reset with end", emit(1, RESET | END, 0, &[])),
            ("nothing", emit(1, 0, 0, &[])),
            ("a head on stream 1", emit(1, HEAD | END, 0, &[&get])),
            ("busy", whole(&get)),
        ] {
            let mut script: Vec<(u64, Call)> = steps.clone();
            script.extend([
                (10, c),
                (11, Call::Timer),
                (12, ingest(&CHUNKED[CHUNKED.len() - 6..])),
                (13, Call::Timer),
                (14, whole(&get)),
                (15, ingest(OK)),
                (16, Call::Timer),
            ]);
            golden(&format!("{what} {at}"), &script);
        }
    }
}

#[test]
fn golden_request_heads_and_bodies() {
    let sealed_auth = head(&[
        P::Method("GET"),
        P::Path("/s?a=1"),
        P::Authority("peer.test"),
        P::Scheme("https"),
        P::SealedQuery("key", 5),
        P::SealedQuery("token", 3),
        P::Line("accept", "*/*"),
        P::SealedPair("authorization", 12),
        P::Line("x-b", "2"),
    ]);
    let hosts = head(&[
        P::Method("GET"),
        P::Path("/h"),
        P::Authority("peer.test"),
        P::Line("Accept", "*/*"),
        P::Line("X-Dup", "1"),
        P::Line("host", "other.test"),
        P::Line("x-dup", "2"),
    ]);
    let no_authority = head(&[P::Method("GET"), P::Path("/n"), P::Line("accept", "*/*")]);
    let odd_target = req("GET", "/a b/c%2F?q=1 2&r=é");
    let cases: Vec<(&str, Call)> = vec![
        ("sealed values", whole(&sealed_auth)),
        (
            "literal target with a query",
            whole(&req("GET", "/s?a=1&b=2")),
        ),
        (
            "sealed query with no plain query",
            whole(&head(&[
                P::Method("GET"),
                P::Authority("peer.test"),
                P::Path("/s"),
                P::SealedQuery("key", 5),
                P::SealedQuery("token", 3),
            ])),
        ),
        ("lines grouped, host kept", whole(&hosts)),
        ("no authority", whole(&no_authority)),
        ("a target encoded", whole(&odd_target)),
        ("put without a body", whole(&req("PUT", "/p"))),
        ("patch without a body", whole(&req("PATCH", "/p"))),
        ("delete", whole(&req("DELETE", "/d"))),
        ("options", whole(&req("OPTIONS", "/o"))),
        ("an extension method", whole(&req("PURGE", "/x"))),
        (
            "a head alone under SH_END_STREAM",
            emit(0, HEAD, SH_END_STREAM, &[&req("GET", "/a")]),
        ),
        (
            "a post with its body",
            emit(0, HEAD | BODY | END, 0, &[&post("/p", 5), b"hello"]),
        ),
        (
            "a post with its own length line",
            emit(
                0,
                HEAD | BODY | END,
                0,
                &[
                    &head(&[
                        P::Method("POST"),
                        P::Path("/p"),
                        P::Authority("peer.test"),
                        P::Line("content-length", "5"),
                        P::BodyLen(5),
                    ]),
                    b"hello",
                ],
            ),
        ),
        (
            "a post with a length line that differs",
            emit(
                0,
                HEAD | BODY | END,
                0,
                &[
                    &head(&[
                        P::Method("POST"),
                        P::Path("/p"),
                        P::Authority("peer.test"),
                        P::Line("content-length", "6"),
                        P::BodyLen(5),
                    ]),
                    b"hello",
                ],
            ),
        ),
        (
            "a post whose body is short of its length",
            emit(0, HEAD | BODY | END, 0, &[&post("/p", 6), b"hello"]),
        ),
        (
            "a post with an empty body",
            emit(0, HEAD | BODY | END, 0, &[&post("/p", 0), b""]),
        ),
        (
            "a whole request with content-length 0",
            whole(&head(&[
                P::Method("GET"),
                P::Path("/cl0"),
                P::Authority("peer.test"),
                P::Line("content-length", "0"),
            ])),
        ),
        (
            "a whole request with a non-zero content-length",
            whole(&head(&[
                P::Method("GET"),
                P::Path("/cl5"),
                P::Authority("peer.test"),
                P::Line("content-length", "5"),
            ])),
        ),
        (
            "a whole request with duplicate content-length",
            whole(&head(&[
                P::Method("GET"),
                P::Path("/cldup"),
                P::Authority("peer.test"),
                P::Line("content-length", "0"),
                P::Line("content-length", "0"),
            ])),
        ),
        (
            "a whole request with conflicting content-length",
            whole(&head(&[
                P::Method("GET"),
                P::Path("/clconflict"),
                P::Authority("peer.test"),
                P::Line("content-length", "0"),
                P::Line("content-length", "5"),
            ])),
        ),
        (
            "a whole request with malformed content-length",
            whole(&head(&[
                P::Method("GET"),
                P::Path("/clbad"),
                P::Authority("peer.test"),
                P::Line("content-length", "abc"),
            ])),
        ),
        ("a whole post stating a length", whole(&post("/p", 3))),
        (
            "a post with no length",
            emit(0, HEAD | BODY | END, 0, &[&req("POST", "/p"), b"abc"]),
        ),
        (
            "a body over the ceiling",
            emit(0, HEAD | BODY | END, 0, &[&post("/p", 1 << 40), b"abc"]),
        ),
        ("a length over the ceiling", whole(&post("/p", 1 << 40))),
        (
            "a head with trailers",
            emit(
                0,
                HEAD | BODY | TRAILERS | END,
                0,
                &[&post("/p", 3), b"abc", &pairs(&[("x-t", "1")])],
            ),
        ),
        (
            "connection: close",
            whole(&head(&[
                P::Method("GET"),
                P::Path("/c"),
                P::Authority("peer.test"),
                P::Line("connection", "close"),
            ])),
        ),
        (
            "an upgrade",
            whole(&head(&[
                P::Method("GET"),
                P::Path("/w"),
                P::Authority("peer.test"),
                P::Line("upgrade", "websocket"),
                P::Line("connection", "upgrade"),
            ])),
        ),
        (
            "expect",
            emit(
                0,
                HEAD | BODY | END,
                0,
                &[
                    &head(&[
                        P::Method("POST"),
                        P::Path("/e"),
                        P::Authority("peer.test"),
                        P::Line("expect", "100-continue"),
                        P::BodyLen(2),
                    ]),
                    b"hi",
                ],
            ),
        ),
        (
            "a transfer coding",
            emit(
                0,
                HEAD | BODY | END,
                0,
                &[
                    &head(&[
                        P::Method("POST"),
                        P::Path("/t"),
                        P::Authority("peer.test"),
                        P::Line("transfer-encoding", "chunked"),
                    ]),
                    b"hi",
                ],
            ),
        ),
        (
            "te: trailers",
            whole(&head(&[
                P::Method("GET"),
                P::Path("/te"),
                P::Authority("peer.test"),
                P::Line("te", "trailers"),
            ])),
        ),
        (
            "connect",
            whole(&head(&[
                P::Method("CONNECT"),
                P::Path("peer.test:443"),
                P::Authority("peer.test:443"),
            ])),
        ),
        ("no method", whole(&head(&[P::Path("/x")]))),
        ("no path", whole(&head(&[P::Method("GET")]))),
        (
            "a bad method",
            whole(&head(&[P::Method("G T"), P::Path("/x")])),
        ),
        (
            "a bad line name",
            whole(&head(&[
                P::Method("GET"),
                P::Path("/x"),
                P::Line("a b", "1"),
            ])),
        ),
        (
            "a bad line value",
            whole(&head(&[
                P::Method("GET"),
                P::Path("/x"),
                P::Line("a", "1\r\n"),
            ])),
        ),
        ("a target with CR", whole(&req("GET", "/a\rb"))),
        (
            "a sealed name repeated",
            whole(&head(&[
                P::Method("GET"),
                P::Path("/x"),
                P::Line("authorization", "a"),
                P::SealedPair("authorization", 3),
            ])),
        ),
        (
            "a line after a sealed name",
            whole(&head(&[
                P::Method("GET"),
                P::Path("/x"),
                P::SealedPair("authorization", 3),
                P::Line("Authorization", "a"),
            ])),
        ),
        (
            "a sealed query after a sealed line",
            whole(&head(&[
                P::Method("GET"),
                P::Path("/x"),
                P::SealedPair("authorization", 3),
                P::SealedQuery("k", 2),
            ])),
        ),
        ("not records", whole(b"\x01\x02\x03")),
        ("no entry", emit(0, HEAD | END, 0, &[])),
        (
            "a head then its body later",
            emit(0, HEAD, 0, &[&post("/p", 2)]),
        ),
    ];
    for (name, c) in cases {
        golden(
            name,
            &[
                (2, c),
                (3, emit(1, BODY, 0, &[b"hi"])),
                (4, emit(1, END, 0, &[])),
                (5, Call::Timer),
                (6, ingest(OK)),
                (7, whole(&req("GET", "/next"))),
                (8, ingest(OK)),
                (9, whole(&req("GET", "/after"))),
                (10, ingest(CHUNKED)),
                (11, Call::Timer),
            ],
        );
    }
}

#[test]
fn golden_negotiated_and_tls_dials() {
    let get = req("GET", "/n");
    for (alpn, tls) in [("", false), ("", true), ("http/1.1", true)] {
        golden_with(
            &format!("alpn {alpn:?} tls {tls}"),
            alpn,
            tls,
            Settings::default(),
            &[
                (2, whole(&get)),
                (3, ingest(OK)),
                (4, emit(0, HEAD | BODY | END, 0, &[&post("/p", 2), b"hi"])),
                (5, ingest(TRAILED)),
                (6, Call::Timer),
            ],
        );
    }
}

#[test]
fn golden_a_large_answer() {
    let get = req("GET", "/big");
    let body: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let mut cl = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len()).into_bytes();
    cl.extend_from_slice(&body);
    let mut chunked = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    for piece in body.chunks(7000) {
        chunked.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        chunked.extend_from_slice(piece);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    for (name, answer) in [("length", &cl), ("chunked", &chunked)] {
        golden(
            &format!("a large {name} answer in one read"),
            &[
                (2, whole(&get)),
                (3, ingest(answer)),
                (4, Call::Timer),
                (5, Call::Timer),
                (6, whole(&get)),
                (7, ingest(OK)),
            ],
        );
        let mut script = vec![(2, whole(&get))];
        for (i, piece) in answer.chunks(9000).enumerate() {
            script.push((3 + i as u64, ingest(piece)));
        }
        golden(&format!("a large {name} answer in pieces"), &script);
    }
    let mut head = String::from("HTTP/1.1 200 OK\r\n");
    while head.len() < 20_000 {
        head.push_str("x-pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    golden(
        "a head larger than one read",
        &[
            (2, whole(&get)),
            (
                3,
                ingest(format!("{head}content-length: 0\r\n\r\n").as_bytes()),
            ),
        ],
    );
    golden(
        "a head that never ends",
        &[
            (2, whole(&get)),
            (3, ingest(&vec![b'a'; 300_000])),
            (4, ingest(&vec![b'a'; 300_000])),
            (5, Call::Timer),
        ],
    );
}

fn tight(room: usize, c: Call) -> Call {
    Call::Tight(room, Box::new(c))
}

#[test]
fn a_later_connection_close_is_reported_before_the_body_finishes() {
    for hyper in [false, true] {
        let mut out = Reply::new();
        let mut s = if hyper {
            ClientSession::begin_hyper_only("", false, Settings::default(), 1, &mut out)
        } else {
            ClientSession::begin("", false, Settings::default(), 1, &mut out)
        }
        .expect("begin");
        call_into(&mut s, 2, &whole(&req("GET", "/")), &mut Reply::new()).expect("open");
        let mut out = Reply::new();
        s.ingest(3, b"HTTP/1.1 200 OK\r\nconnection: keep-alive\r\nConnection: Close\r\ncontent-length: 4\r\n\r\nab", &mut out).expect("response");
        assert!(records(out.as_bytes())
            .iter()
            .any(|(t, _)| *t == tag::NO_NEW_STREAMS));
    }
}

#[test]
fn goodbye_fails_when_the_pending_request_does_not_fit() {
    let mut s =
        ClientSession::begin("", false, Settings::default(), 1, &mut Reply::new()).expect("begin");
    let mut room = [0; 40];
    call_into(
        &mut s,
        2,
        &whole(&req("GET", "/pending")),
        &mut Fixed::new(&mut room),
    )
    .expect("opened");
    let error = s
        .emit(3, 0, CLOSE, (0, 0), &[], &mut Fixed::new(&mut room))
        .expect_err("pending wire bytes");
    assert_eq!(error.code(), busbar_plugin_sdk::fail::failed::F_LIMIT);
}

#[test]
fn deferred_response_records_drain_in_order_with_fixed_room() {
    // Two full body records fit exactly in the second buffer, leaving no room for WAKE_AT.
    for room in [16 * 1024 + 256, 32_816] {
        drain_response(room);
    }
}

fn open_get(hyper: bool) -> ClientSession {
    let mut out = Reply::new();
    let mut s = if hyper {
        ClientSession::begin_hyper_only("", false, Settings::default(), 1, &mut out)
    } else {
        ClientSession::begin("", false, Settings::default(), 1, &mut out)
    }
    .expect("begin");
    call_into(&mut s, 2, &whole(&req("GET", "/")), &mut Reply::new()).expect("open");
    s
}

fn drain_response(room: usize) {
    let mut s = open_get(false);
    let mut response = b"HTTP/1.1 200 OK\r\ncontent-length: 49152\r\n\r\n".to_vec();
    for byte in b"abc" {
        response.extend(std::iter::repeat_n(*byte, 16 * 1024));
    }
    let mut room = vec![0; room];
    for (i, byte) in b"abc".iter().enumerate() {
        let mut out = Fixed::new(&mut room);
        if i == 0 {
            s.ingest(3, &response, &mut out).expect("response");
        } else {
            s.timer(3, &mut out).expect("drain");
        }
        let answer = records(out.as_bytes());
        let body = answer
            .iter()
            .find(|(t, _)| *t == tag::STREAM_BODY)
            .expect("one body piece per call");
        assert_eq!(body.1[16..], vec![*byte; 16 * 1024]);
        assert_eq!(answer.iter().any(|(t, _)| *t == tag::STREAM_END), i == 2);
        assert_eq!(answer.iter().any(|(t, _)| *t == tag::WAKE_AT), i != 2);
    }
}

#[test]
fn a_deferred_head_larger_than_a_fresh_answer_fails_instead_of_spinning() {
    for hyper in [false, true] {
        let mut s = open_get(hyper);
        let mut room = [0; 40];
        let mut out = Fixed::new(&mut room);
        s.ingest(3, OK, &mut out).expect("defer");
        assert_eq!(
            records(out.as_bytes()),
            [(tag::WAKE_AT, 3u64.to_le_bytes().to_vec())]
        );
        let error = s
            .timer(4, &mut Fixed::new(&mut room))
            .expect_err("head cannot fit");
        assert_eq!(error.code(), busbar_plugin_sdk::fail::failed::F_LIMIT);
    }
}

#[test]
fn a_partial_hyper_body_counts_as_progress_and_resumes_at_the_next_piece() {
    use crate::hub::{finish, Call, Event, Hub};
    use busbar_plugin_sdk::memio::MemIo;

    let mut mio = MemIo::new();
    let hub = Hub::new(mio.executor(), mio.labels());
    let mut body = vec![b'a'; 16 * 1024];
    body.extend(std::iter::repeat_n(b'b', 16 * 1024));
    hub.tell(Event::Body {
        stream: 1,
        bytes: body.into(),
    });
    hub.tell(Event::End(1));
    let mut room = vec![0; 32_816];
    for (byte, last) in [(b'a', tag::WAKE_AT), (b'b', tag::STREAM_END)] {
        let mut out = Fixed::new(&mut room);
        finish(&mut mio, &hub, &mut out, 3, Call::Ingest).expect("drain");
        let answer = records(out.as_bytes());
        assert_eq!(answer.len(), 2);
        assert_eq!(answer[0].0, tag::STREAM_BODY);
        assert_eq!(answer[0].1[16..], vec![byte; 16 * 1024]);
        assert_eq!(answer[1].0, last);
    }
}

#[test]
fn a_busy_dial_declines_the_head_before_parsing_its_trailers() {
    for hyper in [false, true] {
        let mut s = open_get(hyper);
        let mut out = Reply::new();
        let next = req("POST", "/next");
        s.emit(
            3,
            0,
            HEAD | TRAILERS | END,
            (0, 0),
            &[&next, b"bad"],
            &mut out,
        )
        .expect("busy");
        assert_eq!(records(out.as_bytes()), [(tag::STREAM_BUSY, Vec::new())]);
    }
}

#[test]
fn golden_a_request_while_the_last_ones_bytes_still_wait() {
    let get = req("GET", "/w/first");
    let next_fast = req("GET", "/w/next");
    let next_hyper = head(&[
        P::Method("GET"),
        P::Path("/w/hyper"),
        P::Authority("peer.test"),
        P::Line("connection", "keep-alive"),
    ]);
    for room in [40usize, 48, 56, 64, 80] {
        for (which, next) in [("fast", &next_fast), ("hyper", &next_hyper)] {
            golden(
                &format!("room {room}, next {which}"),
                &[
                    (2, tight(room, whole(&get))),
                    (3, tight(room, ingest(OK))),
                    (4, whole(next)),
                    (5, Call::Timer),
                    (6, ingest(OK)),
                    (7, Call::Timer),
                ],
            );
            golden(
                &format!("room {room}, a post, next {which}"),
                &[
                    (
                        2,
                        tight(
                            room,
                            emit(0, HEAD | BODY | END, 0, &[&post("/p", 5), b"hello"]),
                        ),
                    ),
                    (3, tight(room, ingest(CHUNKED))),
                    (4, whole(next)),
                    (5, ingest(TRAILED)),
                    (6, Call::Timer),
                ],
            );
        }
    }
}

#[test]
fn golden_bytes_that_arrive_after_the_request_ceiling() {
    let tight_ceiling = Settings {
        request_timeout: std::time::Duration::from_secs(1),
        ..Settings::default()
    };
    let get = req("GET", "/late");
    let two_chunks: &[u8] =
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4\r\npart\r\n5\r\nmore!\r\n";
    let big_cl = {
        let mut b = b"HTTP/1.1 200 OK\r\ncontent-length: 20000\r\n\r\n".to_vec();
        b.resize(b.len() + 20000, b'z');
        b
    };
    let answers: Vec<(&str, Vec<u8>)> = vec![
        ("a length answer", OK.to_vec()),
        ("half a length answer", OK[..OK.len() - 1].to_vec()),
        ("a head alone", OK[..OK.len() - 2].to_vec()),
        ("half a head", OK[..10].to_vec()),
        ("a chunked answer", CHUNKED.to_vec()),
        ("two chunks, no end", two_chunks.to_vec()),
        ("trailers", TRAILED.to_vec()),
        (
            "an empty chunked answer",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n".to_vec(),
        ),
        ("a 204", b"HTTP/1.1 204 No Content\r\n\r\n".to_vec()),
        ("close-delimited", b"HTTP/1.1 200 OK\r\n\r\nsome".to_vec()),
        ("not http", b"\x01\x02 junk\r\n\r\n".to_vec()),
        (
            "a bad chunk",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n".to_vec(),
        ),
        ("a big length answer", big_cl),
    ];
    for (name, answer) in &answers {
        for at in [SECOND + 2, 5 * SECOND] {
            golden_with(
                &format!("{name} at {at}"),
                "",
                false,
                tight_ceiling,
                &[
                    (2, whole(&get)),
                    (at, ingest(answer)),
                    (at + 1, Call::Timer),
                    (at + 2, whole(&get)),
                    (at + 3, Call::Timer),
                ],
            );
        }
        let cut = answer.len() / 2;
        golden_with(
            &format!("{name} across the deadline"),
            "",
            false,
            tight_ceiling,
            &[
                (2, whole(&get)),
                (3, ingest(&answer[..cut])),
                (SECOND + 2, ingest(&answer[cut..])),
                (SECOND + 3, Call::Timer),
            ],
        );
        golden_with(
            &format!("{name} then the end, late"),
            "",
            false,
            tight_ceiling,
            &[
                (2, whole(&get)),
                (3, ingest(answer)),
                (SECOND + 2, Call::Eof),
                (SECOND + 3, Call::Timer),
            ],
        );
    }
}

#[test]
fn whole_request_content_length_fast_path_rejects_duplicate_mismatched_and_malformed() {
    let mut out = Reply::new();
    let mut s = ClientSession::begin("", false, Settings::default(), 1, &mut out).expect("begin");
    let valid_zero = head(&[
        P::Method("GET"),
        P::Path("/ok"),
        P::Authority("peer.test"),
        P::Line("content-length", "0"),
    ]);
    let _ = cost::take();
    let ans = call(&mut s, 2, &whole(&valid_zero));
    assert!(!ans.starts_with("FAIL"), "{ans}");
    let c = cost::take();
    assert_eq!(
        (c.hub_locks, c.outbound_head_walks),
        (0, 1),
        "single content-length: 0 on a whole request must take the fast path: {c:?}"
    );
    let _ = call(&mut s, 3, &ingest(OK));

    for (label, bad_head) in [
        (
            "duplicate content-length",
            head(&[
                P::Method("GET"),
                P::Path("/dup"),
                P::Authority("peer.test"),
                P::Line("content-length", "0"),
                P::Line("content-length", "0"),
            ]),
        ),
        (
            "conflicting content-length",
            head(&[
                P::Method("GET"),
                P::Path("/conflict"),
                P::Authority("peer.test"),
                P::Line("content-length", "0"),
                P::Line("content-length", "5"),
            ]),
        ),
        (
            "non-zero content-length on bodyless whole request",
            head(&[
                P::Method("GET"),
                P::Path("/nonzero"),
                P::Authority("peer.test"),
                P::Line("content-length", "5"),
            ]),
        ),
        (
            "malformed content-length",
            head(&[
                P::Method("GET"),
                P::Path("/bad"),
                P::Authority("peer.test"),
                P::Line("content-length", "abc"),
            ]),
        ),
    ] {
        let mut out = Reply::new();
        let mut s =
            ClientSession::begin("", false, Settings::default(), 1, &mut out).expect("begin");
        let _ = cost::take();
        let _ = call(&mut s, 2, &whole(&bad_head));
        let c = cost::take();
        assert!(
            c.hub_locks > 0 && c.outbound_head_walks == 2,
            "{label}: fast path must bail out to hyper instead of emitting raw header lines: {c:?}"
        );
    }
}

#[test]
fn fresh_body_records_leave_room_to_retry_the_end() {
    for hyper in [false, true] {
        let mut s = open_get(hyper);
        s.ingest(
            3,
            b"HTTP/1.1 200 OK\r\ncontent-length: 32768\r\n\r\n",
            &mut Reply::new(),
        )
        .unwrap();
        let mut room = vec![0; 32_816];
        let mut out = Fixed::new(&mut room);
        s.ingest(4, &vec![b'x'; 32_768], &mut out).unwrap();
        let mut answer = records(out.as_bytes());
        assert_eq!(answer.last().unwrap().0, tag::WAKE_AT);
        let mut tail = Fixed::new(&mut room);
        s.timer(5, &mut tail).unwrap();
        answer.extend(records(tail.as_bytes()));
        assert_eq!(answer.last().unwrap().0, tag::STREAM_END);
        assert_eq!(
            answer
                .iter()
                .filter(|(t, _)| *t == tag::STREAM_BODY)
                .map(|(_, b)| b.len() - 16)
                .sum::<usize>(),
            32_768
        );
    }
}

#[test]
fn busy_and_stream_zero_checks_precede_the_coemitted_body_limit() {
    for hyper in [false, true] {
        let settings = Settings {
            body_max: 1,
            ..Settings::default()
        };
        let mut out = Reply::new();
        let mut s = if hyper {
            ClientSession::begin_hyper_only("", false, settings, 1, &mut out)
        } else {
            ClientSession::begin("", false, settings, 1, &mut out)
        }
        .unwrap();
        let next = req("POST", "/next");
        let oversized = |id| emit(id, HEAD | BODY | END, 0, &[&next, b"xx"]);
        let err = call_into(&mut s, 2, &oversized(0), &mut Reply::new()).unwrap_err();
        assert_eq!(err.code(), busbar_plugin_sdk::fail::failed::F_LIMIT);
        call_into(&mut s, 3, &whole(&req("GET", "/")), &mut Reply::new()).unwrap();
        let mut answer = Reply::new();
        call_into(&mut s, 4, &oversized(0), &mut answer).unwrap();
        assert_eq!(records(answer.as_bytes()), [(tag::STREAM_BUSY, Vec::new())]);
        let err = call_into(&mut s, 5, &oversized(1), &mut Reply::new()).unwrap_err();
        assert_eq!(err.code(), busbar_plugin_sdk::fail::refused::R_INVALID);
    }
}

#[test]
fn http10_keep_alive_survives_handover_to_hyper() {
    let get = req("GET", "/first");
    let next = post("/stream", 2);
    golden(
        "HTTP/1.0 handover",
        &[
            (2, whole(&get)),
            (
                3,
                ingest(b"HTTP/1.0 200 OK\r\nconnection: keep-alive\r\ncontent-length: 0\r\n\r\n"),
            ),
            (4, emit(0, HEAD, 0, &[&next])),
            (5, emit(2, BODY | END, 0, &[b"ok"])),
            (6, ingest(OK)),
            (7, whole(&get)),
        ],
    );
}

#[test]
fn fresh_request_wire_parts_leave_room_for_the_deadline() {
    let get = whole(&req("GET", "/"));
    for hyper in [false, true] {
        let begin = || {
            let mut out = Reply::new();
            if hyper {
                ClientSession::begin_hyper_only("", false, Settings::default(), 1, &mut out)
            } else {
                ClientSession::begin("", false, Settings::default(), 1, &mut out)
            }
            .unwrap()
        };
        let mut full = Reply::new();
        call_into(&mut begin(), 2, &get, &mut full).unwrap();
        let mut room = vec![0; full.as_bytes().len() - 16];
        let mut out = Fixed::new(&mut room);
        let mut s = begin();
        call_into(&mut s, 2, &get, &mut out).unwrap();
        let mut answer = records(out.as_bytes());
        assert_eq!(answer.pop().unwrap().0, tag::WAKE_AT);
        let mut retry = Reply::new();
        s.timer(2, &mut retry).unwrap();
        answer.extend(records(retry.as_bytes()));
        assert_eq!(answer, records(full.as_bytes()));
    }
}

#[test]
fn cancellation_retracts_deferred_responses_even_after_handover() {
    for cancel in [RESET, REFUSE] {
        for handover in [false, true] {
            let mut s = open_get(false);
            s.ingest(3, TRAILED, &mut Fixed::new(&mut [0; 16])).unwrap();
            if handover {
                let next = post("/stream", 2);
                call_into(&mut s, 4, &emit(0, HEAD, 0, &[&next]), &mut Reply::new()).unwrap();
            }
            let mut out = Reply::new();
            s.emit(5, 1, cancel, (500, 0), &[], &mut out).unwrap();
            s.timer(6, &mut out).unwrap();
            assert!(records(out.as_bytes())
                .iter()
                .all(|(t, _)| *t == tag::WAKE_AT));
        }
    }
}

#[test]
fn http10_handover_respects_explicit_close_in_a_connection_list() {
    let mut s = open_get(false);
    s.ingest(
        3,
        b"HTTP/1.0 200 OK\r\nconnection: keep-alive\r\ncontent-length: 0\r\n\r\n",
        &mut Reply::new(),
    )
    .unwrap();
    let next = head(&[
        P::Method("POST"),
        P::Path("/stream"),
        P::Authority("peer.test"),
        P::Line("connection", "custom, ClOsE"),
        P::BodyLen(2),
    ]);
    let mut out = Reply::new();
    call_into(&mut s, 4, &emit(0, HEAD, 0, &[&next]), &mut out).unwrap();
    s.emit(5, 2, BODY | END, (0, 0), &[b"ok"], &mut out)
        .unwrap();
    let wire = crate::common::written(&records(out.as_bytes()));
    let request = String::from_utf8(wire).unwrap().to_ascii_lowercase();
    assert!(
        request.starts_with("post /stream http/1.0\r\n"),
        "{request}"
    );
    assert!(request.contains("connection: custom, close\r\n"));
    assert!(!request.contains("keep-alive"), "{request}");
}

#[test]
fn deferred_request_end_keeps_its_control_slot_after_request_retirement() {
    let get = whole(&req("GET", "/"));
    let mut s = ClientSession::begin("", false, Settings::default(), 1, &mut Reply::new()).unwrap();
    let mut full = Reply::new();
    call_into(&mut s, 2, &get, &mut full).unwrap();
    let expanded = crate::common::expand_slab_bytes(full.as_bytes());
    let mut room = vec![0; expanded.len() - 24];
    let mut s = ClientSession::begin("", false, Settings::default(), 1, &mut Reply::new()).unwrap();
    let mut out = Fixed::new(&mut room);
    call_into(&mut s, 2, &get, &mut out).unwrap();
    assert!(!records(out.as_bytes()).iter().any(|r| r.0 == tag::WIRE_END));
    s.ingest(
        3,
        b"HTTP/1.1 204 No Content\r\n\r\n",
        &mut Fixed::new(&mut [0; 16]),
    )
    .unwrap();
    // A status-only head fits exactly, but the pending MemIo end still needs a wake.
    let mut room = [0; 40];
    let mut retry = Fixed::new(&mut room);
    let err = s.timer(4, &mut retry).unwrap_err();
    assert_eq!(err.code(), busbar_plugin_sdk::fail::failed::F_LIMIT);
    assert!(retry.as_bytes().is_empty());
    let mut out = Reply::new();
    s.timer(5, &mut out).unwrap();
    let tags: Vec<_> = records(out.as_bytes()).iter().map(|r| r.0).collect();
    assert_eq!(tags, [tag::STREAM_HEAD, tag::WIRE_END]);
}

#[test]
fn request_wire_retry_requires_room_for_the_deadline() {
    for hyper in [false, true] {
        let mut out = Reply::new();
        let mut s = if hyper {
            ClientSession::begin_hyper_only("", false, Settings::default(), 1, &mut out)
        } else {
            ClientSession::begin("", false, Settings::default(), 1, &mut out)
        }
        .unwrap();
        let get = whole(&req("GET", "/"));
        call_into(&mut s, 2, &get, &mut Fixed::new(&mut [0; 32])).unwrap();
        let mut room = [0; 32];
        let err = s.timer(3, &mut Fixed::new(&mut room)).unwrap_err();
        assert_eq!(err.code(), busbar_plugin_sdk::fail::failed::F_LIMIT);
    }
}

#[test]
fn a_blocked_no_new_streams_retries_immediately_even_if_the_exchange_closes() {
    let response = b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 1\r\n\r\n";
    for hyper in [false, true] {
        let mut full = Reply::new();
        open_get(hyper).ingest(3, response, &mut full).unwrap();
        let prefix = records(full.as_bytes());
        // The head ends the request timeout, so no deadline follows the notice.
        let tags: Vec<_> = prefix.iter().map(|r| r.0).collect();
        assert_eq!(
            tags,
            [tag::STREAM_HEAD, tag::NO_NEW_STREAMS],
            "hyper={hyper}"
        );
        for close in [false, true] {
            let mut s = open_get(hyper);
            // The head and one 16-byte control slot, 8 bytes more than the head and the notice.
            let mut room = vec![0; full.as_bytes().len() + 8];
            let mut out = Fixed::new(&mut room);
            s.ingest(3, response, &mut out).unwrap();
            // The fast path keeps the control slot free while the exchange is open, which blocks
            // the notice. hyper has no timer left to keep it for, so the notice fits at once.
            let first = if hyper {
                prefix.clone()
            } else {
                vec![
                    prefix[0].clone(),
                    (tag::WAKE_AT, 3u64.to_le_bytes().to_vec()),
                ]
            };
            assert_eq!(records(out.as_bytes()), first, "hyper={hyper}");
            let mut retry = Reply::new();
            if close {
                s.ingest(4, b"x", &mut retry).unwrap();
            } else {
                s.timer(3, &mut retry).unwrap();
            }
            assert_eq!(
                crate::common::count(&records(retry.as_bytes()), tag::NO_NEW_STREAMS),
                usize::from(!hyper),
                "hyper={hyper}"
            );
            let mut later = Reply::new();
            s.timer(5, &mut later).unwrap();
            assert_eq!(
                crate::common::count(&records(later.as_bytes()), tag::NO_NEW_STREAMS),
                0
            );
        }
    }
}

#[test]
fn completed_requests_must_match_their_declared_body_length_before_opening() {
    for hyper in [false, true] {
        let mut out = Reply::new();
        let mut s = if hyper {
            ClientSession::begin_hyper_only("", false, Settings::default(), 1, &mut out)
        } else {
            ClientSession::begin("", false, Settings::default(), 1, &mut out)
        }
        .unwrap();
        let head = post("/p", 2);
        for request in [
            whole(&head),
            emit(0, HEAD, SH_END_STREAM, &[&head]),
            emit(0, HEAD | BODY | END, 0, &[&head, b"x"]),
            emit(0, HEAD | BODY | END, 0, &[&head, b"xyz"]),
        ] {
            let mut answer = Reply::new();
            let err = call_into(&mut s, 2, &request, &mut answer).unwrap_err();
            assert_eq!(err.code(), busbar_plugin_sdk::fail::refused::R_INVALID);
            assert!(answer.as_bytes().is_empty());
        }
        let valid = emit(0, HEAD | BODY | END, 0, &[&head, b"ok"]);
        let mut answer = Reply::new();
        call_into(&mut s, 3, &valid, &mut answer).unwrap();
        assert!(records(answer.as_bytes())
            .iter()
            .any(|(tag, _)| *tag == tag::STREAM_OPENED));
    }
}

#[test]
fn oversized_request_target_matches_hyper_rejection() {
    let ok_path = format!("/{}", "a".repeat(65_533));
    let too_long_path = format!("/{}", "a".repeat(65_534));
    let ok_head = req("GET", &ok_path);
    let bad_head = req("GET", &too_long_path);
    golden("oversized target", &[(2, whole(&bad_head))]);
    for hyper in [false, true] {
        let mut out = Reply::new();
        let mut s = if hyper {
            ClientSession::begin_hyper_only("", false, Settings::default(), 1, &mut out)
        } else {
            ClientSession::begin("", false, Settings::default(), 1, &mut out)
        }
        .unwrap();
        let err = call_into(&mut s, 2, &whole(&bad_head), &mut Reply::new()).unwrap_err();
        assert_eq!(
            err.code(),
            busbar_plugin_sdk::fail::refused::R_INVALID,
            "hyper={hyper}"
        );
        call_into(&mut s, 3, &whole(&ok_head), &mut Reply::new()).expect("65534-byte target fits");
    }
}

#[test]
fn two_1024_byte_chunks_deliver_across_tight_answers_without_f_limit() {
    let mut response = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    response.extend_from_slice(b"400\r\n");
    response.extend(std::iter::repeat_n(b'a', 1024));
    response.extend_from_slice(b"\r\n400\r\n");
    response.extend(std::iter::repeat_n(b'b', 1024));
    response.extend_from_slice(b"\r\n0\r\n\r\n");

    fn collect(bytes: &[u8], got: &mut Vec<u8>, saw_end: &mut bool) {
        for (t, body) in records(bytes) {
            if t == tag::STREAM_BODY {
                got.extend_from_slice(&body[16..]);
            } else if t == tag::STREAM_END {
                *saw_end = true;
            }
        }
    }

    for hyper in [false, true] {
        let mut s = open_get(hyper);
        let mut room = vec![0u8; 1200];
        let mut out = Fixed::new(&mut room);
        s.ingest(3, &response, &mut out).expect("tight ingest");
        let mut got = Vec::new();
        let mut saw_end = false;
        collect(out.as_bytes(), &mut got, &mut saw_end);
        for tick in 4..10 {
            if saw_end {
                break;
            }
            let mut out = Fixed::new(&mut room);
            s.timer(tick, &mut out)
                .unwrap_or_else(|e| panic!("hyper={hyper} tick={tick} failed: {e:?}"));
            collect(out.as_bytes(), &mut got, &mut saw_end);
        }
        assert!(saw_end, "hyper={hyper}: stream did not end");
        assert_eq!(got.len(), 2048, "hyper={hyper}");
        assert!(got[..1024].iter().all(|&b| b == b'a'));
        assert!(got[1024..].iter().all(|&b| b == b'b'));
    }
}

#[test]
fn late_close_delimited_response_limits_frame_to_8192_bytes() {
    let settings = Settings {
        request_timeout: std::time::Duration::from_secs(10),
        ..Settings::default()
    };
    let mut head_and_first = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    head_and_first.extend(std::iter::repeat_n(b'a', 8192));
    let second = vec![b'b'; 16_384];
    let late = vec![b'c'; 16_384];
    let get = req("GET", "/eof");
    golden_with(
        "late close-delimited response",
        "",
        false,
        settings,
        &[
            (2, whole(&get)),
            (3, ingest(&head_and_first)),
            (4, ingest(&second)),
            (2 + 10 * SECOND, ingest(&late)),
        ],
    );
}

#[test]
fn non_head_emit_after_deadline_expires_exchange_before_late_response() {
    let settings = Settings {
        request_timeout: std::time::Duration::from_secs(10),
        ..Settings::default()
    };
    let get = req("GET", "/late");
    for (name, late_emit) in [
        ("late END", emit(1, END, 0, &[])),
        ("late BODY", emit(1, BODY, 0, &[b"x"])),
    ] {
        golden_with(
            name,
            "",
            false,
            settings,
            &[
                (2, whole(&get)),
                (2 + 10 * SECOND + 1, late_emit),
                (2 + 10 * SECOND + 2, ingest(OK)),
            ],
        );
    }
}

// Freed memory cannot be read back without `unsafe`, so the wipe counts the zero bytes it leaves.
#[test]
fn partly_received_trailers_are_wiped_when_the_decoder_is_dropped() {
    const TRAILER: &[u8] = b"x-t: secret";
    let mut s = open_get(false);
    let mut answer = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\n".to_vec();
    answer.extend_from_slice(TRAILER);
    s.ingest(3, &answer, &mut Reply::new()).expect("ingest");
    let _ = cost::take();
    drop(s);
    assert_eq!(
        cost::take().wiped_trailer_bytes,
        TRAILER.len() as u64,
        "a failed, timed out or reset exchange frees its trailer bytes unwiped"
    );
}

#[test]
fn q24_custody_dial_unique_duplicate_mixed_case_sealed_growth_and_partial_consume() {
    // Unique mixed-case secret headers + sealed placeholder (fast path, non-duplicate).
    let unique_req = head(&[
        P::Method("POST"),
        P::Path("/v1/chat/completions"),
        P::Authority("api.peer.test"),
        P::Scheme("http"),
        P::Line("Authorization", "Bearer sk-unique-canary-0123456789abcdef"),
        P::Line("X-Api-Key", "sk-key-canary-fedcba9876543210"),
        P::SealedPair("X-Sealed-Auth", 16),
        P::Line("Content-Type", "application/json"),
        P::BodyLen(2),
    ]);

    // Duplicate mixed-case headers + sealed placeholder (forces NameGroups fallback + protected copy)
    // plus a large secret header value forcing `self.buf` growth.
    let long_secret = format!("Bearer sk-growth-canary-{}", "a".repeat(320));
    let dup_req = head(&[
        P::Method("POST"),
        P::Path("/v1/chat/completions"),
        P::Authority("api.peer.test"),
        P::Scheme("http"),
        P::Line("X-Api-Key", "sk-dup-one-1111111111"),
        P::Line("X-Large-Token", &long_secret),
        P::Line("x-api-key", "sk-dup-two-2222222222"),
        P::SealedPair("Authorization", 24),
        P::Line("X-API-KEY", "sk-dup-three-3333333333"),
        P::Line("Content-Type", "application/json"),
        P::BodyLen(2),
    ]);

    // Response with Set-Cookie split across three reads to exercise `rbuf` protected append +
    // partial `consume` compaction and keep-alive reuse.
    let resp = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=resp-canary-0123456789abcdef; HttpOnly\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";

    golden(
        "q24 dial custody unique, duplicate, mixed-case, sealed, growth, and partial consume",
        &[
            (2, emit(0, HEAD | BODY | END, 0, &[&unique_req, b"{}"])),
            (3, ingest(&resp[..37])),
            (4, ingest(&resp[37..95])),
            (5, ingest(&resp[95..])),
            (6, emit(0, HEAD | BODY | END, 0, &[&dup_req, b"{}"])),
            (7, ingest(&resp[..48])),
            (8, ingest(&resp[48..])),
        ],
    );
}

// RFC 9112 section 6.3: a forwarded head never states a length `transfer-encoding` overrides.
#[test]
fn golden_an_answer_with_both_framings_loses_its_content_length() {
    let get = req("GET", "/both");
    let head_req = req("HEAD", "/both");
    for (name, lines) in [
        (
            "length first",
            "content-length: 3\r\nx-a: 1\r\ntransfer-encoding: chunked\r\nx-b: 2\r\n",
        ),
        (
            "length last",
            "x-a: 1\r\ntransfer-encoding: chunked\r\nx-b: 2\r\ncontent-length: 3\r\n",
        ),
        (
            "two lengths",
            "Content-Length: 3\r\nx-a: 1\r\ncontent-length: 4\r\nTransfer-Encoding: chunked\r\nx-a: 2\r\n",
        ),
    ] {
        let answer = format!("HTTP/1.1 200 OK\r\n{lines}\r\n5\r\nhello\r\n0\r\n\r\n");
        let mut out = Reply::new();
        open_get(false)
            .ingest(3, answer.as_bytes(), &mut out)
            .expect("ingest");
        let told = format!("{:?}", String::from_utf8_lossy(out.as_bytes()));
        assert!(!told.contains("content-length"), "{name}: {told}");
        golden(
            name,
            &[
                (2, whole(&get)),
                (3, ingest(answer.as_bytes())),
                (4, whole(&get)),
                (5, ingest(OK)),
            ],
        );
        for (status, request) in [
            ("204 No Content", &get),
            ("304 Not Modified", &get),
            ("200 OK", &head_req),
        ] {
            let answer = format!("HTTP/1.1 {status}\r\n{lines}\r\n");
            golden(
                &format!("{name}, {status}"),
                &[
                    (2, whole(request)),
                    (3, ingest(answer.as_bytes())),
                    (4, whole(&get)),
                    (5, ingest(OK)),
                ],
            );
        }
    }
}

#[test]
fn golden_a_bare_line_feed_in_the_trailers_is_refused() {
    let get = req("GET", "/lf");
    for (name, tail) in [
        ("in place of the blank line", "0\r\n\n"),
        ("at the end of a trailer", "0\r\nx-a: 1\n\r\nx-b: 2\r\n\r\n"),
        ("after a trailer", "0\r\nx-a: 1\r\n\n"),
    ] {
        let answer =
            format!("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n{tail}");
        golden(
            name,
            &[
                (2, whole(&get)),
                (3, ingest(answer.as_bytes())),
                (4, Call::Timer),
                (5, whole(&get)),
                (6, Call::Timer),
            ],
        );
    }
}

#[cfg(feature = "answer-slab")]
#[test]
fn a_dialled_answer_whose_names_collide_or_need_lowercasing_is_one_slab() {
    let (a, b) = crate::common::colliding_names();
    let answer = format!(
        "HTTP/1.1 200 OK\r\n{a}: 1\r\nCF-RAY: r\r\n{b}: 2\r\nX-Stainless-Lang: rust\r\ncontent-length: 2\r\n\r\nok"
    );
    let mut out = Reply::new();
    assert!(
        open_get(false).try_ingest_slab(3, answer.as_bytes(), &mut out),
        "a head with no repeated name was declined"
    );
    let mut got = records(out.as_bytes());
    got.retain(|(t, _)| *t != tag::TAKEN);
    let mut want = Reply::new();
    open_get(true)
        .ingest(3, answer.as_bytes(), &mut want)
        .expect("hyper reads it");
    assert_eq!(got, records(want.as_bytes()));

    let repeated = b"HTTP/1.1 200 OK\r\nx-a: 1\r\nX-A: 2\r\ncontent-length: 2\r\n\r\nok";
    assert!(!open_get(false).try_ingest_slab(3, repeated, &mut Reply::new()));
}

#[test]
fn golden_trailers_around_the_size_limit() {
    let get = req("GET", "/trailers");
    // The limit counts every trailer byte and the blank line: `x-t: ` + value + CRLF + CRLF.
    for (total, whole_answer) in [(16_383, true), (16_384, false)] {
        let value = "v".repeat(total - 9);
        let answer = format!(
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\nx-t: {value}\r\n\r\n"
        );
        golden(
            &format!("{total} trailer bytes"),
            &[
                (2, whole(&get)),
                (3, ingest(answer.as_bytes())),
                (4, Call::Timer),
            ],
        );
        let mut out = Reply::new();
        open_get(false)
            .ingest(3, answer.as_bytes(), &mut out)
            .expect("ingest");
        let ended = records(out.as_bytes())
            .iter()
            .any(|(t, _)| *t == tag::STREAM_END);
        assert_eq!(ended, whole_answer, "{total} trailer bytes");
    }
}

#[test]
fn golden_chunk_extensions_around_the_size_limit() {
    let get = req("GET", "/extensions");
    for (len, whole_answer) in [(16_383, true), (16_384, false)] {
        let extension = "e".repeat(len);
        let answer = format!(
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2;{extension}\r\nok\r\n0\r\n\r\n"
        );
        golden(
            &format!("{len} extension bytes"),
            &[
                (2, whole(&get)),
                (3, ingest(answer.as_bytes())),
                (4, Call::Timer),
            ],
        );
        let mut out = Reply::new();
        open_get(false)
            .ingest(3, answer.as_bytes(), &mut out)
            .expect("ingest");
        let ended = records(out.as_bytes())
            .iter()
            .any(|(t, _)| *t == tag::STREAM_END);
        assert_eq!(ended, whole_answer, "{len} extension bytes");
    }
}

#[test]
fn an_oversized_sealed_query_is_refused_with_nothing_written() {
    let too_long = head(&[
        P::Method("GET"),
        P::Path("/x"),
        P::Authority("peer.test"),
        P::SealedQuery("key", 1 << 20),
    ]);
    for hyper in [false, true] {
        let mut out = Reply::new();
        let mut s = if hyper {
            ClientSession::begin_hyper_only("", false, Settings::default(), 1, &mut out)
        } else {
            ClientSession::begin("", false, Settings::default(), 1, &mut out)
        }
        .unwrap();
        let mut answer = Reply::new();
        let err = call_into(&mut s, 2, &whole(&too_long), &mut answer).unwrap_err();
        assert_eq!(
            err.code(),
            busbar_plugin_sdk::fail::refused::R_INVALID,
            "hyper={hyper}"
        );
        s.timer(3, &mut answer).unwrap();
        assert!(
            crate::common::written(&records(answer.as_bytes())).is_empty(),
            "hyper={hyper}: the refused request reached the wire"
        );
    }
}

#[cfg(feature = "answer-slab")]
#[test]
fn a_head_the_slab_declines_is_parsed_once() {
    for (name, answer) in [
        ("chunked", CHUNKED),
        ("trailers", TRAILED),
        (
            "a repeated name",
            b"HTTP/1.1 200 OK\r\nx-a: 1\r\nx-a: 2\r\ncontent-length: 2\r\n\r\nok" as &[u8],
        ),
        (
            "a body still to come",
            b"HTTP/1.1 200 OK\r\ncontent-length: 20000\r\n\r\nstart",
        ),
    ] {
        let mut s = open_get(false);
        let _ = cost::take();
        let mut got = Reply::new();
        assert!(!s.try_ingest_slab(3, answer, &mut got), "{name}");
        s.ingest(3, answer, &mut got).expect("ingest");
        assert_eq!(cost::take().dialled_head_parses, 1, "{name}");
        let mut want = Reply::new();
        open_get(false)
            .ingest(3, answer, &mut want)
            .expect("ingest");
        assert_eq!(records(got.as_bytes()), records(want.as_bytes()), "{name}");
    }
}
