// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! End-to-end `ServerSession` and `ClientSession` tests over synthetic clocks and `Reply` buffers.

use busbar_plugin_sdk::memio::records::piece;
use busbar_plugin_sdk::records::{tag as generic, Records, Reply, Writer};
use busbar_plugin_sdk::transport::{tag, SH_END_STREAM};

const E_HEAD: u32 = piece::HEAD;
const E_BODY: u32 = piece::BODY;
const E_END: u32 = piece::END;
const E_REFUSE: u32 = piece::REFUSE;
const E_RESET: u32 = piece::RESET;

fn blobs_of(piece: u32, bytes: &[u8]) -> Vec<&[u8]> {
    if piece == E_END || piece == E_RESET {
        Vec::new()
    } else {
        vec![bytes]
    }
}

use crate::client::ClientSession;
use crate::common::{count, dateless, h2_get, read, status, stream, written, Answer, H2_OPENING};
use crate::server::ServerSession;
use crate::settings::Settings;

fn heads(answer: &Answer) -> Vec<(u64, bool)> {
    answer
        .iter()
        .filter(|(t, _)| *t == tag::STREAM_HEAD)
        .map(|(_, body)| {
            let flags = u32::from_le_bytes(body[8..12].try_into().expect("flags"));
            (stream(body), flags & SH_END_STREAM != 0)
        })
        .collect()
}

fn accepted(now: u64) -> ServerSession {
    let mut out = Reply::new();
    ServerSession::begin("", false, now, &mut out).expect("an accepted conn begins")
}

fn ingest(s: &mut ServerSession, now: u64, bytes: &[u8]) -> Answer {
    let mut out = Reply::new();
    s.ingest(now, bytes, &mut out).expect("ingest");
    read(&out)
}

fn emit(
    s: &mut ServerSession,
    now: u64,
    stream: u64,
    piece: u32,
    arg: u32,
    bytes: &[u8],
) -> Answer {
    let mut out = Reply::new();
    s.emit(
        now,
        stream,
        piece,
        (arg, 0),
        &blobs_of(piece, bytes),
        &mut out,
    )
    .expect("emit");
    read(&out)
}

const GET: &[u8] = b"GET /x/entries HTTP/1.1\r\nhost: peer.test\r\nauthorization: Bearer k\r\n\r\n";

#[test]
fn goodbye_discards_a_pipelined_request_before_its_head_is_announced() {
    for hyper in [false, true] {
        for reason in [CR_DRAIN, CR_REVOKED] {
            let mut s = accepted(1);
            if hyper {
                s = s.hyper_only();
            }
            assert_eq!(heads(&ingest(&mut s, 2, GET)), [(1, true)]);
            assert!(heads(&ingest(&mut s, 3, GET)).is_empty());
            let first = emit(
                &mut s,
                4,
                1,
                E_HEAD,
                SH_END_STREAM,
                status(204, &[]).as_bytes(),
            );
            assert_eq!(count(&first, tag::WAKE_AT), 1);
            assert!(heads(&first).is_empty());
            let goodbye = close(&mut s, 5, reason);
            assert_eq!(count(&goodbye, tag::CLOSE), 1);
            assert_eq!(count(&goodbye, tag::WIRE_END), 0);
            assert!(heads(&pump(&mut s, 6)).is_empty());
        }
    }
}

#[test]
fn only_transfer_encoding_gets_the_implicit_chunked_suffix() {
    let mut s = accepted(1);
    ingest(&mut s, 2, GET);
    let head = status(
        200,
        &[
            ("transfer-encoding", "gzip"),
            ("connection", "close"),
            ("trailer", "x-sum"),
        ],
    );
    let answer = emit(&mut s, 3, 1, E_HEAD, 0, head.as_bytes());
    let wire = dateless(&written(&answer));
    assert!(
        wire.contains(
            "transfer-encoding: gzip, chunked\r\nconnection: close\r\ntrailer: x-sum\r\n"
        ),
        "{wire}"
    );
}

#[test]
fn a_kept_alive_conn_serves_one_request_after_another() {
    let mut s = accepted(1);
    let first = ingest(&mut s, 2, GET);
    assert_eq!(heads(&first), [(1, true)]);
    let answer = emit(
        &mut s,
        3,
        1,
        E_HEAD,
        SH_END_STREAM,
        status(200, &[]).as_bytes(),
    );
    let mut wire = written(&answer);
    wire.extend(release(&mut s, 3, 1));
    assert!(
        wire.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "{:?}",
        String::from_utf8_lossy(&wire)
    );
    let second = ingest(&mut s, 4, GET);
    assert_eq!(heads(&second), [(2, true)]);
    assert_eq!(count(&second, tag::CLOSE), 0);
}

#[test]
fn a_request_head_is_method_target_authority_scheme_then_its_lines() {
    let mut s = accepted(1);
    let answer = ingest(&mut s, 2, GET);
    let (_, body) = answer
        .iter()
        .find(|(t, _)| *t == tag::STREAM_HEAD)
        .expect("a head");
    let mut want = Reply::new();
    want.put_text(generic::H_METHOD, "GET").expect("fits");
    want.put_text(generic::H_PATH, "/x/entries").expect("fits");
    want.put_text(generic::H_AUTHORITY, "peer.test")
        .expect("fits");
    want.put_text(generic::H_SCHEME, "http").expect("fits");
    want.put_pair(generic::PAIR, "authorization", b"Bearer k")
        .expect("fits");
    assert_eq!(&body[16..], want.as_bytes());
}

#[test]
fn a_request_body_is_body_then_end() {
    let mut s = accepted(1);
    let head = ingest(
        &mut s,
        2,
        b"POST /xx/echo HTTP/1.1\r\nhost: peer.test\r\ncontent-length: 2\r\n\r\n",
    );
    assert_eq!(heads(&head), [(1, false)]);
    let body = ingest(&mut s, 3, b"hi");
    let got: Vec<(u16, &[u8])> = body
        .iter()
        .filter(|(t, _)| *t == tag::STREAM_BODY || *t == tag::STREAM_END)
        .map(|(t, b)| (*t, &b[..]))
        .collect();
    assert_eq!(got.len(), 2, "{body:?}");
    assert_eq!(got[0].0, tag::STREAM_BODY);
    assert_eq!(&got[0].1[16..], b"hi");
    assert_eq!(got[1].0, tag::STREAM_END);
}

#[test]
fn a_response_is_written_as_handed() {
    let mut s = accepted(1);
    ingest(&mut s, 2, GET);
    let mut wire = written(&emit(
        &mut s,
        3,
        1,
        E_HEAD,
        0,
        status(
            200,
            &[("content-type", "text/plain"), ("content-length", "2")],
        )
        .as_bytes(),
    ));
    wire.extend(written(&emit(&mut s, 4, 1, E_BODY, 0, b"ok")));
    wire.extend(written(&emit(&mut s, 5, 1, E_END, 0, b"")));
    wire.extend(release(&mut s, 6, 1));
    let text = String::from_utf8_lossy(&wire).into_owned();
    assert!(
        text.starts_with("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\n"),
        "{text:?}"
    );
    assert!(text.ends_with("\r\n\r\nok"), "{text:?}");
}

fn release(s: &mut ServerSession, now: u64, _stream: u64) -> Vec<u8> {
    let mut out = Reply::new();
    s.timer(now, &mut out).expect("timer");
    written(&read(&out))
}

#[test]
fn the_h1_wire_is_pinned() {
    let mut s = accepted(1);
    let mut wire = Vec::new();
    ingest(&mut s, 2, GET);
    let head = status(
        200,
        &[("content-type", "text/plain"), ("content-length", "2")],
    );
    wire.extend(written(&emit(&mut s, 3, 1, E_HEAD, 0, head.as_bytes())));
    wire.extend(written(&emit(&mut s, 4, 1, E_BODY, 0, b"ok")));
    wire.extend(written(&emit(&mut s, 5, 1, E_END, 0, b"")));
    wire.extend(release(&mut s, 6, 1));
    wire.extend(written(&ingest(&mut s, 7, GET)));
    let head = status(200, &[("content-type", "text/event-stream")]);
    wire.extend(written(&emit(&mut s, 8, 2, E_HEAD, 0, head.as_bytes())));
    wire.extend(written(&emit(&mut s, 9, 2, E_BODY, 0, b"data: a\n\n")));
    wire.extend(written(&emit(&mut s, 10, 2, E_BODY, 0, b"data: b\n\n")));
    wire.extend(written(&emit(&mut s, 11, 2, E_END, 0, b"")));
    wire.extend(release(&mut s, 12, 2));
    wire.extend(written(&ingest(&mut s, 13, GET)));
    wire.extend(written(&emit(&mut s, 14, 3, E_REFUSE, 429, b"budget")));
    wire.extend(release(&mut s, 15, 3));
    let mut out = Reply::new();
    s.timer(16, &mut out).expect("timer");
    wire.extend(written(&read(&out)));
    assert_eq!(
        dateless(&wire),
        concat!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\n\r\nok",
            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n",
            "9\r\ndata: a\n\n\r\n9\r\ndata: b\n\n\r\n0\r\n\r\n",
            "HTTP/1.1 429 Too Many Requests\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 6\r\n\r\nbudget",
        )
    );
}

#[test]
fn a_stream_core_reset_says_nothing_more() {
    let mut s = accepted(1);
    ingest(&mut s, 2, GET);
    let answer = emit(&mut s, 3, 1, E_RESET, 0, b"");
    assert_eq!(count(&answer, tag::STREAM_RESET), 0);
    let mut out = Reply::new();
    s.timer(4, &mut out).expect("timer");
    assert_eq!(count(&read(&out), tag::STREAM_RESET), 0);
}

fn dial_head(path: &str) -> Reply {
    let mut w = Reply::new();
    w.put_text(generic::H_METHOD, "GET").expect("fits");
    w.put_text(generic::H_PATH, path).expect("fits");
    w.put_text(generic::H_AUTHORITY, "peer.test").expect("fits");
    w.put_text(generic::H_SCHEME, "http").expect("fits");
    w.put_pair(generic::PAIR, "accept", b"*/*").expect("fits");
    w
}

#[test]
fn a_dialled_exchange_writes_the_head_and_reads_the_answer() {
    let mut out = Reply::new();
    let mut s = ClientSession::begin("", false, Settings::default(), 1, &mut out)
        .expect("a dialled conn begins");
    let mut out = Reply::new();
    s.emit(
        2,
        0,
        E_HEAD,
        (SH_END_STREAM, 0),
        &[dial_head("/x/entries/my item1?alt=sse").as_bytes()],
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
    assert_eq!(
        String::from_utf8_lossy(&wire),
        "GET /x/entries/my%20item1?alt=sse HTTP/1.1\r\naccept: */*\r\nhost: peer.test\r\n\r\n"
    );
    let mut out = Reply::new();
    s.ingest(
        4,
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok",
        &mut out,
    )
    .expect("ingest");
    let answer = read(&out);
    assert_eq!(heads(&answer), [(1, false)]);
    let body: Vec<&[u8]> = answer
        .iter()
        .filter(|(t, _)| *t == tag::STREAM_BODY)
        .map(|(_, b)| &b[16..])
        .collect();
    assert_eq!(body, [b"ok"]);
    assert_eq!(count(&answer, tag::STREAM_END), 1);
}

const ASKS_H2C: &[u8] =
    b"GET /a HTTP/1.1\r\nhost: t\r\nupgrade: h2c\r\nconnection: upgrade\r\n\r\n";
const ASKS_WS: &[u8] =
    b"GET /ws HTTP/1.1\r\nhost: t\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\n";

fn upgrade(answer: &Answer) -> (Vec<&[u8]>, Vec<&[u8]>) {
    let of = |want: u16| {
        answer
            .iter()
            .filter(|(t, _)| *t == want)
            .map(|(_, b)| &b[..])
            .collect::<Vec<_>>()
    };
    (of(tag::UPGRADE), of(tag::LEFTOVER))
}

#[test]
fn a_101_on_the_first_request_hands_over_what_followed_its_head() {
    let mut s = accepted(1);
    let mut first = ASKS_WS.to_vec();
    first.extend_from_slice(b"frame");
    assert_eq!(heads(&ingest(&mut s, 2, &first)), [(1, true)]);
    let answer = emit(&mut s, 3, 1, E_HEAD, 0, status(101, &[]).as_bytes());
    assert_eq!(
        upgrade(&answer),
        (vec![&b"websocket"[..]], vec![&b"frame"[..]])
    );
    assert_eq!(written(&answer), b"");
}

#[test]
fn a_101_on_a_first_request_with_a_body_is_refused() {
    let mut s = accepted(1);
    let mut first = ASKS_WS[..ASKS_WS.len() - 2].to_vec();
    first.extend_from_slice(b"content-length: 4\r\n\r\nbodyframe");
    assert_eq!(heads(&ingest(&mut s, 2, &first)), [(1, false)]);
    let mut out = Reply::new();
    let answer = s.emit(
        3,
        1,
        E_HEAD,
        (0, 0),
        &[status(101, &[]).as_bytes()],
        &mut out,
    );
    let answered = read(&out);
    assert!(
        answer.is_err(),
        "a 101 on a request with a body was taken: {:?}",
        upgrade(&answered)
    );
    assert_eq!(upgrade(&answered), (Vec::new(), Vec::new()));
}

#[test]
fn a_conn_is_tls_by_alpn_sni_or_peer_certificate() {
    assert!(!crate::carried_by_tls("", "", b""));
    assert!(crate::carried_by_tls("h2", "", b""));
    assert!(crate::carried_by_tls("", "peer.test", b""));
    assert!(crate::carried_by_tls("", "", b"\x30\x82"));
}

#[test]
fn a_101_on_a_later_request_is_refused() {
    let mut s = accepted(1);
    assert_eq!(heads(&ingest(&mut s, 2, ASKS_H2C)), [(1, true)]);
    emit(
        &mut s,
        3,
        1,
        E_HEAD,
        SH_END_STREAM,
        status(200, &[]).as_bytes(),
    );
    assert_eq!(heads(&ingest(&mut s, 4, ASKS_WS)), [(2, true)]);
    let mut out = Reply::new();
    let answer = s.emit(
        5,
        2,
        E_HEAD,
        (0, 0),
        &[status(101, &[]).as_bytes()],
        &mut out,
    );
    assert!(
        answer.is_err(),
        "a 101 on the second request was taken: {:?}",
        upgrade(&read(&out))
    );
}

#[test]
fn a_101_on_a_pipelined_second_request_is_refused() {
    let mut s = accepted(1);
    let mut both = GET.to_vec();
    both.extend_from_slice(ASKS_WS);
    assert_eq!(heads(&ingest(&mut s, 2, &both)), [(1, true)]);
    emit(
        &mut s,
        3,
        1,
        E_HEAD,
        SH_END_STREAM,
        status(200, &[]).as_bytes(),
    );
    let mut out = Reply::new();
    s.timer(4, &mut out).expect("timer");
    assert_eq!(heads(&read(&out)), [(2, true)]);
    let mut out = Reply::new();
    let answer = s.emit(
        5,
        2,
        E_HEAD,
        (0, 0),
        &[status(101, &[]).as_bytes()],
        &mut out,
    );
    assert!(
        answer.is_err(),
        "a 101 on the pipelined second request was taken: {:?}",
        upgrade(&read(&out))
    );
}

#[test]
fn a_conn_that_is_not_http_gets_a_400_and_is_closed() {
    let mut s = accepted(1);
    let answer = ingest(&mut s, 2, b"\x01\x02 this is not http\r\n\r\n");
    let wire = written(&answer);
    assert!(
        wire.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
        "{:?}",
        String::from_utf8_lossy(&wire)
    );
    assert_eq!(count(&answer, tag::CLOSE), 1, "{answer:?}");
}

#[test]
fn a_cleartext_preface_in_pieces_is_http2() {
    let mut s = accepted(1);
    let first = ingest(&mut s, 2, b"PRI * HTTP/2.0\r\n");
    assert_eq!((heads(&first).len(), written(&first).len()), (0, 0));
    let mut rest = b"\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00".to_vec();
    rest.extend(h2_get(1));
    let answer = ingest(&mut s, 3, &rest);
    assert_eq!(heads(&answer), [(1, true)]);
    let wire = written(&answer);
    assert_eq!(
        wire.get(3..9),
        Some(&b"\x04\x00\x00\x00\x00\x00"[..]),
        "{wire:?}"
    );
}

#[test]
fn a_conn_off_the_preface_is_http1_with_its_first_bytes() {
    let mut s = accepted(1);
    assert_eq!(heads(&ingest(&mut s, 2, b"G")), []);
    assert_eq!(heads(&ingest(&mut s, 3, &GET[1..])), [(1, true)]);
    let mut s = accepted(1);
    assert_eq!(heads(&ingest(&mut s, 2, b"PRI * HTTP/1")), []);
    let answer = ingest(&mut s, 3, b".1\r\nhost: t\r\n\r\n");
    let wire = written(&answer);
    assert!(
        !wire.starts_with(b"\x00"),
        "a conn off the preface was answered as HTTP/2: {wire:?}"
    );
}

// RFC 9113 §3.4: diverging after `PRI * HTTP/2.0` is an HTTP/2 connection error; close without GOAWAY.
#[test]
fn a_cleartext_conn_off_the_preface_after_its_pri_line_is_closed_with_nothing_written() {
    let cases: [&[&[u8]]; 4] = [
        &[b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n"],
        &[b"PRI * HTTP/2.0", b"\r\n\r\nSM\r\n\nX"],
        &[b"PRI * HTTP/2.0\r\nhost: t\r\n\r\n"],
        &[b"PRI * HTTP/2.0\r\n\r\nSM", b""],
    ];
    for idle_first in [false, true] {
        for pieces in cases {
            let mut s = accepted(1);
            if idle_first {
                idle(&mut s, 2);
            }
            let mut answer = Answer::new();
            for (now, piece) in (3u64..).zip(pieces.iter()) {
                answer.extend(ingest(&mut s, now, piece));
            }
            let mut out = Reply::new();
            s.timer(9, &mut out).expect("timer");
            answer.extend(read(&out));
            let what = format!("idle first {idle_first}: {pieces:?}");
            assert_eq!(heads(&answer), [], "{what}");
            assert_eq!(
                written(&answer),
                b"",
                "{what}: a conn that sent PRI * HTTP/2.0 was answered"
            );
            assert!(count(&answer, tag::CLOSE) >= 1, "{what}: {answer:?}");
        }
    }
    // Off the PRI line itself (its fourteenth byte, the version's last digit) it is still HTTP/1.1's.
    let mut s = accepted(1);
    let answer = ingest(&mut s, 2, b"PRI * HTTP/2.1\r\nhost: t\r\n\r\n");
    assert!(
        !written(&answer).is_empty(),
        "a conn off the PRI line is HTTP/1.1's to answer: {answer:?}"
    );
}

#[test]
fn a_conn_that_negotiated_h2_is_http2_only() {
    let mut out = Reply::new();
    let mut s = ServerSession::begin("h2", true, 1, &mut out).expect("an accepted conn begins");
    let wire = written(&read(&out));
    assert_eq!(
        wire.get(3..9),
        Some(&b"\x04\x00\x00\x00\x00\x00"[..]),
        "{wire:?}"
    );
    let answer = ingest(&mut s, 2, GET);
    assert_eq!(heads(&answer), []);
    let wire = written(&answer);
    assert!(
        !wire.windows(8).any(|w| w == b"HTTP/1.1"),
        "HTTP/1.1 was served on an h2 conn: {:?}",
        String::from_utf8_lossy(&wire)
    );
}

#[test]
fn a_conn_whose_head_timed_out_is_closed() {
    let mut s = accepted(1);
    let begun = ingest(&mut s, 2, b"GET /slow HTTP/1.1\r\nhost: t\r\n");
    assert_eq!((heads(&begun).len(), count(&begun, tag::CLOSE)), (0, 0));
    let mut out = Reply::new();
    s.timer(31_000_000_000, &mut out).expect("timer");
    let late = read(&out);
    assert_eq!(count(&late, tag::CLOSE), 1, "{late:?}");
}

#[test]
fn a_conn_stalled_inside_the_preface_is_closed_at_the_head_timeout() {
    const TIMEOUT: u64 = 30_000_000_000;
    let cases: [&[u8]; 4] = [
        b"P",
        b"PRI * HTTP/2",
        b"PRI * HTTP/2.0\r\n",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r",
    ];
    for idle_first in [false, true] {
        for stalled in cases {
            let what = format!(
                "idle first {idle_first}: {}",
                String::from_utf8_lossy(stalled)
            );
            let mut s = accepted(1);
            if idle_first {
                idle(&mut s, 2);
            }
            let first = 3;
            let begun = ingest(&mut s, first, stalled);
            assert_eq!(
                (heads(&begun).len(), count(&begun, tag::CLOSE)),
                (0, 0),
                "{what}"
            );
            assert!(
                count(&begun, tag::WAKE_AT) >= 1,
                "{what}: a conn stalled inside the preface asked for no wake: {begun:?}"
            );
            let mut out = Reply::new();
            s.timer(first + TIMEOUT - 1, &mut out).expect("timer");
            let early = read(&out);
            assert_eq!(
                (count(&early, tag::CLOSE), written(&early)),
                (0, Vec::new()),
                "{what}: closed before its deadline: {early:?}"
            );
            let mut out = Reply::new();
            s.timer(first + TIMEOUT, &mut out).expect("timer");
            let late = read(&out);
            assert_eq!(count(&late, tag::CLOSE), 1, "{what}: {late:?}");
            assert_eq!(
                written(&late),
                b"",
                "{what}: a conn stalled inside the preface was answered"
            );
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn dialled(alpn: &str, tls: bool, arg: u32, head: &Reply) -> (ClientSession, Vec<u8>) {
    let mut out = Reply::new();
    let mut s = ClientSession::begin(alpn, tls, Settings::default(), 1, &mut out).expect("begin");
    let mut wire = written(&read(&out));
    let mut out = Reply::new();
    s.emit(2, 0, E_HEAD, (arg, 0), &[head.as_bytes()], &mut out)
        .expect("the head opens an exchange");
    wire.extend(written(&read(&out)));
    let mut out = Reply::new();
    s.timer(3, &mut out).expect("timer");
    wire.extend(written(&read(&out)));
    (s, wire)
}

#[test]
fn a_dialled_body_states_its_length_and_follows_the_head() {
    let mut head = Reply::new();
    head.put_text(generic::H_METHOD, "POST").expect("fits");
    head.put_text(generic::H_PATH, "/x/submitted")
        .expect("fits");
    head.put_pair(generic::PAIR, "host", b"up.test")
        .expect("fits");
    head.put_pair(generic::PAIR, "x-api-key", b"k")
        .expect("fits");
    head.put_pod(
        generic::H_BODY_LEN,
        &busbar_plugin_sdk::records::U64Rec { value: 2 },
    )
    .expect("fits");
    let (mut s, mut wire) = dialled("http/1.1", true, 0, &head);
    for (piece, bytes) in [(E_BODY, &b"hi"[..]), (E_END, &b""[..])] {
        let mut out = Reply::new();
        s.emit(4, 1, piece, (0, 0), &blobs_of(piece, bytes), &mut out)
            .expect("emit");
        wire.extend(written(&read(&out)));
    }
    assert_eq!(
        String::from_utf8_lossy(&wire),
        "POST /x/submitted HTTP/1.1\r\nhost: up.test\r\nx-api-key: k\r\ncontent-length: 2\r\n\r\nhi"
    );
}

#[test]
fn a_dialled_h2_request_is_pinned() {
    let mut head = Reply::new();
    head.put_text(generic::H_METHOD, "GET").expect("fits");
    head.put_text(generic::H_PATH, "/x/my item?q=1")
        .expect("fits");
    head.put_text(generic::H_AUTHORITY, "peer.test")
        .expect("fits");
    head.put_text(generic::H_SCHEME, "HTTPS").expect("fits");
    head.put_pair(generic::PAIR, "host", b"ignored.test")
        .expect("fits");
    head.put_pair(generic::PAIR, "accept", b"*/*")
        .expect("fits");
    let (_s, wire) = dialled("h2", true, SH_END_STREAM, &head);
    assert_eq!(
        hex(&wire),
        concat!(
            "505249202a20485454502f322e300d0a0d0a534d0d0a0d0a",
            "000018040000000000000200000000000400100000000500004000000600004000",
            "000004080000000000003f0001",
            "00001e01050000000182874186aca5b1749509048d63cb14fa5440324b4ff9da00ff",
            "5383f963e7"
        )
    );
}

#[test]
fn a_body_larger_than_an_answer_arrives_once() {
    let body: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let mut request = format!(
        "POST /upload HTTP/1.1\r\nhost: t\r\ncontent-length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(&body);
    let mut s = accepted(1);
    let mut got = Vec::new();
    let mut ended = 0;
    let mut room = vec![0u8; 20 * 1024];
    let mut take = |answer: &[u8]| {
        for rec in Records::new(answer) {
            let Ok(rec) = rec else {
                panic!("an answer is not well-formed records")
            };
            match rec.tag {
                tag::STREAM_BODY => got.extend_from_slice(&rec.body[16..]),
                tag::STREAM_END => ended += 1,
                _ => {}
            }
        }
    };
    let mut out = busbar_plugin_sdk::records::Fixed::new(&mut room);
    s.ingest(2, &request, &mut out).expect("ingest");
    take(out.as_bytes());
    for now in 3..200 {
        let mut out = busbar_plugin_sdk::records::Fixed::new(&mut room);
        s.timer(now, &mut out).expect("timer");
        take(out.as_bytes());
    }
    assert_eq!(ended, 1);
    assert_eq!(got.len(), body.len());
    assert!(got == body, "the body core was handed is not the body sent");
}

fn h2_opening() -> Vec<u8> {
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_get(1));
    opening
}

#[test]
fn negotiated_h2_never_publishes_an_http1_request() {
    for idle_first in [false, true] {
        let mut out = Reply::new();
        let mut s = ServerSession::begin("h2", true, 1, &mut out).expect("begin h2");
        if idle_first {
            idle(&mut s, 2);
        }
        let mut answer = ingest(&mut s, 3, GET);
        let mut out = Reply::new();
        s.timer(4, &mut out).expect("timer");
        answer.extend(read(&out));
        assert_eq!(heads(&answer), [], "idle first: {idle_first}");
        assert!(count(&answer, tag::CLOSE) >= 1, "{answer:?}");
        assert_eq!(s.streams(), 0);
    }
}

#[test]
fn negotiated_http1_never_accepts_an_http2_request() {
    for idle_first in [false, true] {
        let mut out = Reply::new();
        let mut s = ServerSession::begin("http/1.1", true, 1, &mut out).expect("begin http1");
        if idle_first {
            idle(&mut s, 2);
        }
        let mut answer = ingest(&mut s, 3, &h2_opening());
        let mut out = Reply::new();
        s.timer(4, &mut out).expect("timer");
        answer.extend(read(&out));
        assert_eq!(heads(&answer), [], "idle first: {idle_first}");
        assert!(count(&answer, tag::CLOSE) >= 1, "{answer:?}");
        assert_eq!(s.streams(), 0);
    }
}

#[test]
fn an_idle_negotiated_conn_preserves_its_protocol() {
    for (alpn, request) in [("http/1.1", GET.to_vec()), ("h2", h2_opening())] {
        let mut out = Reply::new();
        let mut s = ServerSession::begin(alpn, true, 1, &mut out).expect("begin");
        idle(&mut s, 2);
        let answer = ingest(&mut s, 3, &request);
        assert_eq!(heads(&answer), [(1, true)], "{alpn}");
        assert_eq!(count(&answer, tag::CLOSE), 0, "{alpn}: {answer:?}");
    }
}

#[test]
fn an_unknown_server_alpn_is_rejected() {
    let mut out = Reply::new();
    assert!(ServerSession::begin("other-protocol", true, 1, &mut out).is_err());
    let answer = read(&out);
    assert_eq!(heads(&answer), []);
}

#[test]
fn an_h2_server_rejects_even_ids_below_its_request_watermark() {
    use busbar_plugin_sdk::fail::refused::R_NOT_FOUND;

    let mut s = accepted(1);
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_get(3));
    assert_eq!(heads(&ingest(&mut s, 2, &opening)), [(3, true)]);
    let mut out = Reply::new();
    let fail = s
        .emit(3, 2, E_RESET, (0, 0), &[], &mut out)
        .expect_err("an even ID cannot name an inbound HTTP/2 request");
    assert_eq!(fail.code(), R_NOT_FOUND);
    s.emit(4, 1, E_RESET, (0, 0), &[], &mut out)
        .expect("a late reset of an implicitly closed lower odd ID is accepted");
}

#[test]
fn a_stream_core_reset_is_forgotten() {
    let mut s = accepted(1);
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_get(1));
    assert_eq!(heads(&ingest(&mut s, 2, &opening)), [(1, true)]);
    emit(&mut s, 3, 1, E_RESET, 0, b"");
    for n in 2..40u32 {
        let now = u64::from(n) * 10;
        let id = u64::from(2 * n - 1);
        assert_eq!(
            heads(&ingest(&mut s, now, &h2_get(2 * n - 1))),
            [(id, true)]
        );
        emit(&mut s, now + 1, id, E_RESET, 0, b"");
        let mut out = Reply::new();
        s.timer(now + 2, &mut out).expect("timer");
        assert_eq!(count(&read(&out), tag::STREAM_RESET), 0);
    }
    assert_eq!(s.streams(), 0);
}

#[test]
fn a_dialled_conn_hyper_gave_up_on_is_closed() {
    let (mut s, _) = dialled("http/1.1", false, SH_END_STREAM, &dial_head("/"));
    let mut out = Reply::new();
    s.ingest(4, b"\x01\x02 this is not http\r\n\r\n", &mut out)
        .expect("ingest");
    let mut answer = read(&out);
    let mut out = Reply::new();
    s.timer(5, &mut out).expect("timer");
    answer.extend(read(&out));
    assert_eq!(count(&answer, tag::STREAM_RESET), 1, "{answer:?}");
    assert!(count(&answer, tag::CLOSE) >= 1, "{answer:?}");
}

fn idle(s: &mut ServerSession, now: u64) -> Answer {
    let mut out = Reply::new();
    s.emit(now, 0, piece::IDLE, (0, 0), &[], &mut out)
        .expect("a server session takes the idle notice");
    read(&out)
}

fn served_once(s: &mut ServerSession) {
    assert_eq!(heads(&ingest(s, 2, GET)), [(1, true)]);
    let mut wire = written(&emit(
        s,
        3,
        1,
        E_HEAD,
        SH_END_STREAM,
        status(200, &[]).as_bytes(),
    ));
    wire.extend(release(s, 3, 1));
    assert!(
        wire.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "{:?}",
        dateless(&wire)
    );
    assert_eq!(s.streams(), 0);
}

#[test]
fn an_idle_h1_conn_lets_go_of_hyper_and_serves_the_next_request() {
    let mut s = accepted(1).hyper_only();
    served_once(&mut s);
    assert!(
        s.holders() > 1,
        "hyper's connection is up before the notice"
    );
    assert_eq!(
        idle(&mut s, 5),
        Answer::new(),
        "the idle notice answers no record"
    );
    assert_eq!(
        s.holders(),
        1,
        "hyper's connection outlived the idle notice"
    );
    let second = ingest(&mut s, 6, GET);
    assert_eq!(heads(&second), [(2, true)]);
    assert_eq!(count(&second, tag::CLOSE), 0);
    let mut wire = written(&emit(
        &mut s,
        7,
        2,
        E_HEAD,
        SH_END_STREAM,
        status(200, &[]).as_bytes(),
    ));
    wire.extend(release(&mut s, 7, 2));
    assert!(
        wire.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "{:?}",
        dateless(&wire)
    );
    assert_eq!(idle(&mut s, 9), Answer::new());
    assert_eq!(s.holders(), 1);
}

#[test]
fn an_idle_conn_with_no_byte_lets_go_and_still_reads_either_protocol() {
    let mut s = accepted(1);
    assert_eq!(idle(&mut s, 2), Answer::new());
    assert_eq!(s.holders(), 1);
    assert_eq!(heads(&ingest(&mut s, 3, GET)), [(1, true)]);

    let mut s = accepted(1);
    assert_eq!(idle(&mut s, 2), Answer::new());
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_get(1));
    assert_eq!(heads(&ingest(&mut s, 3, &opening)), [(1, true)]);
}

#[test]
fn an_accepted_plain_conn_holds_no_hyper_connection_until_its_first_byte() {
    let mut s = accepted(1);
    assert_eq!(
        s.holders(),
        1,
        "begin made hyper's connection before the conn's first byte"
    );
    assert_eq!(heads(&ingest(&mut s, 2, GET)), [(1, true)]);
    assert_eq!(s.holders(), 1, "a whole request made a hyper connection");
    let mut s = accepted(1);
    assert_eq!(heads(&ingest(&mut s, 2, &GET[..3])), []);
    assert!(s.holders() > 1, "the first byte made no hyper connection");

    let mut s = accepted(1);
    assert_eq!(s.holders(), 1);
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_get(1));
    assert_eq!(heads(&ingest(&mut s, 2, &opening)), [(1, true)]);
}

#[test]
fn an_idle_h2_conn_keeps_its_connection() {
    let mut s = accepted(1);
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_get(1));
    assert_eq!(heads(&ingest(&mut s, 2, &opening)), [(1, true)]);
    emit(&mut s, 3, 1, E_RESET, 0, b"");
    let mut out = Reply::new();
    s.timer(4, &mut out).expect("timer");
    assert_eq!(s.streams(), 0);
    let before = s.holders();
    assert_eq!(idle(&mut s, 5), Answer::new());
    assert_eq!(
        s.holders(),
        before,
        "an HTTP/2 conn let go of its connection"
    );
    assert_eq!(heads(&ingest(&mut s, 6, &h2_get(3))), [(3, true)]);
}

#[test]
fn a_head_still_arriving_is_kept_through_the_idle_notice() {
    let mut s = accepted(1);
    assert_eq!(
        heads(&ingest(&mut s, 2, b"GET /slow HTTP/1.1\r\nhost: t\r\n")),
        []
    );
    assert_eq!(idle(&mut s, 3), Answer::new());
    assert!(s.holders() > 1, "a conn mid-head let go of hyper");
    assert_eq!(heads(&ingest(&mut s, 4, b"\r\n")), [(1, true)]);

    let mut s = accepted(1);
    served_once(&mut s);
    assert_eq!(
        heads(&ingest(&mut s, 4, b"GET /slow HTTP/1.1\r\nhost: t\r\n")),
        []
    );
    assert_eq!(idle(&mut s, 5), Answer::new());
    assert!(s.holders() > 1, "a conn mid-head let go of hyper");
    assert_eq!(heads(&ingest(&mut s, 6, b"\r\n")), [(2, true)]);
}

#[test]
fn an_idle_conn_keeps_the_deadline_of_its_next_head() {
    let mut s = accepted(1);
    served_once(&mut s);
    assert_eq!(idle(&mut s, 5), Answer::new());
    assert_eq!(s.holders(), 1);
    let begun = ingest(&mut s, 20_000_000_000, b"GET /slow HTTP/1.1\r\nhost: t\r\n");
    assert_eq!((heads(&begun).len(), count(&begun, tag::CLOSE)), (0, 0));
    let mut out = Reply::new();
    s.timer(31_000_000_000, &mut out).expect("timer");
    let late = read(&out);
    assert_eq!(count(&late, tag::CLOSE), 1, "{late:?}");

    let mut s = accepted(1);
    served_once(&mut s);
    assert_eq!(idle(&mut s, 5), Answer::new());
    let mut out = Reply::new();
    s.timer(31_000_000_000, &mut out).expect("timer");
    let late = read(&out);
    assert_eq!(count(&late, tag::CLOSE), 1, "{late:?}");
}

#[test]
fn the_idle_notice_is_refused_off_its_shape_and_on_a_dial() {
    use busbar_plugin_sdk::fail::refused::R_INVALID;
    let mut s = accepted(1);
    served_once(&mut s);
    let mut out = Reply::new();
    let fail = s
        .emit(5, 1, piece::IDLE, (0, 0), &[], &mut out)
        .expect_err("an idle notice on a stream");
    assert_eq!(fail.code(), R_INVALID);
    let fail = s
        .emit(5, 0, piece::IDLE | piece::CLOSE, (0, 0), &[], &mut out)
        .expect_err("an idle notice with another piece");
    assert_eq!(fail.code(), R_INVALID);

    let (mut d, _) = dialled("http/1.1", false, SH_END_STREAM, &dial_head("/"));
    let mut out = Reply::new();
    let fail = d
        .emit(4, 0, piece::IDLE, (0, 0), &[], &mut out)
        .expect_err("a dial takes no idle notice");
    assert_eq!(fail.code(), R_INVALID);
}

const GET_A: &[u8] = b"GET /a HTTP/1.1\r\nhost: t\r\n\r\n";
const GET_B: &[u8] = b"GET /b HTTP/1.1\r\nhost: t\r\n\r\n";

fn answer_200(s: &mut ServerSession, now: u64, stream: u64) -> Answer {
    let mut all = emit(
        s,
        now,
        stream,
        E_HEAD,
        SH_END_STREAM,
        status(200, &[]).as_bytes(),
    );
    let mut out = Reply::new();
    s.timer(now, &mut out).expect("timer");
    all.extend(read(&out));
    all
}

fn json_post(len: usize) -> Vec<u8> {
    let mut post = format!(
        "POST /v1/chat HTTP/1.1\r\nhost: t\r\ncontent-type: application/json\r\ncontent-length: {len}\r\n\r\n"
    )
    .into_bytes();
    let end = post.len() + len;
    post.push(b'{');
    post.resize(end - 1, b' ');
    post.push(b'}');
    post
}

#[test]
fn a_json_post_hyper_took_returns_the_conn_to_the_fast_path() {
    let cases: [(usize, &[usize]); 5] = [
        (9_000, &[]),
        (9_000, &[40]),
        (9_000, &[5_000]),
        (100, &[140]),
        (40_000, &[16_384, 32_768]),
    ];
    for (len, cuts) in cases {
        let post = json_post(len);
        let end = post.len();
        let mut s = accepted(1);
        let mut told = Answer::new();
        let (mut at, mut now) = (0, 2);
        for &cut in cuts.iter().chain([&end]) {
            told.extend(ingest(&mut s, now, &post[at..cut]));
            at = cut;
            now += 1;
        }
        assert_eq!(heads(&told), [(1, false)], "{len} {cuts:?}");
        assert_eq!(count(&told, tag::STREAM_END), 1, "{len} {cuts:?}");
        assert!(s.holders() > 1, "{len} {cuts:?}: hyper did not take it");
        answer_200(&mut s, 10, 1);
        assert_eq!(s.streams(), 0);
        assert_eq!(heads(&ingest(&mut s, 11, GET_A)), [(2, true)]);
        assert_eq!(s.holders(), 1, "{len} {cuts:?}: the conn stayed on hyper");
    }
}

#[test]
fn an_idle_conn_lets_go_of_hyper_after_a_request_with_a_body() {
    let mut s = accepted(1);
    ingest(&mut s, 2, &json_post(9_000));
    answer_200(&mut s, 3, 1);
    assert_eq!(idle(&mut s, 4), Answer::new());
    assert_eq!(s.holders(), 1, "hyper's buffers outlived the idle notice");
}

#[test]
fn a_head_begun_behind_a_body_is_never_let_go() {
    let post = json_post(9_000);
    for cut in 1..GET_B.len() {
        let mut s = accepted(1);
        ingest(&mut s, 2, &[&post[..], &GET_B[..cut]].concat());
        answer_200(&mut s, 3, 1);
        assert_eq!(idle(&mut s, 4), Answer::new());
        assert!(s.holders() > 1, "a head part-read was let go at byte {cut}");
        let rest = ingest(&mut s, 5, &GET_B[cut..]);
        assert_eq!(heads(&rest), [(2, true)], "cut {cut}");
    }
}

#[test]
fn input_over_the_held_bound_stays_with_the_host_and_is_not_lost() {
    let bound = crate::fast::HOLD_MAX;
    let post = json_post(600_000);
    let offer = |s: &mut ServerSession, now: u64, rest: &[u8]| {
        let mut out = Reply::new();
        s.ingest_bounded(now, rest, &mut out).expect("ingest");
        read(&out)
    };
    let mut s = accepted(1);
    ingest(&mut s, 2, GET_A);
    let first = offer(&mut s, 3, &post);
    assert_eq!(taken(&first), [len32(&post[..bound])]);
    assert_eq!(taken(&offer(&mut s, 4, &post[bound..])), [0]);
    let next = answer_200(&mut s, 5, 1);
    let rest = offer(&mut s, 6, &post[bound..]);
    assert_eq!(taken(&rest), [len32(&post[bound..])]);
    let got: Vec<u8> = next
        .iter()
        .chain(&rest)
        .filter(|(t, _)| *t == tag::STREAM_BODY)
        .flat_map(|(_, body)| body[16..].iter().copied())
        .collect();
    assert!(got == post[post.len() - 600_000..], "held input was lost");
}

#[test]
fn a_pipelined_pair_survives_an_idle_notice_while_the_first_is_open() {
    let mut s = accepted(1);
    let mut both = GET_A.to_vec();
    both.extend_from_slice(GET_B);
    let first = ingest(&mut s, 2, &both);
    assert_eq!(heads(&first)[0], (1, true));
    assert_eq!(idle(&mut s, 3), Answer::new());
    assert!(s.holders() > 1, "a conn with a stream open let go of hyper");
    let mut seen = heads(&first);
    let one = answer_200(&mut s, 4, 1);
    assert!(
        written(&one).starts_with(b"HTTP/1.1 200 OK\r\n"),
        "{:?}",
        dateless(&written(&one))
    );
    seen.extend(heads(&one));
    assert_eq!(
        seen,
        [(1, true), (2, true)],
        "the pipelined request was lost"
    );
    assert_eq!(idle(&mut s, 5), Answer::new());
    assert!(s.holders() > 1, "a conn with a stream open let go of hyper");
    let two = answer_200(&mut s, 6, 2);
    assert!(
        written(&two).starts_with(b"HTTP/1.1 200 OK\r\n"),
        "{:?}",
        dateless(&written(&two))
    );
    assert_eq!(s.streams(), 0);
    assert_eq!(idle(&mut s, 7), Answer::new());
    assert_eq!(s.holders(), 1);
    assert_eq!(heads(&ingest(&mut s, 8, GET_A)), [(3, true)]);
}

#[test]
fn a_whole_request_and_the_start_of_the_next_are_kept_through_the_notice() {
    let mut s = accepted(1);
    served_once(&mut s);
    let mut chunk = GET_A.to_vec();
    chunk.extend_from_slice(b"GET /b HTTP/1.1\r\nhost: t\r\n");
    assert_eq!(heads(&ingest(&mut s, 4, &chunk)), [(2, true)]);
    let one = answer_200(&mut s, 5, 2);
    assert_eq!(heads(&one), []);
    assert_eq!(idle(&mut s, 6), Answer::new());
    assert!(s.holders() > 1, "a half-read head was let go");
    assert_eq!(heads(&ingest(&mut s, 7, b"\r\n")), [(3, true)]);
}

#[test]
fn a_head_split_at_every_byte_is_served_once_through_idle_notices() {
    let mut s = accepted(1);
    served_once(&mut s);
    let mut opened = Vec::new();
    for (i, byte) in GET_A.chunks(1).enumerate() {
        opened.extend(heads(&ingest(&mut s, 10 + i as u64, byte)));
        assert_eq!(idle(&mut s, 10 + i as u64), Answer::new());
        if opened.is_empty() {
            assert!(s.holders() > 1, "a head part-read was let go at byte {i}");
        }
    }
    assert_eq!(opened, [(2, true)], "the split request was lost or doubled");
    let one = answer_200(&mut s, 100, 2);
    assert!(
        written(&one).starts_with(b"HTTP/1.1 200 OK\r\n"),
        "{:?}",
        dateless(&written(&one))
    );
    assert_eq!(idle(&mut s, 101), Answer::new());
    assert_eq!(s.holders(), 1);
}

#[test]
fn a_head_split_inside_its_final_crlfcrlf_is_not_let_go() {
    let mut s = accepted(1);
    served_once(&mut s);
    let cut = GET_A.len() - 1;
    assert_eq!(heads(&ingest(&mut s, 4, &GET_A[..cut])), []);
    assert_eq!(idle(&mut s, 5), Answer::new());
    assert!(s.holders() > 1, "a head ending CRLFCR was let go");
    assert_eq!(heads(&ingest(&mut s, 6, &GET_A[cut..])), [(2, true)]);
}

#[test]
fn a_body_still_arriving_is_kept_through_the_idle_notice() {
    let mut s = accepted(1);
    served_once(&mut s);
    let head = b"POST /p HTTP/1.1\r\nhost: t\r\ncontent-length: 4\r\n\r\n";
    let first = ingest(&mut s, 4, head);
    assert_eq!(heads(&first).len(), 1);
    assert_eq!(idle(&mut s, 5), Answer::new());
    assert!(
        s.holders() > 1,
        "a conn with a body arriving let go of hyper"
    );
    let rest = ingest(&mut s, 6, b"ab");
    assert_eq!(count(&rest, tag::CLOSE), 0);
    assert_eq!(idle(&mut s, 7), Answer::new());
    assert!(s.holders() > 1);
    let end = ingest(&mut s, 8, b"cd");
    let mut body = Vec::new();
    for (t, b) in first.iter().chain(rest.iter()).chain(end.iter()) {
        if *t == tag::STREAM_BODY {
            body.extend_from_slice(&b[16..]);
        }
    }
    assert_eq!(body, b"abcd", "the body was lost or desynchronised");
}

const SECOND: u64 = 1_000_000_000;

fn tight() -> Settings {
    Settings {
        request_timeout: std::time::Duration::from_secs(1),
        body_max: 4,
        ..Settings::default()
    }
}

fn open_post(settings: Settings, alpn: &str, body_len: Option<u64>) -> (ClientSession, Vec<u8>) {
    let mut head = Reply::new();
    head.put_text(generic::H_METHOD, "POST").expect("fits");
    head.put_text(generic::H_PATH, "/up").expect("fits");
    head.put_text(generic::H_AUTHORITY, "peer.test")
        .expect("fits");
    if let Some(n) = body_len {
        head.put_pod(
            generic::H_BODY_LEN,
            &busbar_plugin_sdk::records::U64Rec { value: n },
        )
        .expect("fits");
    }
    let mut out = Reply::new();
    let mut s = ClientSession::begin(alpn, true, settings, 1, &mut out).expect("begin");
    let mut wire = written(&read(&out));
    let mut out = Reply::new();
    s.emit(2, 0, E_HEAD, (0, 0), &[head.as_bytes()], &mut out)
        .expect("the head opens an exchange");
    wire.extend(written(&read(&out)));
    let mut out = Reply::new();
    s.timer(3, &mut out).expect("timer");
    wire.extend(written(&read(&out)));
    (s, wire)
}

// Empty peer SETTINGS followed by stream 1 response HEADERS (:status 200, no END_STREAM).
fn h2_open_answer() -> Vec<u8> {
    let mut frames = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00".to_vec();
    frames.extend_from_slice(b"\x00\x00\x01\x01\x04\x00\x00\x00\x01\x88");
    frames
}

fn emit_to(s: &mut ClientSession, now: u64, piece: u32, bytes: &[u8]) -> Result<Answer, ()> {
    let mut out = Reply::new();
    s.emit(now, 1, piece, (0, 0), &blobs_of(piece, bytes), &mut out)
        .map_err(|_| ())?;
    Ok(read(&out))
}

fn timer_at(s: &mut ClientSession, now: u64) -> Answer {
    let mut out = Reply::new();
    s.timer(now, &mut out).expect("timer");
    read(&out)
}

#[test]
fn an_open_h2_body_is_not_bounded_by_the_request_timeout_after_the_head() {
    let (mut s, _) = open_post(tight(), "h2", None);
    let mut out = Reply::new();
    s.ingest(4, &h2_open_answer(), &mut out).expect("ingest");
    assert_eq!(heads(&read(&out)), [(1, false)]);
    assert_eq!(count(&timer_at(&mut s, 20 * SECOND), tag::STREAM_RESET), 0);
    emit_to(&mut s, 21 * SECOND, E_BODY, b"abc").expect("a piece within the ceiling");
    assert_eq!(count(&timer_at(&mut s, 40 * SECOND), tag::STREAM_RESET), 0);
    emit_to(&mut s, 41 * SECOND, E_END, b"").expect("the end");
}

#[test]
fn an_open_h2_body_with_no_answer_head_times_out() {
    let (mut s, _) = open_post(tight(), "h2", None);
    assert_eq!(count(&timer_at(&mut s, 10 * SECOND), tag::STREAM_RESET), 1);
}

#[test]
fn a_sized_h2_streaming_response_is_not_bounded_by_the_request_timeout_after_the_head() {
    let (mut s, _) = open_post(tight(), "h2", Some(2));
    emit_to(&mut s, 3, E_BODY, b"hi").expect("body");
    emit_to(&mut s, 3, E_END, b"").expect("end");
    let mut out = Reply::new();
    s.ingest(4, &h2_open_answer(), &mut out).expect("ingest");
    assert_eq!(heads(&read(&out)), [(1, false)]);
    assert_eq!(count(&timer_at(&mut s, 10 * SECOND), tag::STREAM_RESET), 0);
    let mut chunk1 = Reply::new();
    s.ingest(
        11 * SECOND,
        b"\x00\x00\x02\x00\x00\x00\x00\x00\x01hi",
        &mut chunk1,
    )
    .expect("first chunk");
    let a1 = read(&chunk1);
    assert_eq!(count(&a1, tag::STREAM_RESET), 0);
    assert_eq!(count(&timer_at(&mut s, 25 * SECOND), tag::STREAM_RESET), 0);
    let mut chunk2 = Reply::new();
    s.ingest(
        26 * SECOND,
        b"\x00\x00\x02\x00\x01\x00\x00\x00\x01ok",
        &mut chunk2,
    )
    .expect("final chunk");
    let a2 = read(&chunk2);
    assert_eq!(count(&a2, tag::STREAM_RESET), 0);
    assert_eq!(count(&a2, tag::STREAM_END), 1);
    let mut body = Vec::new();
    for (t, b) in a1.iter().chain(a2.iter()) {
        if *t == tag::STREAM_BODY {
            body.extend_from_slice(&b[16..]);
        }
    }
    assert_eq!(body, b"hiok");
}

#[test]
fn a_sized_h2_body_with_no_answer_head_times_out() {
    let (mut s, _) = open_post(tight(), "h2", Some(2));
    emit_to(&mut s, 3, E_BODY, b"hi").expect("body");
    emit_to(&mut s, 3, E_END, b"").expect("end");
    assert_eq!(count(&timer_at(&mut s, 10 * SECOND), tag::STREAM_RESET), 1);
}

#[test]
fn an_h1_streaming_response_is_not_bounded_by_the_request_timeout_after_the_head() {
    for hyper in [false, true] {
        let mut head = Reply::new();
        head.put_text(generic::H_METHOD, "GET").expect("fits");
        head.put_text(generic::H_PATH, "/stream").expect("fits");
        head.put_text(generic::H_AUTHORITY, "peer.test")
            .expect("fits");
        let mut out = Reply::new();
        let mut s = if hyper {
            ClientSession::begin_hyper_only("http/1.1", false, tight(), 1, &mut out)
        } else {
            ClientSession::begin("http/1.1", false, tight(), 1, &mut out)
        }
        .expect("begin");
        let mut out = Reply::new();
        s.emit(2, 0, E_HEAD | E_END, (0, 0), &[head.as_bytes()], &mut out)
            .expect("request");
        let mut out = Reply::new();
        s.ingest(
            4,
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n",
            &mut out,
        )
        .expect("headers");
        assert_eq!(heads(&read(&out)), [(1, false)], "hyper={hyper}");
        assert_eq!(
            count(&timer_at(&mut s, 10 * SECOND), tag::STREAM_RESET),
            0,
            "hyper={hyper}"
        );
        let mut chunk1 = Reply::new();
        s.ingest(11 * SECOND, b"5\r\nhello\r\n", &mut chunk1)
            .expect("first chunk");
        let a1 = read(&chunk1);
        assert_eq!(count(&a1, tag::STREAM_RESET), 0, "hyper={hyper}");
        assert_eq!(
            count(&timer_at(&mut s, 25 * SECOND), tag::STREAM_RESET),
            0,
            "hyper={hyper}"
        );
        let mut chunk2 = Reply::new();
        s.ingest(26 * SECOND, b"0\r\n\r\n", &mut chunk2)
            .expect("final chunk");
        let a2 = read(&chunk2);
        assert_eq!(count(&a2, tag::STREAM_RESET), 0, "hyper={hyper}");
        assert_eq!(count(&a2, tag::STREAM_END), 1, "hyper={hyper}");
        let mut body = Vec::new();
        for (t, b) in a1.iter().chain(a2.iter()) {
            if *t == tag::STREAM_BODY {
                body.extend_from_slice(&b[16..]);
            }
        }
        assert_eq!(body, b"hello", "hyper={hyper}");
    }
}

#[test]
fn an_open_h2_body_ceiling_is_per_piece() {
    let (mut s, _) = open_post(tight(), "h2", None);
    for at in 4..7 {
        emit_to(&mut s, at, E_BODY, b"abc").expect("each piece is within the ceiling");
    }
    assert!(emit_to(&mut s, 8, E_BODY, b"abcde").is_err());
}

#[test]
fn an_open_h2_body_states_stream_full_at_the_high_water_mark() {
    let settings = Settings {
        body_max: u64::MAX,
        ..tight()
    };
    let (mut s, _) = open_post(settings, "h2", None);
    let piece = vec![0u8; crate::hub::HIGH_WATER];
    let answer = emit_to(&mut s, 4, E_BODY, &piece).expect("a piece");
    assert_eq!(count(&answer, tag::STREAM_FULL), 1);
}

#[test]
fn an_h1_body_without_a_length_stays_chunked_and_bounded_over_the_whole_exchange() {
    let (mut s, mut wire) = open_post(tight(), "http/1.1", None);
    wire.extend(written(
        &emit_to(&mut s, 4, E_BODY, b"abc").expect("a piece within the ceiling"),
    ));
    wire.extend(written(&timer_at(&mut s, 5)));
    assert!(
        String::from_utf8_lossy(&wire)
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "{}",
        String::from_utf8_lossy(&wire)
    );
    assert!(emit_to(&mut s, 6, E_BODY, b"ab").is_err());
    let mut accepted = emit_to(&mut s, 7, E_BODY, b"d").expect("one byte remains");
    accepted.extend(emit_to(&mut s, 8, E_END, b"").expect("end"));
    accepted.extend(timer_at(&mut s, 9));
    let ends: Vec<_> = accepted
        .iter()
        .filter(|(t, _)| *t == tag::WIRE_END)
        .map(|(_, b)| u32::from_le_bytes(b[8..12].try_into().expect("end kind")))
        .collect();
    assert_eq!(ends, [busbar_plugin_sdk::memio::records::END_FLUSH]);
    let (mut s, _) = open_post(tight(), "http/1.1", None);
    assert_eq!(count(&timer_at(&mut s, 10 * SECOND), tag::STREAM_RESET), 1);
}

use busbar_plugin_sdk::kinds::transport::transport::{CR_DRAIN, CR_REVOKED};

fn close(s: &mut ServerSession, now: u64, reason: u32) -> Answer {
    let mut out = Reply::new();
    s.emit(now, 0, piece::CLOSE, (reason, 0), &[], &mut out)
        .expect("a server session takes CLOSE");
    read(&out)
}

fn pump(s: &mut ServerSession, now: u64) -> Answer {
    let mut out = Reply::new();
    s.timer(now, &mut out).expect("timer");
    read(&out)
}

fn held(s: &mut ServerSession, stream: u64) -> Vec<u8> {
    let mut wire = written(&emit(
        s,
        3,
        stream,
        E_HEAD,
        0,
        status(200, &[("content-type", "text/event-stream")]).as_bytes(),
    ));
    wire.extend(written(&emit(s, 4, stream, E_BODY, 0, b"part")));
    wire.extend(release(s, 5, stream));
    wire
}

fn frames(wire: &[u8]) -> Vec<(u8, u8, u32, &[u8])> {
    let mut found = Vec::new();
    let mut at = 0;
    while at < wire.len() {
        let len = (usize::from(wire[at]) << 16)
            | (usize::from(wire[at + 1]) << 8)
            | usize::from(wire[at + 2]);
        let id = u32::from_be_bytes([
            wire[at + 5] & 0x7f,
            wire[at + 6],
            wire[at + 7],
            wire[at + 8],
        ]);
        found.push((wire[at + 3], wire[at + 4], id, &wire[at + 9..at + 9 + len]));
        at += 9 + len;
    }
    found
}

const DATA: u8 = 0x0;
const RST_STREAM: u8 = 0x3;
const END_STREAM: u8 = 0x1;

fn assert_body_reset(wire: &[u8], reason: h2::Reason) {
    let seen = frames(wire);
    let resets: Vec<_> = seen
        .iter()
        .filter(|(ty, _, id, _)| *ty == RST_STREAM && *id == 1)
        .map(|(_, _, _, payload)| u32::from_be_bytes((*payload).try_into().expect("reset code")))
        .collect();
    assert_eq!(resets, [u32::from(reason)], "frames: {seen:?}");
    assert!(
        !seen.iter().any(|(ty, _, id, _)| *ty == DATA && *id == 1),
        "DATA after the cut: {seen:?}"
    );
}

#[test]
fn h2_request_body_cut_sends_cancel_before_or_after_the_response_ends() {
    for response_ended in [false, true] {
        let (mut s, _) = open_post(tight(), "h2", None);
        let body = emit_to(&mut s, 4, E_BODY, b"part").expect("request body");
        let mut wire = written(&body);
        wire.extend(written(&timer_at(&mut s, 5)));
        assert!(frames(&wire).contains(&(DATA, 0, 1, b"part".as_slice())));

        let mut out = Reply::new();
        let response = if response_ended {
            // SETTINGS then HEADERS, END_HEADERS | END_STREAM, literal :status 503.
            b"\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x05\x01\x05\x00\x00\x00\x01\x08\x03503"
                .to_vec()
        } else {
            h2_open_answer()
        };
        s.ingest(6, &response, &mut out).expect("response");
        let answer = read(&out);
        assert_eq!(heads(&answer), [(1, response_ended)]);
        assert!(
            frames(&written(&answer))
                .iter()
                .all(|(ty, _, id, _)| *id != 1 || !matches!(*ty, RST_STREAM | DATA)),
            "the response ended or reset the request before the cut"
        );
        let mut wire = written(&emit_to(&mut s, 7, E_RESET, b"").expect("caller cut"));
        wire.extend(written(&timer_at(&mut s, 8)));
        assert_body_reset(&wire, h2::Reason::CANCEL);
    }
}

#[test]
fn a_sized_h2_body_given_before_its_end_is_one_data_with_end_stream() {
    let (mut s, _) = open_post(tight(), "h2", Some(4));
    let mut wire = written(&emit_to(&mut s, 4, E_BODY, b"abcd").expect("the body"));
    wire.extend(written(&timer_at(&mut s, 5)));
    assert!(
        !frames(&wire)
            .iter()
            .any(|(ty, _, id, _)| *ty == DATA && *id == 1),
        "the last DATA left before the engine's END: {:?}",
        frames(&wire)
    );
    let mut wire = written(&emit_to(&mut s, 6, E_END, b"").expect("the end"));
    wire.extend(written(&timer_at(&mut s, 7)));
    let data: Vec<_> = frames(&wire)
        .into_iter()
        .filter(|(ty, _, id, _)| *ty == DATA && *id == 1)
        .collect();
    assert_eq!(data, [(DATA, END_STREAM, 1, b"abcd".as_slice())]);
}

#[test]
fn h2_internal_fault_after_the_response_head_sends_internal_error() {
    use busbar_plugin_sdk::kinds::transport::transport::E_REFUSE_HEAD_SENT;

    let (mut s, _) = h2_conn();
    held(&mut s, 1);
    let mut wire = written(&emit(
        &mut s,
        6,
        1,
        E_REFUSE,
        500 | E_REFUSE_HEAD_SENT,
        b"internal fault",
    ));
    wire.extend(written(&pump(&mut s, 7)));
    assert_body_reset(&wire, h2::Reason::INTERNAL_ERROR);
}

fn h2_conn() -> (ServerSession, Vec<u8>) {
    let mut s = accepted(1);
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_get(1));
    let first = ingest(&mut s, 2, &opening);
    assert_eq!(heads(&first), [(1, true)]);
    (s, written(&first))
}

fn h1_conn() -> ServerSession {
    let mut s = accepted(1);
    assert_eq!(heads(&ingest(&mut s, 2, GET)), [(1, true)]);
    s
}

#[test]
fn h1_revoked_close_ends_a_held_response_without_completing_it() {
    let mut s = h1_conn();
    let mut wire = held(&mut s, 1);
    assert!(wire.ends_with(b"part\r\n"), "{:?}", dateless(&wire));
    let mut answer = close(&mut s, 6, CR_REVOKED);
    answer.extend(pump(&mut s, 7));
    wire.extend(written(&answer));
    let text = String::from_utf8_lossy(&wire).into_owned();
    assert!(!text.ends_with("0\r\n\r\n"), "the body completed: {text:?}");
    assert!(
        count(&answer, tag::CLOSE) >= 1,
        "the conn stayed open: {answer:?}"
    );
}

#[test]
fn h1_drain_close_lets_a_held_response_finish() {
    let mut s = h1_conn();
    let mut wire = held(&mut s, 1);
    let mut answer = close(&mut s, 6, CR_DRAIN);
    answer.extend(emit(&mut s, 7, 1, E_BODY, 0, b"more"));
    answer.extend(emit(&mut s, 8, 1, E_END, 0, b""));
    answer.extend(pump(&mut s, 9));
    wire.extend(written(&answer));
    let text = String::from_utf8_lossy(&wire).into_owned();
    assert!(
        text.ends_with("0\r\n\r\n"),
        "the body did not complete: {text:?}"
    );
    assert!(
        count(&answer, tag::CLOSE) >= 1,
        "the conn stayed open: {answer:?}"
    );
}

#[test]
fn h2_revoked_close_resets_a_held_response_stream() {
    let (mut s, _) = h2_conn();
    held(&mut s, 1);
    let mut answer = close(&mut s, 6, CR_REVOKED);
    answer.extend(pump(&mut s, 7));
    assert_body_reset(&written(&answer), h2::Reason::CANCEL);
}

#[test]
fn h2_drain_close_lets_a_held_response_stream_finish() {
    let (mut s, mut wire) = h2_conn();
    wire.extend(held(&mut s, 1));
    let mut answer = close(&mut s, 6, CR_DRAIN);
    answer.extend(emit(&mut s, 7, 1, E_BODY, 0, b"more"));
    answer.extend(emit(&mut s, 8, 1, E_END, 0, b""));
    answer.extend(pump(&mut s, 9));
    wire.extend(written(&answer));
    let seen = frames(&wire);
    assert!(
        seen.iter()
            .any(|(t, f, id, _)| *t == DATA && f & END_STREAM != 0 && *id == 1),
        "the body did not complete: {seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|(t, _, id, _)| *t == RST_STREAM && *id == 1),
        "the stream was reset: {seen:?}"
    );
}

fn dialled_held() -> ClientSession {
    let (mut s, _) = dialled("http/1.1", false, SH_END_STREAM, &dial_head("/held"));
    let mut out = Reply::new();
    s.ingest(
        4,
        b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n4\r\npart\r\n",
        &mut out,
    )
    .expect("ingest");
    let answer = read(&out);
    assert_eq!(heads(&answer), [(1, false)]);
    assert_eq!(count(&answer, tag::STREAM_END), 0);
    s
}

fn dialled_close_then_end(s: &mut ClientSession, reason: u32) -> Answer {
    let mut out = Reply::new();
    s.emit(5, 0, piece::CLOSE, (reason, 0), &[], &mut out)
        .expect("a dialled session takes CLOSE");
    let mut answer = read(&out);
    let mut out = Reply::new();
    s.ingest(6, b"4\r\nmore\r\n0\r\n\r\n", &mut out)
        .expect("ingest");
    answer.extend(read(&out));
    let mut out = Reply::new();
    s.timer(7, &mut out).expect("timer");
    answer.extend(read(&out));
    answer
}

#[test]
fn dialled_revoked_close_ends_a_held_answer_without_completing_it() {
    let mut s = dialled_held();
    let answer = dialled_close_then_end(&mut s, CR_REVOKED);
    assert_eq!(
        count(&answer, tag::STREAM_END),
        0,
        "the answer completed: {answer:?}"
    );
}

#[test]
fn dialled_drain_close_lets_a_held_answer_finish() {
    let mut s = dialled_held();
    let answer = dialled_close_then_end(&mut s, CR_DRAIN);
    assert_eq!(
        count(&answer, tag::STREAM_END),
        1,
        "the answer did not complete: {answer:?}"
    );
}

fn bodyless_head(method: &str) -> Reply {
    let mut head = Reply::new();
    head.put_text(generic::H_METHOD, method).expect("fits");
    head.put_text(generic::H_PATH, "/up").expect("fits");
    head.put_text(generic::H_AUTHORITY, "peer.test")
        .expect("fits");
    head
}

fn bodyless_wire(alpn: &str, method: &str, one_set: bool) -> Vec<u8> {
    let head = bodyless_head(method);
    let mut out = Reply::new();
    let mut s = ClientSession::begin(alpn, true, Settings::default(), 1, &mut out).expect("begin");
    let mut wire = written(&read(&out));
    let mut out = Reply::new();
    if one_set {
        s.emit(2, 0, E_HEAD | E_END, (0, 0), &[head.as_bytes()], &mut out)
            .expect("a whole request opens an exchange");
    } else {
        s.emit(2, 0, E_HEAD, (0, 0), &[head.as_bytes()], &mut out)
            .expect("the head opens an exchange");
    }
    wire.extend(written(&read(&out)));
    if !one_set {
        let mut out = Reply::new();
        s.emit(2, 1, E_END, (0, 0), &[], &mut out).expect("end");
        wire.extend(written(&read(&out)));
    }
    let mut out = Reply::new();
    s.timer(3, &mut out).expect("timer");
    wire.extend(written(&read(&out)));
    wire
}

fn h2_request_frames(wire: &[u8]) -> Vec<(u8, u8, usize)> {
    let mut frames = Vec::new();
    let mut at = 24;
    while at + 9 <= wire.len() {
        let len = usize::from(wire[at]) << 16
            | usize::from(wire[at + 1]) << 8
            | usize::from(wire[at + 2]);
        frames.push((wire[at + 3], wire[at + 4], len));
        at += 9 + len;
    }
    assert_eq!(at, wire.len(), "frames end on the wire's end");
    frames.retain(|(kind, _, _)| *kind == 0 || *kind == 1);
    frames
}

#[test]
fn an_h2_head_end_set_is_headers_with_end_stream_and_no_data() {
    for method in ["GET", "POST", "PUT", "PATCH"] {
        let wire = bodyless_wire("h2", method, true);
        assert_eq!(
            h2_request_frames(&wire),
            [(1, 0x05, h2_request_frames(&wire)[0].2)],
            "{method}"
        );
    }
    let alone = {
        let head = bodyless_head("GET");
        dialled("h2", true, SH_END_STREAM, &head).1
    };
    assert_eq!(bodyless_wire("h2", "GET", true), alone);
}

#[test]
fn an_h2_head_then_end_is_headers_then_an_empty_data_end_stream() {
    for method in ["GET", "POST"] {
        let wire = bodyless_wire("h2", method, false);
        let frames = h2_request_frames(&wire);
        assert_eq!(frames.len(), 2, "{method}: {frames:?}");
        assert_eq!((frames[0].0, frames[0].1), (1, 0x04), "{method}");
        assert_eq!(frames[1], (0, 0x01, 0), "{method}");
    }
}

#[test]
fn an_h1_get_head_end_set_writes_no_body_headers() {
    assert_eq!(
        String::from_utf8_lossy(&bodyless_wire("http/1.1", "GET", true)),
        "GET /up HTTP/1.1\r\nhost: peer.test\r\n\r\n"
    );
}

#[test]
fn an_h1_head_end_set_states_an_empty_content_length_for_post_put_patch() {
    for method in ["POST", "PUT", "PATCH"] {
        assert_eq!(
            String::from_utf8_lossy(&bodyless_wire("http/1.1", method, true)),
            format!("{method} /up HTTP/1.1\r\nhost: peer.test\r\ncontent-length: 0\r\n\r\n")
        );
    }
}

#[test]
fn an_h1_head_then_end_wire_is_unchanged() {
    assert_eq!(
        String::from_utf8_lossy(&bodyless_wire("http/1.1", "POST", false)),
        "POST /up HTTP/1.1\r\nhost: peer.test\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n"
    );
    assert_eq!(
        String::from_utf8_lossy(&bodyless_wire("http/1.1", "GET", false)),
        "GET /up HTTP/1.1\r\nhost: peer.test\r\n\r\n"
    );
}

fn taken(answer: &Answer) -> Vec<u32> {
    answer
        .iter()
        .filter(|(t, _)| *t == tag::TAKEN)
        .map(|(_, body)| {
            assert_eq!(body.len(), 8, "TAKEN is a U32Rec");
            assert_eq!(&body[4..], &[0; 4], "TAKEN's reserved word is 0");
            u32::from_le_bytes(body[..4].try_into().expect("value"))
        })
        .collect()
}

fn len32(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).expect("a test input fits")
}

#[test]
fn put_taken_states_the_input_length_as_one_record() {
    let mut out = Reply::new();
    crate::hub::put_taken(&mut out, len32(GET) as usize).expect("fits");
    assert_eq!(taken(&read(&out)), [len32(GET)]);
    let mut out = Reply::new();
    crate::hub::put_taken(&mut out, u32::MAX as usize + 1).expect_err("too long");
    assert!(taken(&read(&out)).is_empty(), "an error owes no TAKEN");
}

#[test]
fn an_accepted_session_states_no_taken() {
    let mut s = accepted(1);
    let answer = ingest(&mut s, 2, GET);
    assert_eq!(heads(&answer), [(1, true)]);
    assert!(taken(&answer).is_empty(), "TAKEN is the trait method's");
}

#[test]
fn an_accepted_session_serves_a_pipelined_pair_from_what_it_holds_and_states_no_taken() {
    let mut s = accepted(1);
    let mut both = GET_A.to_vec();
    both.extend_from_slice(GET_B);
    let first = ingest(&mut s, 2, &both);
    assert_eq!(heads(&first), [(1, true)]);
    assert!(taken(&first).is_empty(), "TAKEN is the trait method's");
    emit(
        &mut s,
        3,
        1,
        E_HEAD,
        SH_END_STREAM,
        status(200, &[]).as_bytes(),
    );
    let mut out = Reply::new();
    s.timer(4, &mut out).expect("timer");
    let second = read(&out);
    assert_eq!(heads(&second), [(2, true)]);
    assert!(taken(&second).is_empty(), "TAKEN is the trait method's");
}

#[test]
fn a_session_timer_states_no_taken_on_either_role() {
    let mut s = accepted(1);
    let mut out = Reply::new();
    s.timer(2, &mut out).expect("timer");
    assert!(taken(&read(&out)).is_empty());
    let (mut d, _) = dialled("http/1.1", false, SH_END_STREAM, &dial_head("/"));
    let mut out = Reply::new();
    d.timer(4, &mut out).expect("timer");
    assert!(taken(&read(&out)).is_empty());
}

#[test]
fn a_dialled_session_states_no_taken_for_a_whole_response() {
    let (mut s, _) = dialled("http/1.1", false, SH_END_STREAM, &dial_head("/"));
    let response: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
    let mut out = Reply::new();
    s.ingest(4, response, &mut out).expect("ingest");
    let answer = read(&out);
    assert_eq!(count(&answer, tag::STREAM_END), 1, "{answer:?}");
    assert!(taken(&answer).is_empty());
}

#[test]
fn a_dialled_conn_closes_on_a_second_response_hidden_behind_the_first() {
    let (mut s, _) = dialled("http/1.1", false, SH_END_STREAM, &dial_head("/"));
    let first: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
    let hidden: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nevil";
    let mut both = first.to_vec();
    both.extend_from_slice(hidden);
    let mut out = Reply::new();
    s.ingest(4, &both, &mut out).expect("ingest");
    let mut answer = read(&out);
    assert!(taken(&answer).is_empty());
    let mut out = Reply::new();
    s.timer(5, &mut out).expect("timer");
    answer.extend(read(&out));
    assert_eq!(heads(&answer), [(1, false)], "{answer:?}");
    let bodies: Vec<&[u8]> = answer
        .iter()
        .filter(|(t, _)| *t == tag::STREAM_BODY)
        .map(|(_, b)| &b[16..])
        .collect();
    assert_eq!(bodies, [b"ok"], "the hidden answer never reaches a stream");
    assert!(count(&answer, tag::CLOSE) >= 1, "{answer:?}");
}

#[test]
fn a_hundred_one_byte_chunks_in_one_ingest_are_joined_into_few_body_records() {
    let mut s = accepted(1);
    let head = ingest(
        &mut s,
        2,
        b"POST /xx/echo HTTP/1.1\r\nhost: peer.test\r\ntransfer-encoding: chunked\r\n\r\n",
    );
    assert_eq!(heads(&head), [(1, false)]);
    let mut chunks = Vec::new();
    let mut want = Vec::new();
    for at in 0..100u8 {
        let byte = b'a' + at % 26;
        chunks.extend_from_slice(&[b'1', b'\r', b'\n', byte, b'\r', b'\n']);
        want.push(byte);
    }
    chunks.extend_from_slice(b"0\r\n\r\n");
    let body = ingest(&mut s, 3, &chunks);
    let records: Vec<&[u8]> = body
        .iter()
        .filter(|(t, _)| *t == tag::STREAM_BODY)
        .map(|(_, b)| &b[16..])
        .collect();
    assert!(records.len() <= 2, "{} records", records.len());
    assert_eq!(records.concat(), want);
    assert_eq!(count(&body, tag::STREAM_END), 1);
}

#[test]
fn malformed_trailers_with_a_head_leave_the_first_exchange_available() {
    let mut s = ClientSession::begin("http/1.1", false, Settings::default(), 1, &mut Reply::new())
        .expect("begin");
    let head = dial_head("/first");
    let mut out = Reply::new();
    s.emit(
        2,
        0,
        E_HEAD | E_BODY | piece::TRAILERS | E_END,
        (0, 0),
        &[head.as_bytes(), b"a", b"bad"],
        &mut out,
    )
    .expect_err("invalid trailers");
    assert!(out.as_bytes().is_empty());
    s.emit(3, 0, E_HEAD | E_END, (0, 0), &[head.as_bytes()], &mut out)
        .expect("open");
    let answer = read(&out);
    assert_eq!(count(&answer, tag::STREAM_OPENED), 1);
    assert_eq!(stream(&answer[0].1), 1);
}

#[test]
fn an_over_ceiling_body_with_the_head_fails_without_opening_an_exchange() {
    let mut head = Reply::new();
    head.put_text(generic::H_METHOD, "POST").expect("fits");
    head.put_text(generic::H_PATH, "/up").expect("fits");
    head.put_text(generic::H_AUTHORITY, "peer.test")
        .expect("fits");
    let settings = Settings {
        body_max: 4,
        ..Settings::default()
    };
    let mut out = Reply::new();
    let mut s = ClientSession::begin("http/1.1", false, settings, 1, &mut out).expect("begin");
    let mut out = Reply::new();
    let fail = s
        .emit(
            2,
            0,
            E_HEAD | E_BODY,
            (0, 0),
            &[head.as_bytes(), b"abcde"],
            &mut out,
        )
        .expect_err("a body over the ceiling is refused");
    assert_eq!(fail.code(), busbar_plugin_sdk::fail::failed::F_LIMIT);

    let mut out = Reply::new();
    s.emit(
        3,
        0,
        E_HEAD | E_END,
        (0, 0),
        &[dial_head("/next").as_bytes()],
        &mut out,
    )
    .expect("the next request opens");
    let answer = read(&out);
    assert_eq!(count(&answer, tag::STREAM_OPENED), 1);
    assert_eq!(count(&answer, tag::STREAM_BUSY), 0);
}

#[test]
fn an_h2_goaway_is_no_new_streams_at_once_and_the_next_head_is_busy() {
    let (mut s, _) = open_post(Settings::default(), "h2", None);
    let mut out = Reply::new();
    s.ingest(4, &h2_open_answer(), &mut out).expect("ingest");
    assert_eq!(heads(&read(&out)), [(1, false)]);

    // GOAWAY, last-stream-id 1, NO_ERROR: stream 1 goes on, no new stream is taken.
    let goaway = b"\x00\x00\x08\x07\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00";
    let mut out = Reply::new();
    s.ingest(5, goaway, &mut out).expect("ingest");
    let answer = read(&out);
    assert_eq!(
        count(&answer, tag::NO_NEW_STREAMS),
        1,
        "the GOAWAY was not told: {answer:?}"
    );
    assert_eq!(count(&answer, tag::CLOSE), 0, "{answer:?}");

    let mut out = Reply::new();
    s.emit(
        6,
        0,
        E_HEAD | E_END,
        (0, 0),
        &[dial_head("/next").as_bytes()],
        &mut out,
    )
    .expect("a head the session cannot carry is not a fault");
    let answer = read(&out);
    let tags: Vec<u16> = answer.iter().map(|(t, _)| *t).collect();
    assert_eq!(tags, [tag::STREAM_BUSY], "{answer:?}");
}

#[test]
fn h2_upload_blocked_after_an_early_response_is_cancelled_without_credit() {
    let (mut s, _) = open_post(tight(), "h2", None);
    // SETTINGS_INITIAL_WINDOW_SIZE = 0, followed by a complete response.
    let response = b"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x01\x01\x05\x00\x00\x00\x01\x88";
    s.ingest(4, response, &mut Reply::new()).unwrap();
    let body = emit_to(&mut s, 5, E_BODY, b"cut").unwrap();
    assert!(!frames(&written(&body)).iter().any(|f| f.0 == DATA));
    let mut wire = written(&emit_to(&mut s, 6, E_RESET, b"").unwrap());
    wire.extend(written(&timer_at(&mut s, 7)));
    assert_body_reset(&wire, h2::Reason::CANCEL);
}

#[test]
fn server_malformed_trailers_with_a_head_leave_the_response_retryable() {
    for hyper in [false, true] {
        let mut s = accepted(1);
        if hyper {
            s = s.hyper_only();
        }
        assert_eq!(heads(&ingest(&mut s, 2, GET)), [(1, true)]);
        let head = status(200, &[]);
        let mut out = Reply::new();
        let err = s
            .emit(
                3,
                1,
                E_HEAD | E_BODY | piece::TRAILERS | E_END,
                (0, 0),
                &[head.as_bytes(), b"ok", b"bad"],
                &mut out,
            )
            .expect_err("invalid trailers must fail before committing head");
        assert_eq!(
            err.code(),
            busbar_plugin_sdk::fail::refused::R_INVALID,
            "hyper={hyper}"
        );
        assert!(out.as_bytes().is_empty(), "hyper={hyper}");

        let mut retry_out = Reply::new();
        s.emit(
            4,
            1,
            E_HEAD | E_BODY | E_END,
            (0, 0),
            &[head.as_bytes(), b"ok"],
            &mut retry_out,
        )
        .expect("retry after malformed trailers must not conflict");
        let wire = written(&read(&retry_out));
        assert!(
            wire.starts_with(b"HTTP/1.1 200"),
            "hyper={hyper} wire={:?}",
            String::from_utf8_lossy(&wire)
        );
    }
}

#[test]
fn http11_missing_or_duplicate_host_gets_400_and_closes() {
    let invalid_requests: &[(&str, &[u8])] = &[
        ("missing host", b"GET /x HTTP/1.1\r\n\r\n"),
        (
            "duplicate host",
            b"GET /x HTTP/1.1\r\nhost: a\r\nhost: b\r\n\r\n",
        ),
        (
            "mixed-case duplicate host",
            b"GET /x HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n",
        ),
        (
            "missing host with body",
            b"POST /x HTTP/1.1\r\ncontent-length: 2\r\n\r\nhi",
        ),
        (
            "duplicate host with body",
            b"POST /x HTTP/1.1\r\nhost: a\r\nhost: b\r\ncontent-length: 2\r\n\r\nhi",
        ),
        ("head missing host", b"HEAD /x HTTP/1.1\r\n\r\n"),
    ];
    for hyper in [false, true] {
        for (name, request) in invalid_requests {
            let mut s = accepted(1);
            if hyper {
                s = s.hyper_only();
            }
            let answer = ingest(&mut s, 2, request);
            let wire = written(&answer);
            assert!(
                heads(&answer).is_empty(),
                "hyper={hyper} {name}: invalid Host must not open a stream: {answer:?}"
            );
            assert!(
                wire.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
                "hyper={hyper} {name}: expected 400 Bad Request, got {:?}",
                String::from_utf8_lossy(&wire)
            );
            assert_eq!(
                count(&answer, tag::CLOSE),
                1,
                "hyper={hyper} {name}: expected connection close: {answer:?}"
            );

            // Same violation on a kept-alive second request.
            let mut s = accepted(1);
            if hyper {
                s = s.hyper_only();
            }
            assert_eq!(heads(&ingest(&mut s, 2, GET)), [(1, true)]);
            let _ = emit(
                &mut s,
                3,
                1,
                E_HEAD,
                SH_END_STREAM,
                status(204, &[]).as_bytes(),
            );
            let answer = ingest(&mut s, 4, request);
            let wire = written(&answer);
            assert!(
                heads(&answer).is_empty(),
                "hyper={hyper} {name} (second): invalid Host must not open a stream: {answer:?}"
            );
            assert!(
                wire.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
                "hyper={hyper} {name} (second): expected 400 Bad Request, got {:?}",
                String::from_utf8_lossy(&wire)
            );
            assert_eq!(
                count(&answer, tag::CLOSE),
                1,
                "hyper={hyper} {name} (second): expected connection close: {answer:?}"
            );
        }

        // HTTP/1.0 without Host remains valid.
        let mut s = accepted(1);
        if hyper {
            s = s.hyper_only();
        }
        let h10 = ingest(&mut s, 2, b"GET / HTTP/1.0\r\n\r\n");
        assert_eq!(heads(&h10), [(1, true)], "hyper={hyper} HTTP/1.0");
        assert!(written(&h10).is_empty(), "hyper={hyper} HTTP/1.0");
        assert_eq!(count(&h10, tag::CLOSE), 0, "hyper={hyper} HTTP/1.0");
    }

    // HTTP/2 remains unaffected by HTTP/1.1 Host cardinality checks.
    let mut s = accepted(1);
    let h2 = ingest(&mut s, 2, &h2_opening());
    assert_eq!(heads(&h2), [(1, true)]);
}

#[test]
fn a_101_selects_the_protocol_named_in_the_response_upgrade_header() {
    // Client offers multiple protocols across comma-separated and repeated Upgrade lines.
    for req in [
        b"GET /ws HTTP/1.1\r\nhost: t\r\nupgrade: h2c, websocket\r\nconnection: upgrade\r\n\r\nframe"
            .as_slice(),
        b"GET /ws HTTP/1.1\r\nhost: t\r\nupgrade: h2c\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\nframe"
            .as_slice(),
    ] {
        let mut s = accepted(1);
        assert_eq!(heads(&ingest(&mut s, 2, req)), [(1, true)]);
        let answer = emit(
            &mut s,
            3,
            1,
            E_HEAD,
            0,
            status(101, &[("upgrade", "WebSocket/13")]).as_bytes(),
        );
        assert_eq!(
            upgrade(&answer),
            (vec![&b"websocket"[..]], vec![&b"frame"[..]])
        );
    }

    // Selecting a protocol not offered by the request is refused.
    let mut s = accepted(1);
    assert_eq!(heads(&ingest(&mut s, 2, ASKS_H2C)), [(1, true)]);
    let mut out = Reply::new();
    let err = s
        .emit(
            3,
            1,
            E_HEAD,
            (0, 0),
            &[status(101, &[("upgrade", "websocket")]).as_bytes()],
            &mut out,
        )
        .unwrap_err();
    assert_eq!(err.code(), busbar_plugin_sdk::fail::refused::R_INVALID);
}

#[test]
fn a_101_on_an_http10_request_is_refused() {
    let req = b"GET /ws HTTP/1.0\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\n";
    for resp in [status(101, &[("upgrade", "websocket")]), status(101, &[])] {
        let mut s = accepted(1);
        assert_eq!(heads(&ingest(&mut s, 2, req)), [(1, true)]);
        let mut out = Reply::new();
        let err = s
            .emit(3, 1, E_HEAD, (0, 0), &[resp.as_bytes()], &mut out)
            .unwrap_err();
        assert_eq!(err.code(), busbar_plugin_sdk::fail::refused::R_INVALID);
    }
}

#[test]
fn response_header_limit_matches_headermap_between_fast_and_hyper() {
    let build = |distinct: usize, extra_dup: usize| {
        let names: Vec<String> = (0..distinct).map(|i| format!("x-{i}")).collect();
        let mut lines: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "1")).collect();
        for _ in 0..extra_dup {
            lines.push((names[0].as_str(), "2"));
        }
        status(200, &lines)
    };
    let cases = [
        ("exact max distinct (24576)", build(24_576, 0), true),
        ("over max distinct (24577)", build(24_577, 0), false),
        ("max distinct plus trailing dup", build(24_576, 1), false),
        ("repeated single name past 32768", build(1, 33_000), true),
    ];
    for (name, head, expect_ok) in &cases {
        for hyper in [false, true] {
            let mut s = accepted(1);
            if hyper {
                s = s.hyper_only();
            }
            assert_eq!(heads(&ingest(&mut s, 2, GET)), [(1, true)]);
            let mut out = Reply::new();
            let res = s.emit(3, 1, E_HEAD | E_END, (0, 0), &[head.as_bytes()], &mut out);
            assert_eq!(res.is_ok(), *expect_ok, "hyper={hyper} {name}: got {res:?}");
        }
    }
}

#[test]
fn status_205_reset_content_transmits_no_body() {
    for head in [status(205, &[("content-length", "2")]), status(205, &[])] {
        for hyper in [false, true] {
            let mut s = accepted(1);
            if hyper {
                s = s.hyper_only();
            }
            assert_eq!(heads(&ingest(&mut s, 2, GET)), [(1, true)]);
            let mut out = Reply::new();
            s.emit(
                3,
                1,
                E_HEAD | E_BODY | E_END,
                (0, 0),
                &[head.as_bytes(), b"ok"],
                &mut out,
            )
            .expect("205 response");
            let wire = dateless(&written(&read(&out)));
            assert!(
                wire.starts_with("HTTP/1.1 205 Reset Content\r\n"),
                "hyper={hyper} wire={wire:?}"
            );
            assert!(
                wire.contains("content-length: 0\r\n"),
                "hyper={hyper} expected content-length: 0, wire={wire:?}"
            );
            assert!(
                wire.ends_with("\r\n\r\n"),
                "hyper={hyper} 205 must transmit no body, wire={wire:?}"
            );
        }
    }
}

#[test]
fn an_early_h1_response_leaves_the_request_body_open_until_its_end() {
    let (mut s, mut wire) = open_post(tight(), "http/1.1", None);
    let first = emit_to(&mut s, 4, E_BODY, b"ab").expect("the first piece");
    wire.extend(written(&first));
    wire.extend(written(&timer_at(&mut s, 5)));
    let mut out = Reply::new();
    s.ingest(
        6,
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok",
        &mut out,
    )
    .expect("ingest");
    wire.extend(written(&read(&out)));
    wire.extend(written(&timer_at(&mut s, 7)));
    assert!(
        !wire.ends_with(b"0\r\n\r\n"),
        "an unfinished request body was completed: {:?}",
        String::from_utf8_lossy(&wire)
    );
    let second = emit_to(&mut s, 8, E_BODY, b"cd").expect("the second piece");
    wire.extend(written(&second));
    let end = emit_to(&mut s, 9, E_END, b"").expect("the end");
    wire.extend(written(&end));
    wire.extend(written(&timer_at(&mut s, 10)));
    assert!(
        wire.ends_with(b"2\r\ncd\r\n0\r\n\r\n"),
        "the rest of the request body was lost: {:?}",
        String::from_utf8_lossy(&wire)
    );
}

// RFC 9112 section 3.2
#[test]
fn an_invalid_host_value_gets_400_and_closes() {
    for hyper in [false, true] {
        let mut s = accepted(1);
        if hyper {
            s = s.hyper_only();
        }
        let answer = ingest(&mut s, 2, b"GET /x HTTP/1.1\r\nhost: caf\xe9\r\n\r\n");
        let wire = written(&answer);
        assert!(
            heads(&answer).is_empty(),
            "hyper={hyper}: an invalid Host must not open a stream: {answer:?}"
        );
        assert!(
            wire.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
            "hyper={hyper}: expected 400 Bad Request, got {:?}",
            String::from_utf8_lossy(&wire)
        );
        assert_eq!(count(&answer, tag::CLOSE), 1, "hyper={hyper}: {answer:?}");
    }
}

#[test]
fn an_idle_conn_lets_go_of_the_buffers_it_used_before_hyper() {
    let mut s = accepted(1);
    served_once(&mut s);
    assert!(
        s.fast_kept() > 0,
        "the fast path kept no buffer to let go of"
    );
    let begun = ingest(&mut s, 4, b"GET /slow HTTP/1.1\r\nhost: t\r\n");
    assert_eq!(heads(&begun), []);
    assert_eq!(heads(&ingest(&mut s, 5, b"\r\n")), [(2, true)]);
    answer_200(&mut s, 6, 2);
    assert!(s.holders() > 1, "hyper did not take the second request");
    assert_eq!(idle(&mut s, 7), Answer::new());
    assert_eq!(s.holders(), 1);
    assert_eq!(
        s.fast_kept(),
        0,
        "bytes of fast-path buffers kept while idle"
    );
}

// RFC 9112 section 3.2
#[test]
fn a_host_that_is_not_one_host_and_port_gets_400_and_closes() {
    for hyper in [false, true] {
        let ask = |host: &str| {
            let mut s = accepted(1);
            if hyper {
                s = s.hyper_only();
            }
            let request = format!("GET /x HTTP/1.1\r\nhost: {host}\r\n\r\n");
            ingest(&mut s, 2, request.as_bytes())
        };
        for host in [
            "a.example:80:evil",
            "h:abc",
            "::1",
            "[::1",
            "[::1]x",
            "[::1]:8x",
            "[1.2.3.4]",
            "[v1.]",
            "a]b",
        ] {
            let answer = ask(host);
            let wire = written(&answer);
            assert!(
                heads(&answer).is_empty(),
                "hyper={hyper} {host}: {answer:?}"
            );
            assert!(
                wire.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
                "hyper={hyper} {host}: expected 400 Bad Request, got {:?}",
                String::from_utf8_lossy(&wire)
            );
            assert_eq!(count(&answer, tag::CLOSE), 1, "hyper={hyper} {host}");
        }
        for host in [
            "a.example",
            "a.example:80",
            "a.example:",
            "127.0.0.1:9",
            "[::1]",
            "[::1]:8080",
            "[v1.fe80::a]:1",
        ] {
            assert_eq!(heads(&ask(host)), [(1, true)], "hyper={hyper} {host}");
        }
    }
}

#[test]
fn held_input_goes_back_uncopied_while_output_is_blocked() {
    let mut s = accepted(1);
    assert_eq!(heads(&ingest(&mut s, 2, GET)), [(1, true)]);
    let next = b"GET /slow HTTP/1.1\r\nhost: t\r\n";
    ingest(&mut s, 3, next);
    let held_at = s.fast_held_at();
    // Room for the wake alone, so the response stays queued.
    let mut room = [0u8; 16];
    let mut out = busbar_plugin_sdk::records::Fixed::new(&mut room);
    s.emit(
        4,
        1,
        E_HEAD,
        (SH_END_STREAM, 0),
        &[status(200, &[]).as_bytes()],
        &mut out,
    )
    .expect("emit");
    assert_eq!(s.fast_held(), next.len());
    assert_eq!(s.fast_held_at(), held_at, "the held bytes were copied");
    assert!(release(&mut s, 5, 1).starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert_eq!(heads(&ingest(&mut s, 6, b"\r\n")), [(2, true)]);
}

#[cfg(feature = "answer-slab")]
#[test]
fn a_request_whose_names_collide_or_need_lowercasing_is_one_slab() {
    let (a, b) = crate::common::colliding_names();
    let request = format!(
        "POST /x HTTP/1.1\r\nHost: t\r\n{a}: 1\r\nX-Stainless-Lang: rust\r\n{b}: 2\r\nX-Trace-ID: 9\r\ncontent-length: 2\r\n\r\nhi"
    );
    let mut out = Reply::new();
    accepted(1)
        .ingest_bounded(2, request.as_bytes(), &mut out)
        .expect("ingest");
    let first = Records::new(out.as_bytes())
        .next()
        .expect("an answer")
        .expect("a record");
    assert_eq!(
        first.tag,
        busbar_plugin_sdk::slab::TAG_ANSWER_SLAB,
        "a head with no repeated name was declined"
    );
    let mut want = Reply::new();
    accepted(1)
        .hyper_only()
        .ingest_bounded(2, request.as_bytes(), &mut want)
        .expect("hyper reads it");
    assert_eq!(read(&out), read(&want));
}
