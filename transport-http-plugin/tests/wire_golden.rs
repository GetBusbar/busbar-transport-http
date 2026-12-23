// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies the `busbar-transport-http` plugin wire transcript matches `wire_golden.txt` byte for byte.

mod golden;

use busbar_plugin_sdk::records::{tag, Reply, U32Rec, U64Rec, Writer};
use busbar_plugin_sdk::transport::{self as tp, ConnInfo};
use busbar_plugin_sdk::types::{Bytes, Str};
use golden::{transport, Step};

const DATE: &[u8] = golden::SUPPLIED_DATE;

const SECOND: u64 = 1_000_000_000;

fn response(status: u32, lines: &[(&str, &[u8])]) -> Vec<u8> {
    status_head(status, lines, Some(DATE))
}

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

fn request(method: &str, path: &str, lines: &[(&str, &[u8])]) -> Vec<u8> {
    dialled(method, path, lines, &[], None)
}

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
    let client_post = dialled("POST", "/up", &[], &[], Some(3));
    let client_chunk = request("POST", "/chunked", &[]);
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
    let client_sealed_h2 = dialled(
        "GET",
        "/feed?a=1",
        &[("x-req", b"2")],
        &[(tag::H_SEALED_PAIR, "x-api-key", 7)],
        None,
    );
    let client_keep = request("GET", "/kept", &[("connection", b"keep-alive")]);
    // 256 KiB hits hub::HIGH_WATER to exercise STREAM_FULL / STREAM_WRITABLE.
    let big = vec![b'z'; 256 * 1024];
    let client_big = dialled("POST", "/big", &[], &[], Some(256 * 1024));
    let trl = trailers();
    let settings = [PREFACE, &frame(4, 0, 0, &[]), &h2_get()].concat();
    let both = [PREFACE, &frame(4, 0, 0, &[])].concat();
    let h1_ok: &[u8] =
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\nok";
    let h1_trailed: &[u8] = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntrailer: x-t\r\n\r\n3\r\nabc\r\n0\r\nx-t: 1\r\n\r\n";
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

    // Split across arrays to stay below clippy::large_stack_arrays.
    let part1 = [
        Step::Offer(tp::ROLE_SERVER),
        Step::Offer(tp::ROLE_CLIENT),
        Step::Offer(9),
        Step::Begin(conn(tp::ROLE_SERVER, "")),
        Step::Ingest(h1_get),
        Step::Emit {
            stream: 1,
            pieces: tp::E_HEAD | tp::E_BODY | tp::E_END,
            arg: 0,
            credit: 0,
            parts: &[&head200, b"ok"],
        },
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
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD,
            arg: tp::SH_END_STREAM,
            credit: 0,
            parts: &[&client_sealed],
        },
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

fn taken(log: &str, step: &str) -> u32 {
    let line = log
        .lines()
        .find(|line| line.starts_with(step))
        .expect("the step ran");
    let hex = line.rsplit(' ').next().expect("an answer");
    let byte = |i: usize| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex");
    assert_eq!(u16::from_le_bytes([byte(0), byte(1)]), tp::tag::TAKEN);
    u32::from_le_bytes([byte(8), byte(9), byte(10), byte(11)])
}

#[test]
fn input_behind_an_unanswered_request_is_taken_only_up_to_the_held_bound() {
    let flood = vec![b'F'; 600 * 1024];
    let log = transport(
        &busbar_transport_http::PLUGIN,
        b"{}",
        &[
            Step::Begin(conn(tp::ROLE_SERVER, "")),
            Step::Ingest(b"GET /a HTTP/1.1\r\nhost: t\r\n\r\n"),
            Step::Ingest(&flood),
            Step::Ingest(&flood),
        ],
    );
    assert_eq!(taken(&log, "2.ingest "), 8192 + 4096 * 100);
    assert_eq!(taken(&log, "3.ingest "), 0);
}

#[test]
fn a_conn_with_only_a_server_name_is_https() {
    const HTTPS: &str = "6874747073";
    for (sni, https) in [("svc.test", true), ("", false)] {
        let mut info = conn(tp::ROLE_SERVER, "");
        info.sni = Str::new(sni);
        let log = transport(
            &busbar_transport_http::PLUGIN,
            b"{}",
            &[
                Step::Begin(info),
                Step::Ingest(b"GET /a HTTP/1.1\r\nhost: t\r\n\r\n"),
            ],
        );
        let told = log
            .lines()
            .find(|line| line.starts_with("1.ingest "))
            .expect("the step ran");
        assert_eq!(told.contains(HTTPS), https, "sni {sni:?}: {told}");
    }
}
