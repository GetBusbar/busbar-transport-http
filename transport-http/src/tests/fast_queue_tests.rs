// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_sdk::records::{Fixed, Records};
use busbar_plugin_sdk::transport::tag;

#[test]
fn deferred_large_request_drains_every_piece_before_end() {
    // The current parser only admits small requests. Exercise the deferred queue directly.
    let mut mio = MemIo::new();
    let mut fast = Fast::new(mio.io(), mio.labels());
    let body: Vec<_> = (0..40_000).map(|i| (i % 251) as u8).collect();
    fast.events.push_back(Event::Body {
        stream: 1,
        bytes: body.clone().into(),
    });
    fast.events.push_back(Event::End(1));
    let mut got = Vec::new();
    let mut tags = Vec::new();
    let mut room = vec![0; 16 * 1024 + 40];
    for now in 1..=3 {
        let mut out = Fixed::new(&mut room);
        fast.finish(&mut mio, &mut out, now, Call::Ingest).unwrap();
        for record in Records::new(out.as_bytes()) {
            let record = record.unwrap();
            if record.tag == tag::STREAM_BODY {
                got.extend_from_slice(&record.body[16..]);
            }
            tags.push(record.tag);
        }
    }
    assert_eq!(got.len(), body.len());
    assert_eq!(got, body);
    assert_eq!(
        tags,
        [
            tag::STREAM_BODY,
            tag::WAKE_AT,
            tag::STREAM_BODY,
            tag::WAKE_AT,
            tag::STREAM_BODY,
            tag::STREAM_END,
        ]
    );
}

#[test]
fn request_head_record_size_matches_encoded_bytes() {
    use busbar_plugin_sdk::records::Reply;
    use busbar_plugin_sdk::typed::transport::Sink;

    let cases: &[&[u8]] = &[
        b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
        b"POST /v1/chat/completions?stream=1 HTTP/1.1\r\n\
          Host: api.example.test\r\n\
          Content-Type: application/json\r\n\
          X-Custom: one\r\n\
          x-custom: two\r\n\
          Content-Length: 4\r\n\r\n\
          body",
    ];
    let mut groups = crate::h1::NameGroups::default();
    let mut lines = Vec::new();
    for &raw in cases {
        let req = crate::h1::parse_request_into(raw, &mut lines).expect("fast-path request");
        for tls in [false, true] {
            let mut out = Reply::new();
            out.head_with(1, req.body(raw).is_empty(), |n| {
                req.write(raw, &lines, tls, &mut groups, n)
            })
            .unwrap();
            assert_eq!(req.head_record_size(raw, &lines), Some(out.len()));
        }
    }

    let with_host = http::Request::builder()
        .method("POST")
        .uri("/v1/chat/completions?a=1")
        .header("host", "api.example.test")
        .header("content-type", "application/json")
        .header("x-custom", "v1")
        .header("x-custom", "v2")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let without_host = http::Request::builder()
        .method("GET")
        .uri("/no-host")
        .header("accept", "*/*")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    for parts in [&with_host, &without_host] {
        for tls in [false, true] {
            let mut out = Reply::new();
            out.head_with(1, false, |n| crate::wire::write_request_head(n, parts, tls))
                .unwrap();
            assert_eq!(
                crate::wire::request_head_record_size(parts, tls),
                Some(out.len())
            );
        }
    }
}

#[test]
fn chunk_size_and_push_u64_match_fmt() {
    for n in [
        0u64,
        1,
        9,
        10,
        15,
        16,
        255,
        256,
        4095,
        65535,
        1_000_000,
        u64::MAX,
    ] {
        let mut got = Vec::new();
        crate::h1::push_u64(&mut got, n);
        assert_eq!(got, format!("{n}").as_bytes());
    }
    for n in [0usize, 1, 15, 16, 255, 256, 4096, 65535, usize::MAX] {
        let mut got = Vec::new();
        crate::h1::chunk_size(&mut got, n);
        assert_eq!(got, format!("{n:X}\r\n").as_bytes());
    }
}

#[test]
fn name_groups_swar_hash_preserves_order_and_bit_collisions() {
    let names: &[&[u8]] = &[
        b"Content-Type",
        b"X-A^B",
        b"content-type",
        b"x-a~b",
        b"X-A~B",
        b"x-long-header-name-0123456789",
        b"X-LONG-HEADER-NAME-0123456789",
    ];
    let mut groups = crate::h1::NameGroups::default();
    groups.build(names.len(), |i| names[i]);
    let actual: Vec<Vec<usize>> = groups
        .firsts()
        .map(|first| groups.members(first).collect())
        .collect();
    assert_eq!(actual, vec![vec![0, 2], vec![1], vec![3, 4], vec![5, 6]]);
}

#[test]
fn fits_before_control_does_not_write_probe_pad_into_fixed_sink() {
    let mut room = vec![0xAAu8; 256];
    let mut out = Fixed::new(&mut room);
    assert!(out.fits_before_control(64));
    assert_eq!(out.len(), 0);
    assert!(
        room.iter().all(|&b| b == 0xAA),
        "fits_before_control must not copy PROBE_PAD and wipe untouched sink bytes"
    );
}

#[test]
fn fits_before_control_checks_aligned_size_and_control_reserve() {
    // 65 aligns up to 72; plus 16-byte WAKE_AT/CLOSE reserve = 88 bytes exact.
    let mut exact = vec![0u8; 88];
    let mut out = Fixed::new(&mut exact);
    assert!(out.fits_before_control(65));

    let mut short = vec![0u8; 87];
    let mut out = Fixed::new(&mut short);
    assert!(!out.fits_before_control(65));

    let mut huge = vec![0u8; 256];
    let mut out = Fixed::new(&mut huge);
    assert!(!out.fits_before_control(usize::MAX));
}

#[test]
fn h1_has_token_and_chunked_handle_commas_and_case() {
    assert!(crate::h1::has_token(b"close", "close"));
    assert!(crate::h1::has_token(b"keep-alive, Close", "close"));
    assert!(crate::h1::has_token(b" \ttrailers , gzip ", "trailers"));
    assert!(!crate::h1::has_token(b"keep-alive", "close"));
    assert!(!crate::h1::has_token(b"close\x00", "close"));
    assert!(crate::h1::is_chunked(b"chunked"));
    assert!(crate::h1::is_chunked(b"gzip, Chunked "));
    assert!(!crate::h1::is_chunked(b"chunked, gzip"));
}

#[test]
fn name_groups_small_linear_path_preserves_order_and_case_duplicates() {
    let names: &[&[u8]] = &[
        b"Host",
        b"X-Dup",
        b"content-type",
        b"x-dup",
        b"Accept",
        b"X-DUP",
    ];
    let mut groups = crate::h1::NameGroups::default();
    groups.build(names.len(), |i| names[i]);
    let actual: Vec<Vec<usize>> = groups
        .firsts()
        .map(|first| groups.members(first).collect())
        .collect();
    assert_eq!(actual, vec![vec![0], vec![1, 3, 5], vec![2], vec![4]]);
}

#[test]
fn parse_request_into_length_switch_rejects_and_reuses_buffer() {
    let mut lines = Vec::new();
    let ok = b"POST /v1/chat/completions HTTP/1.1\r\nHost: api.test\r\nTE: trailers\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    let req = crate::h1::parse_request_into(ok, &mut lines).expect("valid fast request");
    assert!(req.te_trailers);
    assert_eq!(lines.len(), 4);
    assert_eq!(req.body(ok), b"{}");

    for rejected in [
        &b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"[..],
        &b"GET / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n\r\n"[..],
        &b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n"[..],
        &b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"[..],
        &b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
        &b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na"[..],
    ] {
        assert!(
            crate::h1::parse_request_into(rejected, &mut lines).is_none(),
            "expected fallback for {:?}",
            String::from_utf8_lossy(rejected)
        );
    }

    // Reusing `lines` after a fallback parses a subsequent small request cleanly.
    let small = b"GET /health HTTP/1.1\r\nHost: a\r\n\r\n";
    let req2 = crate::h1::parse_request_into(small, &mut lines).expect("reused buffer request");
    assert!(!req2.te_trailers);
    assert_eq!(lines.len(), 1);
}
