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

#[test]
fn known_method_and_header_lower_match_exact_lowercase_and_lengths() {
    for method in ["GET", "PUT", "POST", "HEAD", "PATCH", "DELETE", "OPTIONS"] {
        assert_eq!(crate::h1::known_method(method.as_bytes()), Some(method));
    }
    assert_eq!(crate::h1::known_method(b"get"), None);
    assert_eq!(crate::h1::known_method(b"CONNECT"), None);

    let known = [
        "te",
        "host",
        "date",
        "etag",
        "vary",
        "accept",
        "server",
        "origin",
        "cookie",
        "pragma",
        "referer",
        "trailer",
        "expires",
        "location",
        "x-api-key",
        "connection",
        "user-agent",
        "keep-alive",
        "set-cookie",
        "retry-after",
        "content-type",
        "x-request-id",
        "authorization",
        "cache-control",
        "last-modified",
        "content-length",
        "accept-encoding",
        "accept-language",
        "x-forwarded-for",
        "content-encoding",
        "x-forwarded-host",
        "x-correlation-id",
        "transfer-encoding",
        "x-forwarded-proto",
        "x-content-type-options",
        "strict-transport-security",
    ];
    for name in known {
        assert_eq!(crate::h1::known_header_lower(name.as_bytes()), Some(name));
        let upper = name.to_ascii_uppercase();
        assert_eq!(crate::h1::known_header_lower(upper.as_bytes()), Some(name));
    }
    assert_eq!(crate::h1::known_header_lower(b"x-unknown-header"), None);
}

#[test]
fn name_bit_is_case_invariant_and_encode_head_unique_matches_grouped() {
    for pair in [
        (&b"Content-Type"[..], &b"content-type"[..]),
        (&b"X-Custom-Header"[..], &b"x-custom-header"[..]),
        (&b"A"[..], &b"a"[..]),
    ] {
        assert_eq!(crate::h1::name_bit(pair.0), crate::h1::name_bit(pair.1));
    }

    // Verify `Lines::read` + unique `encode_head` fast path matches grouped `encode_head` byte-for-byte.
    let head_rec = crate::common::status(
        200,
        &[
            ("Content-Type", "application/json"),
            ("content-length", "4"),
            ("X-Request-Id", "req-1"),
            ("connection", "keep-alive"),
            ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
        ],
    );
    let head_bytes = head_rec.as_bytes();

    let mut lines = crate::h1::Lines::default();
    let status = lines.read(head_bytes).expect("parsed response head");
    assert_eq!(status, 200);
    assert!(!lines.first_cl_zero());

    let (spans, groups, maybe_dup, all_lower) = lines.split();
    assert!(!maybe_dup);
    assert!(!all_lower);

    let mut fast_out = Vec::new();
    let fast_res = crate::h1::encode_head(
        &mut fast_out,
        http::StatusCode::OK,
        &crate::h1::HeadLines {
            head: head_bytes,
            spans,
            maybe_dup: false,
            all_lower: false,
        },
        groups,
        crate::h1::BodyLen::Unknown,
        false,
        1_700_000_000,
    )
    .expect("unique fast encode");

    let mut grouped_out = Vec::new();
    let grouped_res = crate::h1::encode_head(
        &mut grouped_out,
        http::StatusCode::OK,
        &crate::h1::HeadLines {
            head: head_bytes,
            spans,
            maybe_dup: true,
            all_lower: false,
        },
        groups,
        crate::h1::BodyLen::Unknown,
        false,
        1_700_000_000,
    )
    .expect("grouped encode");

    assert_eq!(fast_out, grouped_out);
    assert_eq!(fast_res.enc, grouped_res.enc);
    assert_eq!(fast_res.last, grouped_res.last);
}

#[test]
fn q24_custody_forced_growth_and_partial_consume_canaries() {
    // Forced growth via `append_protected` and `grow_wiped` preserves canary bytes across
    // multiple capacity doublings and wipes cleanly on `wipe_free`.
    let canary = b"sk-live-canary-0123456789abcdef-ABCDEFGHIJKLMNOPQRSTUVWXYZ-9876543210";
    let mut buf = Vec::with_capacity(8);
    crate::fast::append_protected(&mut buf, &canary[..16]);
    assert_eq!(&buf[..], &canary[..16]);
    let cap1 = buf.capacity();
    assert!(cap1 >= 16);

    crate::fast::append_protected(&mut buf, &canary[16..]);
    assert_eq!(&buf[..], canary);
    assert!(buf.capacity() >= canary.len());

    let prev_cap = buf.capacity();
    crate::fast::grow_wiped(&mut buf, prev_cap + 128);
    assert_eq!(&buf[..], canary);
    assert!(buf.capacity() >= prev_cap + 128);

    // Partial `dial::consume` compaction: overlapping (`n < left`), non-overlapping (`n > left`),
    // zero, exact, and over-length shifts.
    crate::dial::consume(&mut buf, 0);
    assert_eq!(&buf[..], canary);

    // Overlapping shift (consume 12 of 69 bytes -> 57 bytes remaining).
    crate::dial::consume(&mut buf, 12);
    assert_eq!(&buf[..], &canary[12..]);

    // Non-overlapping shift (consume 45 of 57 bytes -> 12 bytes remaining).
    crate::dial::consume(&mut buf, 45);
    assert_eq!(&buf[..], &canary[57..]);

    // Exact full consume.
    let rem = buf.len();
    crate::dial::consume(&mut buf, rem);
    assert!(buf.is_empty());

    // Over-length consume on fresh canary.
    crate::fast::append_protected(&mut buf, canary);
    crate::dial::consume(&mut buf, canary.len() + 32);
    assert!(buf.is_empty());

    crate::fast::append_protected(&mut buf, canary);
    crate::fast::wipe_free(&mut buf);
    assert!(buf.is_empty());
    assert_eq!(buf.capacity(), 0);
}

#[test]
fn q24_custody_response_set_cookie_unique_duplicate_and_growth_canary() {
    let cookie_a = "session=canary-secret-token-0123456789abcdef; HttpOnly; Secure; Path=/";
    let cookie_b = "refresh=canary-refresh-token-fedcba9876543210; HttpOnly; Secure; Path=/";
    let secret_hdr = "Bearer sk-resp-canary-value-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    // Unique mixed-case `Set-Cookie` + custom secret header, starting with empty `Vec::new()`
    // to force protected buffer growth inside `encode_head`.
    let unique_rec = crate::common::status(
        200,
        &[
            ("Content-Type", "application/json"),
            ("Set-Cookie", cookie_a),
            ("X-Session-Secret", secret_hdr),
            ("Content-Length", "2"),
        ],
    );
    let mut lines = crate::h1::Lines::default();
    assert_eq!(lines.read(unique_rec.as_bytes()).expect("read"), 200);
    let (spans, groups, maybe_dup, all_lower) = lines.split();
    assert!(!maybe_dup);
    assert!(!all_lower);

    let mut fast_dst = Vec::new();
    crate::h1::encode_head(
        &mut fast_dst,
        http::StatusCode::OK,
        &crate::h1::HeadLines {
            head: unique_rec.as_bytes(),
            spans,
            maybe_dup: false,
            all_lower: false,
        },
        groups,
        crate::h1::BodyLen::Unknown,
        false,
        1_700_000_000,
    )
    .expect("unique encode");
    let mut grouped_dst = Vec::new();
    crate::h1::encode_head(
        &mut grouped_dst,
        http::StatusCode::OK,
        &crate::h1::HeadLines {
            head: unique_rec.as_bytes(),
            spans,
            maybe_dup: true,
            all_lower: false,
        },
        groups,
        crate::h1::BodyLen::Unknown,
        false,
        1_700_000_000,
    )
    .expect("grouped encode");
    assert_eq!(fast_dst, grouped_dst);
    let text = String::from_utf8(fast_dst).expect("ascii head");
    assert!(text.contains(&format!("set-cookie: {cookie_a}\r\n")));
    assert!(text.contains(&format!("x-session-secret: {secret_hdr}\r\n")));

    // Duplicate mixed-case `Set-Cookie` headers exercising the grouped path in `encode_head`.
    let dup_rec = crate::common::status(
        200,
        &[
            ("Set-Cookie", cookie_a),
            ("Content-Type", "application/json"),
            ("set-cookie", cookie_b),
            ("Content-Length", "2"),
        ],
    );
    assert_eq!(lines.read(dup_rec.as_bytes()).expect("read dup"), 200);
    let (spans, groups, maybe_dup, all_lower) = lines.split();
    assert!(maybe_dup);
    assert!(!all_lower);
    let mut dup_dst = Vec::new();
    crate::h1::encode_head(
        &mut dup_dst,
        http::StatusCode::OK,
        &crate::h1::HeadLines {
            head: dup_rec.as_bytes(),
            spans,
            maybe_dup,
            all_lower,
        },
        groups,
        crate::h1::BodyLen::Unknown,
        false,
        1_700_000_000,
    )
    .expect("dup encode");
    let dup_text = String::from_utf8(dup_dst).expect("ascii dup head");
    let expected_pair = format!("set-cookie: {cookie_a}\r\nset-cookie: {cookie_b}\r\n");
    assert!(
        dup_text.contains(&expected_pair),
        "expected grouped set-cookie lines in:\n{dup_text}"
    );
}

#[test]
fn b4_swar_field_value_host_lut_and_slice_target_parity() {
    // Exhaustively verify SWAR `field_value` across every byte 0..=255 in every 8-byte lane.
    for b in 0u8..=255 {
        let expected = (b >= 32 && b != 127) || b == b'\t';
        for lane in 0..8 {
            let mut block = [b'a'; 8];
            block[lane] = b;
            assert_eq!(
                crate::h1::field_value(&block),
                expected,
                "field_value mismatch for byte {b:#x} at lane {lane}"
            );
        }
        // Also verify short tail path (< 8 bytes).
        assert_eq!(crate::h1::field_value(&[b'x', b, b'y']), expected);
    }

    // Verify `host_value` LUT accepts valid hosts and rejects control/whitespace/delimiters.
    assert!(crate::h1::host_value(b"api.example.com:8443"));
    assert!(crate::h1::host_value(b"[::1]:8080"));
    assert!(!crate::h1::host_value(b"api.example.com/path"));
    assert!(!crate::h1::host_value(b"api.example.com\r\n"));

    // Verify `SliceTarget` direct-slice head encoding matches `Vec<u8>` byte-for-byte
    // and reports overflow safely without panicking on undersized buffers.
    let head_rec = crate::common::status(
        200,
        &[
            ("Content-Type", "application/json"),
            ("Set-Cookie", "sid=slice-canary-0123456789; HttpOnly"),
            ("Content-Length", "4"),
        ],
    );
    let mut lines = crate::h1::Lines::default();
    assert_eq!(lines.read(head_rec.as_bytes()).expect("read"), 200);
    let (spans, groups, maybe_dup, all_lower) = lines.split();
    let hl = crate::h1::HeadLines {
        head: head_rec.as_bytes(),
        spans,
        maybe_dup,
        all_lower,
    };

    let mut vec_out = Vec::new();
    crate::h1::encode_head(
        &mut vec_out,
        http::StatusCode::OK,
        &hl,
        groups,
        crate::h1::BodyLen::Unknown,
        false,
        1_700_000_000,
    )
    .expect("vec encode");

    let mut exact_buf = vec![0u8; vec_out.len()];
    let mut slice_target = crate::fast::SliceTarget::new(&mut exact_buf);
    crate::h1::encode_head_to(
        &mut slice_target,
        http::StatusCode::OK,
        &hl,
        groups,
        crate::h1::BodyLen::Unknown,
        false,
        1_700_000_000,
    )
    .expect("slice encode");
    assert!(!slice_target.overflowed());
    assert_eq!(slice_target.written(), vec_out.len());
    assert_eq!(exact_buf, vec_out);

    let mut short_buf = vec![0u8; vec_out.len() - 1];
    let mut short_target = crate::fast::SliceTarget::new(&mut short_buf);
    crate::h1::encode_head_to(
        &mut short_target,
        http::StatusCode::OK,
        &hl,
        groups,
        crate::h1::BodyLen::Unknown,
        false,
        1_700_000_000,
    )
    .expect("short slice encode");
    assert!(short_target.overflowed());
}

#[test]
fn q24_wire_target_vec_uses_grow_wiped_on_plain_and_lower_after_secret() {
    use crate::fast::WireTarget as _;

    // Start with a tiny capacity so writing secret bytes followed by `write_plain` and
    // `write_lower` forces multiple reallocations through `grow_wiped` (Q24 P0-8).
    let mut buf = Vec::with_capacity(8);
    let secret = b"Bearer sk-p0-8-wire-target-canary-0123456789abcdef";
    let plain_tail = b"\r\ncontent-length: 1234567890\r\n";
    let upper_name = b"X-Post-Secret-Forced-Growth-Header-Name-0123456789";

    buf.write_plain(b"authorization: ");
    buf.write_secret(secret);
    let cap_after_secret = buf.capacity();
    // Force growth via `write_plain` (larger than remaining capacity).
    buf.write_plain(plain_tail);
    let pad = vec![b'x'; cap_after_secret + 64];
    buf.write_plain(&pad);
    assert!(buf.capacity() > cap_after_secret);

    let cap_before_lower = buf.capacity();
    // Force another growth via `write_lower`.
    let long_upper = upper_name.repeat((cap_before_lower / upper_name.len()) + 2);
    buf.write_lower(&long_upper);
    assert!(buf.capacity() > cap_before_lower);

    let mut expected = Vec::new();
    expected.extend_from_slice(b"authorization: ");
    expected.extend_from_slice(secret);
    expected.extend_from_slice(plain_tail);
    expected.extend_from_slice(&pad);
    expected.extend_from_slice(&long_upper.to_ascii_lowercase());
    assert_eq!(buf, expected);

    crate::fast::wipe_free(&mut buf);
    assert!(buf.is_empty());
    assert_eq!(buf.capacity(), 0);
}

#[cfg(feature = "answer-slab")]
#[test]
fn b4_answer_slab_differential_all_four_crossings_and_full_rollback() {
    use busbar_plugin_sdk::memio::records::{piece, RecordPut};
    use busbar_plugin_sdk::records::{tag as generic, Fixed, Full, Records, Reply, U64Rec, Writer};
    use busbar_plugin_sdk::slab::{
        fact_kind, flags as sf, op, part_cls, validate_slab, SlabBuilder, Span, TAG_ANSWER_SLAB,
    };
    use busbar_plugin_sdk::transport::tag;
    use busbar_plugin_sdk::typed::transport::Sink;

    // Forces legacy record emission under `--features answer-slab` for differential parity checks.
    struct RecordOnly(Reply);

    impl RecordPut for RecordOnly {
        type Full = Full;
        fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
            Writer::put_parts(&mut self.0, tag, parts)
        }
    }

    impl Sink for RecordOnly {
        fn __w(&mut self) -> &mut impl Writer {
            &mut self.0
        }
        fn write_slab(&mut self, _slab: &SlabBuilder<'_>) -> Result<(), Full> {
            Err(Full)
        }
    }

    impl crate::Put for RecordOnly {
        fn has_room(&mut self, need: usize) -> bool {
            crate::REPLY_CAP.saturating_sub(self.0.len()) >= need
        }
    }

    fn only_slab(bytes: &[u8]) -> busbar_plugin_sdk::slab::ValidatedSlab<'_> {
        let mut recs = Records::new(bytes);
        let first = recs.next().expect("one record").expect("well-formed");
        assert_eq!(first.tag, TAG_ANSWER_SLAB, "expected single ANSWER_SLAB");
        assert!(recs.next().is_none(), "ANSWER_SLAB must be the sole record");
        validate_slab(first.body).expect("valid AnswerSlab")
    }

    // Crossing 1: Server `ingest_bounded` (`Fast::try_emit_request_slab`) + forced `Full` rollback.
    let req = b"POST /v1/chat/completions HTTP/1.1\r\n\
                Host: api.test\r\n\
                Authorization: Bearer sk-slab-req-canary\r\n\
                Content-Type: application/json\r\n\
                Content-Length: 11\r\n\r\n\
                {\"ok\":true}";
    let mut s_slab =
        crate::server::ServerSession::begin("", false, 1, &mut Reply::new()).expect("begin slab");
    let mut s_rec =
        crate::server::ServerSession::begin("", false, 1, &mut Reply::new()).expect("begin rec");
    let mut backing = vec![0u8; 4096];
    let mut slab_out = Fixed::new(&mut backing);
    s_slab
        .ingest_bounded(2, req, &mut slab_out)
        .expect("server slab ingest");
    let mut rec_out = RecordOnly(Reply::new());
    s_rec
        .ingest_bounded(2, req, &mut rec_out)
        .expect("server rec ingest");
    let v = only_slab(slab_out.as_bytes());
    assert_eq!(v.header().op, op::TRANSPORT_INGEST);
    assert_eq!(v.header().taken, req.len() as u64);
    assert_eq!(v.method_str(), Some("POST"));
    assert_eq!(v.path(), Some("/v1/chat/completions"));
    assert_eq!(v.body(), Some(&b"{\"ok\":true}"[..]));
    assert_ne!(v.header().flags & sf::BODY_SECRET, 0);
    assert_ne!(v.header().flags & sf::T_STREAM_END, 0);
    let facts: Vec<(u32, &str)> = v
        .facts()
        .filter(|f| f.kind == fact_kind::TEXT)
        .map(|f| (f.key, v.str_span(Span::unpack_u64(f.value))))
        .collect();
    assert_eq!(
        facts,
        vec![
            (u32::from(generic::H_AUTHORITY), "api.test"),
            (u32::from(generic::H_SCHEME), "http"),
        ]
    );
    let auth_pair = v
        .pairs()
        .find(|(n, _, _)| *n == "authorization")
        .expect("authorization pair");
    assert_eq!(auth_pair.1, b"Bearer sk-slab-req-canary");
    assert!(
        v.is_secret_span(auth_pair.2.value),
        "authorization must live in [secret_at..arena_len)"
    );

    // Forced `Full` rollback on Crossing 1 (32-byte sink cannot fit slab, falls back cleanly).
    let mut s_tight =
        crate::server::ServerSession::begin("", false, 1, &mut Reply::new()).expect("begin tight");
    let mut tiny = [0u8; 32];
    let mut tight_out = Fixed::new(&mut tiny);
    s_tight
        .ingest_bounded(2, req, &mut tight_out)
        .expect("fallback on Full");
    let tags: Vec<u16> = Records::new(tight_out.as_bytes())
        .map(|r| r.expect("rec").tag)
        .collect();
    assert!(!tags.contains(&TAG_ANSWER_SLAB));
    assert_eq!(tags.first().copied(), Some(tag::TAKEN));

    // Crossing 2: Server `emit` (`Fast::drive` slab) vs record path byte-for-byte parity.
    let resp_head = crate::common::status(
        200,
        &[
            ("Content-Type", "application/json"),
            ("Set-Cookie", "sid=server-slab-canary; HttpOnly"),
            ("Content-Length", "4"),
        ],
    );
    s_slab.wall(1_700_000_000);
    s_rec.wall(1_700_000_000);
    let mut emit_backing = vec![0u8; 4096];
    let mut emit_slab_out = Fixed::new(&mut emit_backing);
    s_slab
        .emit(
            3,
            1,
            piece::HEAD | piece::BODY | piece::END,
            (0, 0),
            &[resp_head.as_bytes(), b"done"],
            &mut emit_slab_out,
        )
        .expect("server slab emit");
    let mut emit_rec_out = RecordOnly(Reply::new());
    s_rec
        .emit(
            3,
            1,
            piece::HEAD | piece::BODY | piece::END,
            (0, 0),
            &[resp_head.as_bytes(), b"done"],
            &mut emit_rec_out,
        )
        .expect("server rec emit");
    let ev = only_slab(emit_slab_out.as_bytes());
    assert_eq!(ev.header().op, op::TRANSPORT_EMIT);
    let mut slab_wire = Vec::new();
    let mut saw_ctrl = false;
    let mut saw_pay = false;
    let mut saw_end = false;
    for pt in ev.parts() {
        match pt.cls {
            part_cls::WIRE_CONTROL => {
                assert!(ev.is_secret_span(pt.bytes));
                slab_wire.extend_from_slice(ev.bytes_span(pt.bytes));
                saw_ctrl = true;
            }
            part_cls::WIRE_PAYLOAD => {
                slab_wire.extend_from_slice(ev.bytes_span(pt.bytes));
                saw_pay = true;
            }
            part_cls::WIRE_END => saw_end = true,
            _ => {}
        }
    }
    assert!(saw_ctrl && saw_pay && saw_end);
    let mut rec_wire = Vec::new();
    for rec in Records::new(emit_rec_out.0.as_bytes()) {
        let rec = rec.expect("rec");
        if rec.tag == tag::WIRE_PART {
            rec_wire.extend_from_slice(&rec.body[16..]);
        }
    }
    assert_eq!(slab_wire, rec_wire);

    // Crossing 3: Client `emit` (`Dial::emit_slab` with SealedPair + busy slab).
    let mut dial_head = Reply::new();
    dial_head.put_text(generic::H_METHOD, "POST").unwrap();
    dial_head.put_text(generic::H_PATH, "/v1/chat").unwrap();
    dial_head.put_text(generic::H_AUTHORITY, "up.test").unwrap();
    dial_head.put_text(generic::H_SCHEME, "http").unwrap();
    dial_head
        .put_pair(generic::PAIR, "Content-Type", b"application/json")
        .unwrap();
    let mut sealed_rec = 13u32.to_le_bytes().to_vec();
    sealed_rec.extend_from_slice(&16u32.to_le_bytes());
    sealed_rec.extend_from_slice(b"Authorization");
    dial_head.put(generic::H_SEALED_PAIR, &sealed_rec).unwrap();
    dial_head
        .put_pod(generic::H_BODY_LEN, &U64Rec { value: 2 })
        .unwrap();

    let mut c_slab = crate::client::ClientSession::begin(
        "",
        false,
        crate::settings::Settings::default(),
        1,
        &mut Reply::new(),
    )
    .expect("client slab");
    let mut c_rec = crate::client::ClientSession::begin(
        "",
        false,
        crate::settings::Settings::default(),
        1,
        &mut Reply::new(),
    )
    .expect("client rec");
    let mut c_backing = vec![0u8; 4096];
    let mut c_slab_out = Fixed::new(&mut c_backing);
    c_slab
        .emit(
            2,
            0,
            piece::HEAD | piece::BODY | piece::END,
            (0, 0),
            &[dial_head.as_bytes(), b"{}"],
            &mut c_slab_out,
        )
        .expect("client slab emit");
    let mut c_rec_out = RecordOnly(Reply::new());
    c_rec
        .emit(
            2,
            0,
            piece::HEAD | piece::BODY | piece::END,
            (0, 0),
            &[dial_head.as_bytes(), b"{}"],
            &mut c_rec_out,
        )
        .expect("client rec emit");
    let cv = only_slab(c_slab_out.as_bytes());
    assert_eq!(cv.header().op, op::TRANSPORT_EMIT);
    let mut c_slab_wire = Vec::new();
    let mut saw_opened = false;
    let mut saw_sealed = false;
    for pt in cv.parts() {
        match pt.cls {
            part_cls::STREAM_OPENED => saw_opened = true,
            part_cls::WIRE_CONTROL => {
                assert!(cv.is_secret_span(pt.bytes));
                c_slab_wire.extend_from_slice(cv.bytes_span(pt.bytes));
            }
            part_cls::WIRE_SEALED => {
                assert_eq!(pt.flags, 0);
                assert_eq!(pt.bytes.len, 16);
                saw_sealed = true;
            }
            part_cls::WIRE_PAYLOAD => c_slab_wire.extend_from_slice(cv.bytes_span(pt.bytes)),
            _ => {}
        }
    }
    assert!(saw_opened && saw_sealed);
    let mut c_rec_wire = Vec::new();
    for rec in Records::new(c_rec_out.0.as_bytes()) {
        let rec = rec.expect("rec");
        if rec.tag == tag::WIRE_PART {
            c_rec_wire.extend_from_slice(&rec.body[16..]);
        }
    }
    assert_eq!(c_slab_wire, c_rec_wire);

    // Busy dial emits `T_STREAM_BUSY` slab.
    let mut busy_backing = vec![0u8; 512];
    let mut busy_out = Fixed::new(&mut busy_backing);
    c_slab
        .emit(
            3,
            0,
            piece::HEAD | piece::END,
            (0, 0),
            &[dial_head.as_bytes()],
            &mut busy_out,
        )
        .expect("busy slab");
    let bv = only_slab(busy_out.as_bytes());
    assert_ne!(bv.header().flags & sf::T_STREAM_BUSY, 0);

    // Crossing 4: Client `ingest` (`Dial::try_ingest_slab`) + P1-4 `code > 599` guard.
    let up_resp = b"HTTP/1.1 200 OK\r\n\
                    Set-Cookie: sid=up-slab-canary; HttpOnly\r\n\
                    Content-Type: application/json\r\n\
                    Content-Length: 11\r\n\r\n\
                    {\"ok\":true}";
    let mut ci_backing = vec![0u8; 4096];
    let mut ci_out = Fixed::new(&mut ci_backing);
    assert!(c_slab.try_ingest_slab(4, up_resp, &mut ci_out));
    let iv = only_slab(ci_out.as_bytes());
    assert_eq!(iv.header().op, op::TRANSPORT_INGEST);
    assert_eq!(iv.header().status, 200);
    assert_eq!(iv.header().taken, up_resp.len() as u64);
    assert_eq!(iv.body(), Some(&b"{\"ok\":true}"[..]));
    assert_ne!(iv.header().flags & sf::BODY_SECRET, 0);
    assert_ne!(iv.header().flags & sf::T_STREAM_END, 0);
    let cookie_pair = iv
        .pairs()
        .find(|(n, _, _)| *n == "set-cookie")
        .expect("set-cookie pair");
    assert_eq!(cookie_pair.1, b"sid=up-slab-canary; HttpOnly");
    assert!(iv.is_secret_span(cookie_pair.2.value));

    // P1-4 guard: non-standard upstream status `777` must NOT emit an AnswerSlab.
    let mut c_777 = crate::client::ClientSession::begin(
        "",
        false,
        crate::settings::Settings::default(),
        1,
        &mut Reply::new(),
    )
    .expect("client 777");
    let mut tmp = vec![0u8; 4096];
    c_777
        .emit(
            2,
            0,
            piece::HEAD | piece::BODY | piece::END,
            (0, 0),
            &[dial_head.as_bytes(), b"{}"],
            &mut Fixed::new(&mut tmp),
        )
        .expect("emit 777");
    let mut out_777 = vec![0u8; 4096];
    let mut sink_777 = Fixed::new(&mut out_777);
    assert!(
        !c_777.try_ingest_slab(
            3,
            b"HTTP/1.1 777 Custom\r\nContent-Length: 2\r\n\r\nok",
            &mut sink_777
        ),
        "status > 599 must fall back to record path instead of faulting validate_slab"
    );
    assert_eq!(sink_777.len(), 0);
}

#[cfg(all(feature = "answer-slab", feature = "golden"))]
#[test]
fn b4_answer_slab_host_decode_batch_differential_parity() {
    use busbar_plugin_sdk::host_side::codec::transport::{
        decode_batch, sealed_lengths, Call as HostCall, TransportOut,
    };
    use busbar_plugin_sdk::memio::records::{piece, RecordPut};
    use busbar_plugin_sdk::records::{
        tag as generic, Fixed, Full, Records, Reply, U32Rec, U64Rec, Writer,
    };
    use busbar_plugin_sdk::slab::{encode_slab_head, SlabBuilder, TAG_ANSWER_SLAB};
    use busbar_plugin_sdk::typed::transport::Sink;
    use busbar_plugin_sdk::wire::Wire as HostWire;

    struct RecordOnly(Reply);

    impl RecordPut for RecordOnly {
        type Full = Full;
        fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
            Writer::put_parts(&mut self.0, tag, parts)
        }
    }

    impl Sink for RecordOnly {
        fn __w(&mut self) -> &mut impl Writer {
            &mut self.0
        }
        fn write_slab(&mut self, _slab: &SlabBuilder<'_>) -> Result<(), Full> {
            Err(Full)
        }
    }

    impl crate::Put for RecordOnly {
        fn has_room(&mut self, need: usize) -> bool {
            crate::REPLY_CAP.saturating_sub(self.0.len()) >= need
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct NormHead {
        method: Option<String>,
        path: Option<String>,
        status: Option<u32>,
        authority: Option<String>,
        scheme: Option<String>,
        pairs: Vec<(String, Vec<u8>)>,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum NormEvent {
        Taken(u32),
        Head {
            stream: u64,
            end_stream: bool,
            head: NormHead,
        },
        Body {
            stream: u64,
            flags: u32,
            bytes: Vec<u8>,
        },
        End(u64),
        Opened(u64),
        Busy,
        WirePart {
            stream: u64,
            payload: bool,
            bytes: Vec<u8>,
        },
        WireSealed {
            stream: u64,
            slot: u32,
            offset: u32,
            len: u32,
        },
        WireEnd {
            stream: u64,
            how: u32,
            arg: u32,
        },
        WakeAt(u64),
        Close(bool),
        NoNewStreams,
        Reset {
            stream: u64,
            code: u32,
            not_processed: bool,
        },
        Full(u64),
        Writable(u64),
    }

    fn parse_head_records(recs: Records<'_>) -> NormHead {
        let mut h = NormHead {
            method: None,
            path: None,
            status: None,
            authority: None,
            scheme: None,
            pairs: Vec::new(),
        };
        for rec in recs {
            let rec = rec.expect("valid head record");
            match rec.tag {
                generic::H_METHOD => h.method = Some(rec.text().expect("method").to_owned()),
                generic::H_PATH => h.path = Some(rec.text().expect("path").to_owned()),
                generic::H_STATUS => h.status = Some(rec.pod::<U32Rec>().expect("status").value),
                generic::H_AUTHORITY => {
                    h.authority = Some(rec.text().expect("authority").to_owned())
                }
                generic::H_SCHEME => h.scheme = Some(rec.text().expect("scheme").to_owned()),
                generic::PAIR => {
                    let (n, v) = rec.pair().expect("pair");
                    h.pairs.push((n.to_owned(), v.to_vec()));
                }
                other => panic!("unexpected head record tag 0x{other:04x}"),
            }
        }
        h
    }

    fn decode_norm(bytes: &[u8], call: HostCall<'_>, wire: &mut HostWire) -> Vec<NormEvent> {
        let batch = decode_batch(Records::new(bytes), call, wire).expect("host decode_batch");
        let mut out = Vec::new();
        for item in batch {
            match item {
                TransportOut::Taken(n) => out.push(NormEvent::Taken(n)),
                TransportOut::StreamHead {
                    stream,
                    end_stream,
                    head,
                } => out.push(NormEvent::Head {
                    stream,
                    end_stream,
                    head: parse_head_records(head),
                }),
                TransportOut::SlabHead {
                    stream,
                    end_stream,
                    slab,
                } => {
                    let mut tmp = Reply::new();
                    encode_slab_head(slab, &mut tmp).expect("encode_slab_head");
                    out.push(NormEvent::Head {
                        stream,
                        end_stream,
                        head: parse_head_records(Records::new(tmp.as_bytes())),
                    });
                }
                TransportOut::StreamBody {
                    stream,
                    flags,
                    bytes,
                } => out.push(NormEvent::Body {
                    stream,
                    flags,
                    bytes: bytes.to_vec(),
                }),
                TransportOut::StreamEnd(s) => out.push(NormEvent::End(s)),
                TransportOut::StreamOpened(s) => out.push(NormEvent::Opened(s)),
                TransportOut::StreamBusy => out.push(NormEvent::Busy),
                TransportOut::WirePart {
                    stream,
                    payload,
                    bytes,
                } => out.push(NormEvent::WirePart {
                    stream,
                    payload,
                    bytes: bytes.to_vec(),
                }),
                TransportOut::WireSealed {
                    stream,
                    slot,
                    offset,
                    len,
                } => out.push(NormEvent::WireSealed {
                    stream,
                    slot,
                    offset,
                    len,
                }),
                TransportOut::WireEnd { stream, how, arg } => {
                    out.push(NormEvent::WireEnd { stream, how, arg })
                }
                TransportOut::WakeAt(at) => out.push(NormEvent::WakeAt(at)),
                TransportOut::Close { abort } => out.push(NormEvent::Close(abort)),
                TransportOut::NoNewStreams => out.push(NormEvent::NoNewStreams),
                TransportOut::StreamReset {
                    stream,
                    code,
                    not_processed,
                } => out.push(NormEvent::Reset {
                    stream,
                    code,
                    not_processed,
                }),
                TransportOut::StreamFull(s) => out.push(NormEvent::Full(s)),
                TransportOut::StreamWritable(s) => out.push(NormEvent::Writable(s)),
                _ => panic!("unexpected transport output variant in HTTP test"),
            }
        }
        out
    }

    fn is_single_slab(bytes: &[u8]) -> bool {
        let mut recs = Records::new(bytes);
        matches!(recs.next(), Some(Ok(r)) if r.tag == TAG_ANSWER_SLAB) && recs.next().is_none()
    }

    // Crossing 1 + 2: Server ingest (POST with body + bodyless GET) and Server emit (200 + 204
    // zero-length + forced Full rollback followed by clean timer retry).
    let mut s_slab =
        crate::server::ServerSession::begin("", false, 1, &mut Reply::new()).expect("s slab");
    let mut s_rec =
        crate::server::ServerSession::begin("", false, 1, &mut Reply::new()).expect("s rec");
    s_slab.wall(1_700_000_000);
    s_rec.wall(1_700_000_000);
    let mut w_slab = HostWire::new().with_answer_slab(true);
    let mut w_rec = HostWire::new();

    // 1a: Server ingest POST with body.
    let post_req = b"POST /v1/chat/completions HTTP/1.1\r\n\
                     Host: api.test\r\n\
                     Authorization: Bearer sk-host-diff\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: 11\r\n\r\n\
                     {\"ok\":true}";
    let mut buf = vec![0u8; 4096];
    let mut slab_out = Fixed::new(&mut buf);
    s_slab
        .ingest_bounded(2, post_req, &mut slab_out)
        .expect("s1 slab");
    assert!(is_single_slab(slab_out.as_bytes()));
    let mut rec_out = RecordOnly(Reply::new());
    s_rec
        .ingest_bounded(2, post_req, &mut rec_out)
        .expect("s1 rec");
    let call_in = HostCall::Ingest {
        input: post_req.len() as u32,
    };
    assert_eq!(
        decode_norm(slab_out.as_bytes(), call_in, &mut w_slab),
        decode_norm(rec_out.0.as_bytes(), call_in, &mut w_rec),
        "Crossing 1 (POST) decoded event mismatch"
    );

    // 2a: Server emit 200 OK with body + Set-Cookie.
    let head200 = crate::common::status(
        200,
        &[
            ("Content-Type", "application/json"),
            ("Set-Cookie", "sid=host-diff; HttpOnly"),
            ("Content-Length", "4"),
        ],
    );
    let pieces_body = piece::HEAD | piece::BODY | piece::END;
    w_slab.asked(1, pieces_body, 4, &[]);
    w_rec.asked(1, pieces_body, 4, &[]);
    let mut buf = vec![0u8; 4096];
    let mut slab_out = Fixed::new(&mut buf);
    s_slab
        .emit(
            3,
            1,
            pieces_body,
            (0, 0),
            &[head200.as_bytes(), b"done"],
            &mut slab_out,
        )
        .expect("s2 slab");
    assert!(is_single_slab(slab_out.as_bytes()));
    let mut rec_out = RecordOnly(Reply::new());
    s_rec
        .emit(
            3,
            1,
            pieces_body,
            (0, 0),
            &[head200.as_bytes(), b"done"],
            &mut rec_out,
        )
        .expect("s2 rec");
    let call_emit = HostCall::Emit {
        piece: pieces_body,
        stream: 1,
        head: head200.as_bytes(),
    };
    assert_eq!(
        decode_norm(slab_out.as_bytes(), call_emit, &mut w_slab),
        decode_norm(rec_out.0.as_bytes(), call_emit, &mut w_rec),
        "Crossing 2 (200 with body) decoded event mismatch"
    );

    // 1b: Server ingest bodyless GET.
    let get_req = b"GET /health HTTP/1.1\r\nHost: api.test\r\n\r\n";
    let mut buf = vec![0u8; 4096];
    let mut slab_out = Fixed::new(&mut buf);
    s_slab
        .ingest_bounded(4, get_req, &mut slab_out)
        .expect("s1b slab");
    assert!(is_single_slab(slab_out.as_bytes()));
    let mut rec_out = RecordOnly(Reply::new());
    s_rec
        .ingest_bounded(4, get_req, &mut rec_out)
        .expect("s1b rec");
    let call_in = HostCall::Ingest {
        input: get_req.len() as u32,
    };
    assert_eq!(
        decode_norm(slab_out.as_bytes(), call_in, &mut w_slab),
        decode_norm(rec_out.0.as_bytes(), call_in, &mut w_rec),
        "Crossing 1 (bodyless GET) decoded event mismatch"
    );

    // 2b: Server emit zero-length 204 No Content.
    let head204 = crate::common::status(204, &[]);
    let pieces_end = piece::HEAD | piece::END;
    w_slab.asked(2, pieces_end, 0, &[]);
    w_rec.asked(2, pieces_end, 0, &[]);
    let mut buf = vec![0u8; 4096];
    let mut slab_out = Fixed::new(&mut buf);
    s_slab
        .emit(
            5,
            2,
            pieces_end,
            (0, 0),
            &[head204.as_bytes()],
            &mut slab_out,
        )
        .expect("s2b slab");
    assert!(is_single_slab(slab_out.as_bytes()));
    let mut rec_out = RecordOnly(Reply::new());
    s_rec
        .emit(
            5,
            2,
            pieces_end,
            (0, 0),
            &[head204.as_bytes()],
            &mut rec_out,
        )
        .expect("s2b rec");
    let call_emit = HostCall::Emit {
        piece: pieces_end,
        stream: 2,
        head: head204.as_bytes(),
    };
    assert_eq!(
        decode_norm(slab_out.as_bytes(), call_emit, &mut w_slab),
        decode_norm(rec_out.0.as_bytes(), call_emit, &mut w_rec),
        "Crossing 2 (zero-length 204) decoded event mismatch"
    );

    // Forced Full rollback + clean retry on Server emit (tiny 48-byte buffer forces slab Full ->
    // MemIo fallback -> timer drains the exact response wire bytes + WireEnd cleanly).
    let mut buf = vec![0u8; 4096];
    let mut slab_out = Fixed::new(&mut buf);
    s_slab
        .ingest_bounded(6, get_req, &mut slab_out)
        .expect("s1c slab");
    assert!(is_single_slab(slab_out.as_bytes()));
    let _ = decode_norm(
        slab_out.as_bytes(),
        HostCall::Ingest {
            input: get_req.len() as u32,
        },
        &mut w_slab,
    );
    w_slab.asked(3, pieces_body, 4, &[]);
    let mut tiny = [0u8; 48];
    let mut tiny_out = Fixed::new(&mut tiny);
    s_slab
        .emit(
            7,
            3,
            pieces_body,
            (0, 0),
            &[head200.as_bytes(), b"done"],
            &mut tiny_out,
        )
        .expect("s2c tiny");
    assert!(!is_single_slab(tiny_out.as_bytes()));
    let ev_first = decode_norm(
        tiny_out.as_bytes(),
        HostCall::Emit {
            piece: pieces_body,
            stream: 3,
            head: head200.as_bytes(),
        },
        &mut w_slab,
    );
    let mut retry_buf = vec![0u8; 4096];
    let mut retry_out = Fixed::new(&mut retry_buf);
    crate::hub::put_taken(&mut retry_out, 0).expect("taken");
    s_slab.timer(7, &mut retry_out).expect("s2c retry timer");
    let ev_retry = decode_norm(retry_out.as_bytes(), HostCall::Timer, &mut w_slab);
    let mut combined_wire = Vec::new();
    let mut saw_end = false;
    for ev in ev_first.into_iter().chain(ev_retry) {
        match ev {
            NormEvent::WirePart { bytes, .. } => combined_wire.extend_from_slice(&bytes),
            NormEvent::WireEnd { stream: 3, .. } => saw_end = true,
            _ => {}
        }
    }
    assert!(
        saw_end,
        "timer retry must complete WireEnd after Full rollback"
    );
    assert!(combined_wire.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(combined_wire.ends_with(b"\r\n\r\ndone"));

    // Crossing 3 + 4: Client emit (SealedPair + body + busy) and Client ingest (200 with body,
    // bodyless 204, non-standard 777 fallback, and Full rollback + retry).
    let mut dial_head = Reply::new();
    dial_head.put_text(generic::H_METHOD, "POST").unwrap();
    dial_head.put_text(generic::H_PATH, "/v1/chat").unwrap();
    dial_head.put_text(generic::H_AUTHORITY, "up.test").unwrap();
    dial_head.put_text(generic::H_SCHEME, "http").unwrap();
    dial_head
        .put_pair(generic::PAIR, "Content-Type", b"application/json")
        .unwrap();
    let mut sealed_rec = 13u32.to_le_bytes().to_vec();
    sealed_rec.extend_from_slice(&16u32.to_le_bytes());
    sealed_rec.extend_from_slice(b"Authorization");
    dial_head.put(generic::H_SEALED_PAIR, &sealed_rec).unwrap();
    dial_head
        .put_pod(generic::H_BODY_LEN, &U64Rec { value: 2 })
        .unwrap();

    let mut c_slab = crate::client::ClientSession::begin(
        "",
        false,
        crate::settings::Settings::default(),
        1,
        &mut Reply::new(),
    )
    .expect("c slab");
    let mut c_rec = crate::client::ClientSession::begin(
        "",
        false,
        crate::settings::Settings::default(),
        1,
        &mut Reply::new(),
    )
    .expect("c rec");
    let mut cw_slab = HostWire::new().with_answer_slab(true);
    let mut cw_rec = HostWire::new();

    // 3a: Client emit with SealedPair + body.
    sealed_lengths(dial_head.as_bytes(), |lens| {
        cw_slab.asked(0, pieces_body, 2, lens);
        cw_rec.asked(0, pieces_body, 2, lens);
    })
    .expect("sealed_lengths");
    let mut buf = vec![0u8; 4096];
    let mut slab_out = Fixed::new(&mut buf);
    c_slab
        .emit(
            2,
            0,
            pieces_body,
            (0, 0),
            &[dial_head.as_bytes(), b"{}"],
            &mut slab_out,
        )
        .expect("c3 slab");
    assert!(is_single_slab(slab_out.as_bytes()));
    let mut rec_out = RecordOnly(Reply::new());
    c_rec
        .emit(
            2,
            0,
            pieces_body,
            (0, 0),
            &[dial_head.as_bytes(), b"{}"],
            &mut rec_out,
        )
        .expect("c3 rec");
    let call_emit = HostCall::Emit {
        piece: pieces_body,
        stream: 0,
        head: dial_head.as_bytes(),
    };
    assert_eq!(
        decode_norm(slab_out.as_bytes(), call_emit, &mut cw_slab),
        decode_norm(rec_out.0.as_bytes(), call_emit, &mut cw_rec),
        "Crossing 3 (SealedPair + body) decoded event mismatch"
    );

    // 3b: Client busy dial (`T_STREAM_BUSY` slab vs legacy `STREAM_BUSY`).
    cw_slab.asked(0, pieces_end, 0, &[]);
    cw_rec.asked(0, pieces_end, 0, &[]);
    let mut buf = vec![0u8; 512];
    let mut slab_out = Fixed::new(&mut buf);
    c_slab
        .emit(
            3,
            0,
            pieces_end,
            (0, 0),
            &[dial_head.as_bytes()],
            &mut slab_out,
        )
        .expect("c3 busy slab");
    assert!(is_single_slab(slab_out.as_bytes()));
    let mut rec_out = RecordOnly(Reply::new());
    c_rec
        .emit(
            3,
            0,
            pieces_end,
            (0, 0),
            &[dial_head.as_bytes()],
            &mut rec_out,
        )
        .expect("c3 busy rec");
    let call_busy = HostCall::Emit {
        piece: pieces_end,
        stream: 0,
        head: dial_head.as_bytes(),
    };
    assert_eq!(
        decode_norm(slab_out.as_bytes(), call_busy, &mut cw_slab),
        decode_norm(rec_out.0.as_bytes(), call_busy, &mut cw_rec),
        "Crossing 3 (busy) decoded event mismatch"
    );

    // 4a: Client ingest 200 OK with Set-Cookie + body.
    let up_200 = b"HTTP/1.1 200 OK\r\n\
                   Set-Cookie: sid=up-diff; HttpOnly\r\n\
                   Content-Type: application/json\r\n\
                   Content-Length: 11\r\n\r\n\
                   {\"ok\":true}";
    let mut buf = vec![0u8; 4096];
    let mut slab_out = Fixed::new(&mut buf);
    assert!(c_slab.try_ingest_slab(4, up_200, &mut slab_out));
    assert!(is_single_slab(slab_out.as_bytes()));
    let mut rec_out = RecordOnly(Reply::new());
    crate::hub::put_taken(&mut rec_out, up_200.len()).expect("taken");
    c_rec.ingest(4, up_200, &mut rec_out).expect("c4a rec");
    let call_in = HostCall::Ingest {
        input: up_200.len() as u32,
    };
    assert_eq!(
        decode_norm(slab_out.as_bytes(), call_in, &mut cw_slab),
        decode_norm(rec_out.0.as_bytes(), call_in, &mut cw_rec),
        "Crossing 4 (200 with body) decoded event mismatch"
    );

    // 4b: Client ingest bodyless 204 No Content.
    let mut dial_get = Reply::new();
    dial_get.put_text(generic::H_METHOD, "GET").unwrap();
    dial_get.put_text(generic::H_PATH, "/ping").unwrap();
    dial_get.put_text(generic::H_AUTHORITY, "up.test").unwrap();
    dial_get.put_text(generic::H_SCHEME, "http").unwrap();
    cw_slab.asked(0, pieces_end, 0, &[]);
    cw_rec.asked(0, pieces_end, 0, &[]);
    let mut buf = vec![0u8; 4096];
    let mut slab_out = Fixed::new(&mut buf);
    c_slab
        .emit(
            5,
            0,
            pieces_end,
            (0, 0),
            &[dial_get.as_bytes()],
            &mut slab_out,
        )
        .expect("c3 get slab");
    let mut rec_out = RecordOnly(Reply::new());
    c_rec
        .emit(
            5,
            0,
            pieces_end,
            (0, 0),
            &[dial_get.as_bytes()],
            &mut rec_out,
        )
        .expect("c3 get rec");
    let call_get = HostCall::Emit {
        piece: pieces_end,
        stream: 0,
        head: dial_get.as_bytes(),
    };
    assert_eq!(
        decode_norm(slab_out.as_bytes(), call_get, &mut cw_slab),
        decode_norm(rec_out.0.as_bytes(), call_get, &mut cw_rec),
        "Crossing 3 (GET) decoded event mismatch"
    );

    let up_204 = b"HTTP/1.1 204 No Content\r\n\r\n";
    let mut buf = vec![0u8; 4096];
    let mut slab_out = Fixed::new(&mut buf);
    assert!(c_slab.try_ingest_slab(6, up_204, &mut slab_out));
    assert!(is_single_slab(slab_out.as_bytes()));
    let mut rec_out = RecordOnly(Reply::new());
    crate::hub::put_taken(&mut rec_out, up_204.len()).expect("taken");
    c_rec.ingest(6, up_204, &mut rec_out).expect("c4b rec");
    let call_in = HostCall::Ingest {
        input: up_204.len() as u32,
    };
    assert_eq!(
        decode_norm(slab_out.as_bytes(), call_in, &mut cw_slab),
        decode_norm(rec_out.0.as_bytes(), call_in, &mut cw_rec),
        "Crossing 4 (bodyless 204) decoded event mismatch"
    );

    // 4c: Forced Full rollback on Client ingest followed by clean record fallback + retry.
    cw_slab.asked(0, pieces_end, 0, &[]);
    cw_rec.asked(0, pieces_end, 0, &[]);
    let mut buf = vec![0u8; 4096];
    let mut slab_out = Fixed::new(&mut buf);
    c_slab
        .emit(
            7,
            0,
            pieces_end,
            (0, 0),
            &[dial_get.as_bytes()],
            &mut slab_out,
        )
        .expect("c3 rollback slab");
    let mut rec_out = RecordOnly(Reply::new());
    c_rec
        .emit(
            7,
            0,
            pieces_end,
            (0, 0),
            &[dial_get.as_bytes()],
            &mut rec_out,
        )
        .expect("c3 rollback rec");
    let _ = decode_norm(slab_out.as_bytes(), call_get, &mut cw_slab);
    let _ = decode_norm(rec_out.0.as_bytes(), call_get, &mut cw_rec);

    let mut tiny = [0u8; 24];
    let mut tiny_out = Fixed::new(&mut tiny);
    assert!(
        !c_slab.try_ingest_slab(8, up_200, &mut tiny_out),
        "Full slab write must roll back cleanly"
    );
    assert_eq!(tiny_out.len(), 0);
    // Clean retry on the same session with full room succeeds via slab and matches record path.
    let mut retry_buf = vec![0u8; 4096];
    let mut retry_out = Fixed::new(&mut retry_buf);
    assert!(c_slab.try_ingest_slab(8, up_200, &mut retry_out));
    assert!(is_single_slab(retry_out.as_bytes()));
    let mut rec_out = RecordOnly(Reply::new());
    crate::hub::put_taken(&mut rec_out, up_200.len()).expect("taken");
    c_rec.ingest(8, up_200, &mut rec_out).expect("c4c rec");
    let call_in = HostCall::Ingest {
        input: up_200.len() as u32,
    };
    assert_eq!(
        decode_norm(retry_out.as_bytes(), call_in, &mut cw_slab),
        decode_norm(rec_out.0.as_bytes(), call_in, &mut cw_rec),
        "Crossing 4 (retry after Full rollback) decoded event mismatch"
    );
}

#[test]
fn growing_a_buffer_wipes_the_one_it_replaces() {
    let secret = b"Bearer sk-replaced-buffer-canary";
    let mut old = secret.to_vec();
    let grown = copy_and_wipe(&mut old, 128);
    assert_eq!(grown, secret);
    assert!(grown.capacity() >= 128);
    assert!(old.len() >= secret.len());
    assert!(old.iter().all(|b| *b == 0), "the old buffer keeps {old:?}");
}
