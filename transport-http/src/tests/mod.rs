// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The crate's own battery: the HTTP/1.1 message an `emit` accumulates (one parse and one chunked
//! decode per message, the smuggling pair refused), the request envelope `encode` renders, the
//! start-line check, and the `Retry-After` reading a response head carries.

use super::*;

impl crate::message::Whole {
    /// The body, where it lies: decoded, or the rest of the buffered bytes.
    fn body<'b>(&'b self, buffered: &'b [u8]) -> &'b [u8] {
        self.decoded
            .as_ref()
            .map(|body| body.as_slice())
            .unwrap_or(&buffered[self.head_end..])
    }
}

/// Both RFC 9110 forms, and nothing else. A value nobody can read is a value nobody asked for.
#[test]
fn retry_after_parses_both_normative_forms() {
    assert_eq!(crate::message::parse_retry_after("7", 1_000), Some(7));
    assert_eq!(
        crate::message::parse_retry_after("  120 ", 9_999),
        Some(120)
    );
    assert_eq!(crate::message::parse_retry_after("0", 0), Some(0));

    assert_eq!(
        crate::message::parse_retry_after("Sun, 06 Nov 1994 08:49:37 GMT", 784_111_777 - 30),
        Some(30)
    );

    assert_eq!(
        crate::message::parse_retry_after("Sun, 06 Nov 1994 08:49:37 GMT", 784_111_777 + 90),
        Some(0)
    );

    assert_eq!(crate::message::parse_retry_after("", 0), None);
    assert_eq!(crate::message::parse_retry_after("soon", 0), None);
    assert_eq!(crate::message::parse_retry_after("-5", 0), None);
    assert_eq!(crate::message::parse_retry_after("7.5", 0), None);

    assert_eq!(crate::message::parse_retry_after("+7", 0), None);
    // A delay-seconds that overflows u64 is no wait, not a saturated one.
    assert_eq!(
        crate::message::parse_retry_after("99999999999999999999999", 0),
        None
    );
    // Right length, wrong month.
    assert_eq!(
        crate::message::parse_retry_after("Sun, 06 Xxx 1994 08:49:37 GMT", 0),
        None
    );
}

/// RFC 9110 5.6.7: a recipient MUST accept all three HTTP-date forms, and a date with an
/// out-of-range field is no date at all (1.5.5 parsed with `httpdate` and read it the same way).
#[test]
fn retry_after_reads_every_http_date_form() {
    let now = 784_111_777 - 120;
    for form in [
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
    ] {
        assert_eq!(
            crate::message::parse_retry_after(form, now),
            Some(120),
            "{form}"
        );
    }
    assert_eq!(
        crate::message::parse_retry_after("Sun, 06 Nov 1994 99:99:99 GMT", now),
        None
    );
}

/// The egress header block is parsed once per message, not once per `write` call.  `write`
/// accumulates, and it asks "is this message whole yet?" on every chunk.
#[test]
fn the_egress_header_block_is_parsed_once_across_many_write_calls() {
    let mut buffered = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n".to_vec();
    let mut cache = EgressHead::default();

    for i in 0..100 {
        buffered.push(b'a');
        let done = complete_message(&buffered, &mut cache, usize::MAX, usize::MAX).unwrap();
        assert_eq!(
            done.is_some(),
            i == 99,
            "the exchange runs at the declared length and not one call before it"
        );
    }
    assert_eq!(
        cache.parses, 1,
        "one header block, one parse, however many calls the body arrived in"
    );

    assert!(
        cache.head.is_none(),
        "a completed message leaves no stale head"
    );
}

/// The egress chunked body is decoded once, not once per `write` call.  The sibling of the
/// header-parse cell above, and the same standard: `write` accumulates and asks "is this message
/// whole yet?" on every chunk, and answering that with a FRESH decoder re-decoded every byte
/// received so far — quadratic in the body, with a full re-allocation of the decoded chunks each
/// time.
#[test]
fn the_egress_chunked_body_is_decoded_once_across_many_write_calls() {
    let mut buffered = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    let mut cache = EgressHead::default();
    assert!(
        complete_message(&buffered, &mut cache, usize::MAX, usize::MAX)
            .unwrap()
            .is_none()
    );

    const CALLS: usize = 200;
    const PIECE: &[u8] = b"10\r\naaaaaaaaaaaaaaaa\r\n";
    let mut wire_bytes = 0_usize;
    for _ in 0..CALLS {
        buffered.extend_from_slice(PIECE);
        wire_bytes += PIECE.len();
        assert!(
            complete_message(&buffered, &mut cache, usize::MAX, usize::MAX)
                .unwrap()
                .is_none(),
            "no terminal chunk yet, so the message is not whole"
        );
    }
    buffered.extend_from_slice(b"0\r\n\r\n");
    wire_bytes += 5;
    let done = complete_message(&buffered, &mut cache, usize::MAX, usize::MAX)
        .unwrap()
        .expect("the terminal chunk completes the message");
    assert_eq!(
        done.body(&buffered).len(),
        CALLS * 16,
        "the body is decoded byte-exact"
    );

    let fed = cache.feeds;
    assert!(
        fed <= 2 * wire_bytes,
        "a {wire_bytes}-byte chunked body arriving in {CALLS} calls cost {fed} bytes of decoding; \
         one decoder across the calls makes that O(n), a fresh one per call makes it O(n^2)"
    );

    assert!(
        cache.head.is_none() && cache.decoder.is_none(),
        "a completed message leaves no stale decoder"
    );
}

/// The egress mirror of
/// `a_message_with_both_a_transfer_encoding_and_a_content_length_is_refused`, the ingress
/// reader's own refusal.
#[test]
fn egress_refuses_a_chunked_body_declared_with_a_content_length() {
    let smuggled = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    let mut cache = EgressHead::default();
    assert_eq!(
        complete_message(smuggled, &mut cache, usize::MAX, usize::MAX).unwrap_err(),
        "transfer-encoding with content-length",
        "a chunked body naming a Content-Length beside it is the smuggling shape, refused rather \
         than silently disambiguated and forwarded"
    );

    let clean =
        b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    let mut clean_cache = EgressHead::default();
    let done = complete_message(clean, &mut clean_cache, usize::MAX, usize::MAX)
        .unwrap()
        .expect(
            "a normal chunked body with no Content-Length still completes — this refuses the \
                 smuggling PAIR, not chunked encoding on its own",
        );
    assert_eq!(
        done.body(clean),
        b"abc",
        "the clean chunked body still decodes byte-exact"
    );
}

/// Every request line names its version. Without the check any two words followed by a space
/// parse as a request, so a blob that is not HTTP at all is read as one and its first two words
/// become a method and a path this transport goes on to act on.
#[test]
fn a_start_line_with_no_http_version_is_not_a_message() {
    assert!(
        raw::Head::parse(b"GET /\r\nHost: x\r\n\r\n").is_err(),
        "a request line with no version token is not a request line"
    );
    assert!(
        raw::Head::parse(b"NOT A REQUEST\r\nHost: x\r\n\r\n").is_err(),
        "an arbitrary first line is not a request line"
    );
    assert!(
        raw::Head::parse(b"GET / HTTP/2\r\nHost: x\r\n\r\n").is_err(),
        "a version this reader does not frame is refused, not read with 1.x's rules"
    );
    assert!(
        raw::Head::parse(b"HTTP/2 200 OK\r\n\r\n").is_err(),
        "and the same on the status side"
    );
    assert!(raw::Head::parse(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").is_ok());
    assert!(raw::Head::parse(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n").is_ok());
}

/// The envelope's bytes are an HTTP message, because that is what this wire is.  The egress unit
/// used to write a neutral layout — every field as `name: value`, a blank line, the body — and
/// hand it to `write` as if it were a request.
#[test]
fn the_envelope_encodes_as_an_http_message() {
    let bytes = crate::transport::render_envelope(
        &[
            ("method", b"POST".as_slice()),
            ("path", b"/v1/messages".as_slice()),
            ("authorization", b"Token substituted".as_slice()),
            ("content-length", b"13".as_slice()),
        ],
        b"{\"model\":\"m\"}",
    )
    .unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();

    assert!(
        text.starts_with("POST /v1/messages HTTP/1.1\r\n"),
        "the method and the path are the request line, not headers: {text:?}"
    );
    assert!(text.contains("authorization: Token substituted\r\n"));
    assert!(
        text.contains("content-length: 13\r\n"),
        "the length the head states, rendered where it was stated"
    );
    assert!(text.ends_with("\r\n\r\n{\"model\":\"m\"}"));

    let mut cache = EgressHead::default();
    let whole = complete_message(&bytes, &mut cache, usize::MAX, usize::MAX)
        .unwrap()
        .expect("a message it can read");
    let parsed = raw::Head::parse(&bytes[..whole.head_end]).expect("a head it can read");
    assert_eq!((parsed.method, parsed.path), ("POST", Some("/v1/messages")));
    assert_eq!(whole.body(&bytes), b"{\"model\":\"m\"}");
}

/// An envelope naming NO path is not one that named `/`: it renders an empty target word and
/// reads back as no target at all, while a stated `/` reads back as `/` (the framing decides
/// where each goes, `crate::message::request_target`).
#[test]
fn no_target_named_and_a_stated_root_stay_distinct() {
    let unnamed = crate::transport::render_envelope(&[("method", b"GET".as_slice())], b"").unwrap();
    assert!(unnamed.starts_with(b"GET  HTTP/1.1\r\n"), "{unnamed:?}");
    let head = raw::Head::parse(&unnamed).expect("readable");
    assert_eq!((head.method, head.path), ("GET", None));
    let root = crate::transport::render_envelope(
        &[("method", b"GET".as_slice()), ("path", b"/".as_slice())],
        b"",
    )
    .unwrap();
    let head = raw::Head::parse(&root).expect("readable");
    assert_eq!((head.method, head.path), ("GET", Some("/")));
}

/// A CR or an LF in a field is not data on this wire: it ENDS the line. A caller that can put one
/// in a value chooses where this transport's header block ends and what stands after it — a
/// second header, a body boundary, a whole second request.
#[test]
fn a_field_cannot_smuggle_a_line_ending_into_the_header_block() {
    let poisoned: &[(&str, &[u8])] = &[
        ("x-note", b"ok\r\nauthorization: token stolen".as_slice()),
        ("x-note", b"ok\nauthorization: token stolen".as_slice()),
        ("x-note", b"ok\rmore".as_slice()),
        ("x-note", b"ok\0more".as_slice()),
        ("bad\r\nname", b"ok".as_slice()),
        ("method", b"GET / HTTP/1.1\r\nHost: elsewhere".as_slice()),
        ("path", b"/a\rb".as_slice()),
        ("path", b"/a\0b".as_slice()),
        ("path", b"/a\nb".as_slice()),
    ];
    for field in poisoned {
        let err = crate::transport::render_envelope(std::slice::from_ref(field), b"")
            .expect_err("a field carrying a line ending is not encodable");
        assert_eq!(
            err,
            busbar_contract::transport::wire::Encode::Unrepresentable,
            "field {:?} was written through",
            field.0
        );
    }

    crate::transport::render_envelope(
        &[
            ("x-note", b"ok".as_slice()),
            ("content-length", b"4".as_slice()),
        ],
        b"body",
    )
    .expect("a clean field still encodes");
}

/// A field name is an RFC 9110 token. A `:` in one is re-read as a different field when the door
/// re-parses its own rendered message (`authorization:x` + `v` becomes `authorization` = `x: v`),
/// which slips past the kernel's same-name auth replacement: refused, nothing rendered.
#[test]
fn a_field_name_that_is_not_a_token_is_refused() {
    for name in [
        "authorization:x",
        "a b",
        "",
        "x\u{e9}",
        "a(b",
        "a/b",
        "a\"b",
        "a\tb",
    ] {
        let err = crate::transport::render_envelope(&[(name, b"v".as_slice())], b"")
            .expect_err("a non-token field name is not encodable");
        assert_eq!(
            err,
            busbar_contract::transport::wire::Encode::Unrepresentable,
            "name {name:?} was written through"
        );
    }
    let ok = crate::transport::render_envelope(
        &[
            ("authorization", b"Bearer a".as_slice()),
            ("x-a.b_c~1!#$%&'*+^`|", b"v".as_slice()),
        ],
        b"",
    )
    .expect("token names still encode");
    let text = String::from_utf8(ok).unwrap();
    assert_eq!(text.matches("authorization").count(), 1);
}

/// `encode` refuses a method that is not an RFC 9110 token, and a target carrying a space, as
/// `Unrepresentable`, never answering READY with a request line its own `emit` then refuses.
#[test]
fn encode_refuses_a_request_line_its_emit_could_not_read() {
    let refused = |method: &[u8], path: &[u8]| {
        crate::transport::render_envelope(&[("method", method), ("path", path)], b"").is_err()
    };
    assert!(refused(b"GE T", b"/x"), "a space in the method");
    assert!(refused(b"G(T", b"/x"), "a separator in the method");
    assert!(refused(b"", b"/x"), "an empty method");
    assert!(refused(b"GET", b"/a b"), "a space in the target");
    assert!(
        !refused(b"GET", b"/x"),
        "a token method and a clean target render"
    );
    assert!(!refused(b"M-SEARCH", b"/x"), "any token method renders");
}

/// A chunked request body is held to the configured body cap.
#[test]
fn a_chunked_request_body_is_held_to_the_body_cap() {
    let whole =
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
    let mut cache = EgressHead::default();
    let done = complete_message(whole, &mut cache, 5, usize::MAX)
        .unwrap()
        .expect("a body at the cap is whole");
    assert_eq!(done.body(whole), b"abcde");
    let mut cache = EgressHead::default();
    assert_eq!(
        complete_message(whole, &mut cache, 4, usize::MAX).unwrap_err(),
        "decoded chunked body over the body cap",
        "one byte over the cap"
    );
    let open = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n";
    let mut cache = EgressHead::default();
    assert_eq!(
        complete_message(open, &mut cache, 4, usize::MAX).unwrap_err(),
        "decoded chunked body over the body cap",
        "refused once the decoded bytes pass the cap, before the terminal chunk"
    );
}

/// Bytes emitted past the end of a request message are refused.
#[test]
fn bytes_past_the_end_of_a_request_message_are_refused() {
    let past_length = b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabcX";
    let mut cache = EgressHead::default();
    assert_eq!(
        complete_message(past_length, &mut cache, usize::MAX, usize::MAX).unwrap_err(),
        "bytes past the end of the message",
        "a byte past the declared length"
    );
    let past_chunks =
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nX";
    let mut cache = EgressHead::default();
    assert_eq!(
        complete_message(past_chunks, &mut cache, usize::MAX, usize::MAX).unwrap_err(),
        "bytes past the end of the message",
        "a byte past the terminal chunk"
    );
    let past_head = b"GET / HTTP/1.1\r\nHost: x\r\n\r\nX";
    let mut cache = EgressHead::default();
    assert_eq!(
        complete_message(past_head, &mut cache, usize::MAX, usize::MAX).unwrap_err(),
        "bytes past the end of the message",
        "a byte after a message that declares no body"
    );
    let exact = b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc";
    let mut cache = EgressHead::default();
    assert!(complete_message(exact, &mut cache, usize::MAX, usize::MAX)
        .unwrap()
        .is_some());
}

/// Egress header searches resume where the preceding emit stopped.
#[test]
fn the_egress_header_search_resumes_where_it_stopped() {
    let mut head = b"POST / HTTP/1.1\r\nHost: x\r\nX-Long: ".to_vec();
    head.extend(std::iter::repeat_n(b'a', 4096));
    head.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
    let mut cache = EgressHead::default();
    let mut buffered = Vec::new();
    for (i, b) in head.iter().enumerate() {
        buffered.push(*b);
        let done = complete_message(&buffered, &mut cache, usize::MAX, usize::MAX).unwrap();
        assert_eq!(done.is_some(), i == head.len() - 1);
    }
    let scanned = cache.scanned;
    assert!(
        scanned <= 4 * head.len(),
        "a {}-byte head arriving a byte per call cost {scanned} bytes of searching",
        head.len()
    );
}

/// `find_header_end_from` honours `start`: a terminator wholly before it is not found again, so a
/// search that ignored `start` (rescanning from 0) cannot pass.
#[test]
fn the_header_end_search_honours_its_start() {
    use crate::message::find_header_end_from;
    assert_eq!(find_header_end_from(b"\r\n\r\nab", 0), Some(4));
    assert_eq!(find_header_end_from(b"\r\n\r\nab", 4), None);
}

/// A `Content-Length` that does not name exactly one valid length is unrecoverable framing: a
/// list whose members disagree, two lines that disagree, a sign, non-digits.
#[test]
fn a_content_length_that_names_no_single_length_is_refused() {
    for head in [
        "Content-Length: 3, 4\r\n",
        "Content-Length: 3\r\nContent-Length: 4\r\n",
        "Content-Length: +5\r\n",
        "Content-Length: abc\r\n",
        "Content-Length: 99999999999999999999999\r\n",
    ] {
        for body in ["", "abc"] {
            let msg = format!("POST / HTTP/1.1\r\n{head}\r\n{body}");
            let mut cache = EgressHead::default();
            assert!(
                complete_message(msg.as_bytes(), &mut cache, 1024, usize::MAX).is_err(),
                "{head:?} with body {body:?}"
            );
        }
    }
}

/// A well-formed `Content-Length` above the body cap is refused (`declared body over the body
/// cap`) whether or not its bytes have arrived; at the cap it is accepted.
#[test]
fn a_declared_length_over_the_body_cap_is_refused() {
    let head = b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n";
    let whole = [&head[..], b"hello"].concat();
    for msg in [&head[..], &whole[..]] {
        let mut cache = EgressHead::default();
        assert_eq!(
            complete_message(msg, &mut cache, 4, usize::MAX).unwrap_err(),
            "declared body over the body cap",
            "{} bytes buffered",
            msg.len()
        );
    }
    let mut cache = EgressHead::default();
    assert!(complete_message(head, &mut cache, 5, usize::MAX)
        .unwrap()
        .is_none());
    let mut cache = EgressHead::default();
    assert!(complete_message(&whole, &mut cache, 5, usize::MAX)
        .unwrap()
        .is_some());
}

/// A `Transfer-Encoding` that is not (only) `chunked` is a coding this transport cannot frame;
/// the message is refused rather than read by its `Content-Length`.
#[test]
fn a_transfer_encoding_other_than_chunked_is_refused() {
    for te in ["gzip", "chunked, gzip", "gzip, chunked"] {
        let msg = format!("POST / HTTP/1.1\r\ntransfer-encoding: {te}\r\n\r\n");
        let mut cache = EgressHead::default();
        assert!(
            complete_message(msg.as_bytes(), &mut cache, 1024, usize::MAX).is_err(),
            "{te:?}"
        );
    }
}

/// Encoding refuses the same invalid messages as emit.
#[test]
fn encode_refuses_what_emit_would_refuse() {
    let refused = |fields: &[(&str, &[u8])], body: &[u8], what: &str| {
        assert_eq!(
            crate::transport::render_envelope(fields, body).err(),
            Some(busbar_contract::transport::wire::Encode::Unrepresentable),
            "{what}"
        );
    };
    refused(
        &[("content-length", b"5"), ("content-length", b"6")],
        b"hello",
        "two lengths that disagree",
    );
    refused(&[("content-length", b"+5")], b"hello", "a signed length");
    refused(
        &[("transfer-encoding", b"gzip")],
        b"",
        "a coding this framing does not read",
    );
    refused(
        &[("transfer-encoding", b"chunked"), ("content-length", b"0")],
        b"",
        "a coding beside a length",
    );
    refused(&[("x-note", b"a\x01b")], b"", "a control byte in a value");
    refused(&[("x-note", b"a\x7fb")], b"", "DEL in a value");

    for (fields, body) in [
        (&[("content-length", &b"5"[..])][..], &b"hello"[..]),
        (
            &[("content-length", b"5"), ("content-length", b"5")],
            b"hello",
        ),
        (&[("x-note", b"tab\there obs-\xe9")], b""),
        (&[], b""),
    ] {
        crate::transport::render_envelope(fields, body).expect("still encodes");
    }
}

/// The `linked` entry's `SESSION` is what every claim row the door states says (sibling alignment
/// D14): the root folds one, the host reads the other.
#[test]
fn linked_session_is_every_claim_rows_session() {
    let session = crate::linked::SESSION;
    assert!(!session);
    assert!(crate::door::CLAIMS
        .iter()
        .all(|c| (c.session != 0) == crate::linked::SESSION));
}

#[test]
fn chunk_decoding_wipes_owned_lines_and_each_body_allocation_on_abandonment_or_completion() {
    // What the case plants, one scan each: the size line's secret, the trailer's, and a run of the
    // body (every block freed holding none of them was wiped).
    const PLANTED: [&[u8]; 3] = [b"chunk-line-secret", b"trailer-secret", &[b'x'; 1024]];
    for complete in [false, true] {
        for canary in PLANTED {
            crate::wipe_probe::Probe::run(canary, || {
                let mut decoder = crate::raw::ChunkedDecoder::default();
                let line = b"4000;credential=chunk-line-secret";
                decoder.feed(line).unwrap();
                decoder.feed(b"\r\n").unwrap();
                for _ in 0..16 {
                    decoder.feed(&[b'x'; 1024]).unwrap();
                }
                assert_eq!(decoder.body_len(), 16 * 1024);
                if complete {
                    decoder
                        .feed(b"\r\n0\r\nx-secret: trailer-secret\r\n\r\n")
                        .unwrap();
                    assert!(decoder.is_done());
                    let body = decoder.take();
                    assert_eq!(body.as_slice(), &[b'x'; 16 * 1024]);
                    drop(body);
                } else {
                    drop(decoder);
                }
            })
            .assert_wiped(&["chunk decoded", "chunk line"]);
        }
    }
}

/// RED (codeaudit r1-prod0-6): `encode` pushes the encoded target as `path` AHEAD of the raw
/// envelope `path` field, and `render_head` judged every pair's value as a header value, the
/// request-line pairs it never writes as fields included: a path holding a control byte (which
/// `encode_target` percent-encodes, never refuses) failed the whole encode.
#[test]
fn an_envelope_path_with_a_control_byte_encodes_percent_encoded() {
    let head = crate::transport::render_head(
        || {
            [
                ("method", b"GET".as_slice()),
                ("path", b"/v1/models/a%01b".as_slice()),
                ("method", b"GET".as_slice()),
                ("path", b"/v1/models/a\x01b".as_slice()),
            ]
            .into_iter()
        },
        0,
    )
    .expect("the encoded target is the request line");
    assert!(
        head.starts_with(b"GET /v1/models/a%01b HTTP/1.1\r\n"),
        "{:?}",
        String::from_utf8_lossy(&head)
    );
}

/// The header-map reader: a present readable value is its wait; an absent header, a value that is
/// not text and one that overflows are no wait at all.
#[test]
fn retry_after_secs_reads_the_header_map() {
    use http::{header::RETRY_AFTER, HeaderMap, HeaderValue};
    let mut h = HeaderMap::new();
    assert_eq!(crate::message::retry_after_secs(&h, 0), None);
    h.insert(
        RETRY_AFTER,
        HeaderValue::from_bytes(b"\xff").expect("opaque"),
    );
    assert_eq!(crate::message::retry_after_secs(&h, 0), None);
    h.insert(RETRY_AFTER, HeaderValue::from_static("7"));
    assert_eq!(crate::message::retry_after_secs(&h, 0), Some(7));
}

/// The in-place field-value judge `render_head` uses answers exactly as `http::HeaderValue`'s own
/// constructor does, for every byte, alone and inside a value.
#[test]
fn the_in_place_field_value_judge_is_http_s_own() {
    for b in 0..=u8::MAX {
        for value in [vec![b], vec![b'a', b, b'z']] {
            assert_eq!(
                crate::transport::is_field_value(&value),
                http::HeaderValue::from_bytes(&value).is_ok(),
                "byte {b:#04x}"
            );
        }
    }
    assert!(crate::transport::is_field_value(b""));
}

/// A head viewed again from where its parts lie is the head that was parsed: its words, its fields and its
/// framing, with and without a stated target.
#[test]
fn a_head_viewed_again_is_the_head_that_was_parsed() {
    for bytes in [
        &b"POST /v1/x?q=1 HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nab"[..],
        b"GET  HTTP/1.0\r\nA: b\r\n\r\n",
        b"PUT / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
    ] {
        let parsed = raw::Head::parse(bytes).expect("readable");
        let back = raw::HeadAt::parse(bytes).expect("readable").view(bytes);
        assert_eq!((back.method, back.path), (parsed.method, parsed.path));
        assert_eq!(
            back.fields().collect::<Vec<_>>(),
            parsed.fields().collect::<Vec<_>>()
        );
        assert_eq!(back.framing(), parsed.framing());
    }
}

/// Both framing fields are read in one walk, with every refusal the two-walk reading made, in
/// the same order.
#[test]
fn the_one_walk_framing_reading_keeps_every_refusal() {
    let framing = |h: &str| raw::Head::parse(h.as_bytes()).and_then(|h| h.framing());
    let cases: &[(&str, Result<raw::BodyFraming, &str>)] = &[
        (
            "GET / HTTP/1.1\r\nA: b\r\n\r\n",
            Ok(raw::BodyFraming::Length(0)),
        ),
        (
            "GET / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n",
            Ok(raw::BodyFraming::Length(4)),
        ),
        (
            "GET / HTTP/1.1\r\nContent-Length: 4, 4\r\n\r\n",
            Ok(raw::BodyFraming::Length(4)),
        ),
        (
            "GET / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n",
            Err("invalid content-length"),
        ),
        (
            "GET / HTTP/1.1\r\nContent-Length:\r\n\r\n",
            Err("invalid content-length"),
        ),
        (
            "GET / HTTP/1.1\r\nContent-Length: +4\r\n\r\n",
            Err("invalid content-length"),
        ),
        (
            "GET / HTTP/1.1\r\ntransfer-encoding: Chunked\r\n\r\n",
            Ok(raw::BodyFraming::Chunked),
        ),
        (
            "GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n",
            Err("unsupported transfer coding"),
        ),
        (
            "GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n",
            Err("transfer-encoding with content-length"),
        ),
        (
            "GET / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: gzip\r\n\r\n",
            Err("unsupported transfer coding"),
        ),
        (
            "GET / HTTP/1.0\r\nTransfer-Encoding: gzip\r\nContent-Length: 1\r\n\r\n",
            Err("transfer-encoding on HTTP/1.0"),
        ),
    ];
    for (head, want) in cases {
        assert_eq!(framing(head), *want, "{head:?}");
    }
}
