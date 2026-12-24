// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests for head/trailer record encoding and decoding.

use busbar_plugin_sdk::records::{tag as generic, Records, Reply, U32Rec, U64Rec, Writer};

use crate::wire::{
    read_pairs, read_request_head, read_response_head, valid_request_host, write_pairs,
    write_request_head, write_response_head,
};

type Built = Result<Reply, busbar_plugin_sdk::records::Full>;

fn request_head(p: &http::request::Parts, tls: bool) -> Built {
    let mut w = Reply::new();
    write_request_head(&mut w, p, tls)?;
    Ok(w)
}

fn response_head(p: &http::response::Parts) -> Built {
    let mut w = Reply::new();
    write_response_head(&mut w, p)?;
    Ok(w)
}

fn pairs(t: &http::HeaderMap) -> Built {
    let mut w = Reply::new();
    write_pairs(&mut w, t)?;
    Ok(w)
}

fn parts(req: http::Request<()>) -> http::request::Parts {
    req.into_parts().0
}

#[test]
fn an_accepted_request_head_is_records() {
    let req = http::Request::builder()
        .method("POST")
        .uri("/xx/echo?stream=1")
        .header("host", "api.example:8443")
        .header("x-a", "1")
        .header("x-a", "2")
        .body(())
        .unwrap();
    let head = request_head(&parts(req), true).unwrap();
    let mut got = Vec::new();
    for rec in Records::new(head.as_bytes()) {
        let rec = rec.unwrap();
        got.push(match rec.tag {
            generic::PAIR => {
                let (n, v) = rec.pair().unwrap();
                format!("pair {n}={}", String::from_utf8_lossy(v))
            }
            t => format!("{t:#x} {}", rec.text().unwrap()),
        });
    }
    assert_eq!(
        got,
        [
            "0x20 POST",
            "0x21 /xx/echo?stream=1",
            "0x22 api.example:8443",
            "0x23 https",
            "pair x-a=1",
            "pair x-a=2",
        ]
    );
}

#[test]
fn a_cleartext_head_states_http() {
    let req = http::Request::builder().uri("/").body(()).unwrap();
    let head = request_head(&parts(req), false).unwrap();
    let scheme = Records::new(head.as_bytes())
        .map(Result::unwrap)
        .find(|r| r.tag == generic::H_SCHEME)
        .unwrap();
    assert_eq!(scheme.text().unwrap(), "http");
}

#[test]
fn a_response_head_is_status_then_pairs() {
    let resp = http::Response::builder()
        .status(429)
        .header("retry-after", "7")
        .body(())
        .unwrap();
    let head = response_head(&resp.into_parts().0).unwrap();
    let mut recs = Records::new(head.as_bytes()).map(Result::unwrap);
    let status = recs.next().unwrap();
    assert_eq!(status.tag, generic::H_STATUS);
    assert_eq!(status.pod::<U32Rec>().unwrap().value, 429);
    let pair = recs.next().unwrap();
    assert_eq!(pair.pair().unwrap(), ("retry-after", &b"7"[..]));
    assert!(recs.next().is_none());
}

#[test]
fn trailers_round_trip() {
    let mut t = http::HeaderMap::new();
    t.append("grpc-status", "0".parse().unwrap());
    t.append("x-t", "a".parse().unwrap());
    t.append("x-t", "b".parse().unwrap());
    let written = pairs(&t).unwrap();
    let back = read_pairs(written.as_bytes()).unwrap();
    assert_eq!(back, t);
}

#[test]
fn core_response_head_is_read() {
    let mut w = Reply::new();
    w.put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .unwrap();
    w.put_pair(generic::PAIR, "content-type", b"text/event-stream")
        .unwrap();
    w.put_pair(generic::PAIR, "set-cookie", b"a=1").unwrap();
    w.put_pair(generic::PAIR, "set-cookie", b"b=2").unwrap();
    let head = read_response_head(w.as_bytes()).unwrap();
    assert_eq!(head.status, 200);
    assert_eq!(head.headers.get_all("set-cookie").iter().count(), 2);
    assert_eq!(head.headers["content-type"], "text/event-stream");
}

#[test]
fn a_bad_response_head_is_refused() {
    let mut none = Reply::new();
    none.put_pair(generic::PAIR, "x", b"1").unwrap();
    assert!(read_response_head(none.as_bytes()).is_err());
    let mut name = Reply::new();
    name.put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .unwrap();
    name.put_pair(generic::PAIR, "bad name", b"1").unwrap();
    assert!(read_response_head(name.as_bytes()).is_err());
    let mut value = Reply::new();
    value
        .put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .unwrap();
    value.put_pair(generic::PAIR, "x", b"a\r\nb").unwrap();
    assert!(read_response_head(value.as_bytes()).is_err());
}

#[test]
fn core_request_head_is_read() {
    let mut w = Reply::new();
    w.put_text(generic::H_METHOD, "POST").unwrap();
    w.put_text(generic::H_PATH, "/x/submitted").unwrap();
    w.put_text(generic::H_AUTHORITY, "api.example").unwrap();
    w.put_text(generic::H_SCHEME, "HTTPS").unwrap();
    w.put_pair(generic::PAIR, "accept", b"*/*").unwrap();
    w.put_pod(generic::H_BUDGET_NS, &U64Rec { value: 9 })
        .unwrap();
    w.put_pod(generic::H_BODY_LEN, &U64Rec { value: 42 })
        .unwrap();
    let head = read_request_head(w.as_bytes(), false).unwrap();
    assert_eq!(head.method, http::Method::POST);
    assert_eq!(head.path, b"/x/submitted");
    assert_eq!(head.authority, Some("api.example"));
    assert_eq!(head.scheme, Some("HTTPS"));
    assert_eq!(head.body_len, Some(42));
    assert_eq!(head.headers["accept"], "*/*");
}

#[test]
fn a_dialled_head_needs_a_method_and_a_path() {
    let mut no_path = Reply::new();
    no_path.put_text(generic::H_METHOD, "GET").unwrap();
    assert!(read_request_head(no_path.as_bytes(), false).is_err());
    let mut no_method = Reply::new();
    no_method.put_text(generic::H_PATH, "/").unwrap();
    assert!(read_request_head(no_method.as_bytes(), false).is_err());
}

fn sealed_record(name: &[u8], len: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(name.len() as u32).to_le_bytes());
    body.extend_from_slice(&len.to_le_bytes());
    body.extend_from_slice(name);
    body
}

fn sealed_head(records: &[(u16, Vec<u8>)]) -> Reply {
    let mut w = Reply::new();
    w.put_text(generic::H_METHOD, "POST").expect("fits");
    w.put_text(generic::H_PATH, "/x/submitted").expect("fits");
    for (tag, body) in records {
        w.put(*tag, body).expect("fits");
    }
    w
}

#[test]
fn sealed_head_records_become_fillers_marked_sensitive_in_slot_order() {
    let head = sealed_head(&[
        (generic::H_SEALED_QUERY, sealed_record(b"key", 5)),
        (generic::H_SEALED_PAIR, sealed_record(b"x-api-key", 7)),
    ]);
    let read = read_request_head(head.as_bytes(), false).expect("a head");
    assert_eq!(read.sealed_queries, [(&b"key"[..], 5)]);
    let value = read.headers.get("x-api-key").expect("the sealed line");
    assert!(value.is_sensitive());
    assert_eq!(value.len(), 7);

    let mut target = b"/x/submitted".to_vec();
    let spans = crate::wire::seal_target(&mut target, read.sealed_queries.iter().copied());
    assert_eq!(target, b"/x/submitted?key=xxxxx");
    assert_eq!(spans, [(17, 5)]);
}

#[test]
fn a_sealed_order_the_wire_cannot_keep_is_refused() {
    let query_after_line = sealed_head(&[
        (generic::H_SEALED_PAIR, sealed_record(b"x-api-key", 7)),
        (generic::H_SEALED_QUERY, sealed_record(b"key", 5)),
    ]);
    assert!(read_request_head(query_after_line.as_bytes(), false).is_err());

    let mut repeated = Reply::new();
    repeated.put_text(generic::H_METHOD, "GET").expect("fits");
    repeated.put_text(generic::H_PATH, "/").expect("fits");
    repeated
        .put_pair(generic::PAIR, "authorization", b"plain")
        .expect("fits");
    repeated
        .put(generic::H_SEALED_PAIR, &sealed_record(b"authorization", 9))
        .expect("fits");
    assert!(read_request_head(repeated.as_bytes(), false).is_err());

    let zero = sealed_head(&[(generic::H_SEALED_PAIR, sealed_record(b"x-api-key", 0))]);
    assert!(read_request_head(zero.as_bytes(), false).is_err());
}

#[test]
fn a_sealed_query_name_with_injection_bytes_is_refused() {
    for bad in [
        &b""[..],
        &b"k\r\nX-Injected: 1"[..],
        &b"k\n"[..],
        &b"k\0"[..],
        &b"k HTTP/1.1"[..],
        &b"k#frag"[..],
        &b"k&other=1"[..],
        &b"k=val"[..],
        &b"k?q"[..],
    ] {
        let head = sealed_head(&[(generic::H_SEALED_QUERY, sealed_record(bad, 4))]);
        assert!(
            read_request_head(head.as_bytes(), false).is_err(),
            "expected refusal for sealed query name {:?}",
            bad
        );
    }
}

#[test]
fn a_plain_line_repeating_an_earlier_sealed_name_is_refused() {
    let mut head = sealed_head(&[(generic::H_SEALED_PAIR, sealed_record(b"authorization", 9))]);
    head.put_pair(generic::PAIR, "authorization", b"plain")
        .expect("fits");
    let refusal = read_request_head(head.as_bytes(), false)
        .err()
        .expect("a plain line repeating a sealed name is refused");
    assert_eq!(
        refusal.text(),
        "a plain line repeats a sealed header's name"
    );
}

#[test]
fn a_host_line_is_kept_aside_for_http2() {
    let mut w = Reply::new();
    w.put_text(generic::H_METHOD, "GET").expect("fits");
    w.put_text(generic::H_PATH, "/").expect("fits");
    w.put_pair(generic::PAIR, "host", b"peer.test")
        .expect("fits");
    w.put_pair(generic::PAIR, "accept", b"*/*").expect("fits");
    let read = read_request_head(w.as_bytes(), true).expect("a head");
    assert!(read.headers.get("host").is_none());
    assert_eq!(
        read.host.as_ref().map(http::HeaderValue::as_bytes),
        Some(&b"peer.test"[..])
    );
    let kept = read_request_head(w.as_bytes(), false).expect("a head");
    assert!(kept.headers.get("host").is_some() && kept.host.is_none());
}

// RFC 9112 §3.2
#[test]
fn http11_host_cardinality_requires_exactly_one_host() {
    let missing = http::Request::builder()
        .version(http::Version::HTTP_11)
        .uri("/")
        .body(())
        .unwrap();
    assert!(!valid_request_host(&parts(missing)));

    let single = http::Request::builder()
        .version(http::Version::HTTP_11)
        .uri("/")
        .header("host", "api.example")
        .body(())
        .unwrap();
    assert!(valid_request_host(&parts(single)));

    let duplicate = http::Request::builder()
        .version(http::Version::HTTP_11)
        .uri("/")
        .header("host", "a.example")
        .header("host", "b.example")
        .body(())
        .unwrap();
    assert!(!valid_request_host(&parts(duplicate)));

    let h10_no_host = http::Request::builder()
        .version(http::Version::HTTP_10)
        .uri("/")
        .body(())
        .unwrap();
    assert!(valid_request_host(&parts(h10_no_host)));

    let h2_no_host = http::Request::builder()
        .version(http::Version::HTTP_2)
        .uri("https://api.example/")
        .body(())
        .unwrap();
    assert!(valid_request_host(&parts(h2_no_host)));
}

// RFC 9112 section 3.2: only the missing-Host rule is limited to HTTP/1.1.
#[test]
fn http10_duplicate_host_is_invalid() {
    let duplicate = http::Request::builder()
        .version(http::Version::HTTP_10)
        .uri("/")
        .header("host", "a.example")
        .header("host", "b.example")
        .body(())
        .unwrap();
    assert!(!valid_request_host(&parts(duplicate)));
}

#[test]
fn a_host_value_outside_the_host_grammar_is_invalid() {
    let obs_text = http::Request::builder()
        .version(http::Version::HTTP_11)
        .uri("/")
        .header(
            "host",
            http::HeaderValue::from_bytes(b"caf\xe9").expect("a field value"),
        )
        .body(())
        .unwrap();
    assert!(!valid_request_host(&parts(obs_text)));
}

#[test]
fn a_sealed_header_length_over_the_limit_is_refused() {
    let record = sealed_record(b"x-api-key", (1 << 20) + 1);
    let head = sealed_head(&[(generic::H_SEALED_PAIR, record)]);
    assert!(read_request_head(head.as_bytes(), false).is_err());
}

#[test]
fn a_sealed_query_never_grows_the_target_past_its_limit() {
    let mut target = b"/x".to_vec();
    let _ = crate::wire::seal_target(&mut target, [(&b"key"[..], 1u32 << 20)].into_iter());
    assert!(
        target.len() <= 65_534,
        "the target grew to {} bytes",
        target.len()
    );
}

fn named_pairs(head: &Reply) -> Vec<(String, String)> {
    Records::new(head.as_bytes())
        .map(|rec| rec.expect("a record"))
        .filter(|rec| rec.tag == generic::PAIR)
        .map(|rec| {
            let (name, value) = rec.pair().expect("a pair");
            (name.to_owned(), String::from_utf8_lossy(value).into_owned())
        })
        .collect()
}

// RFC 9113 section 8.2.3
#[test]
fn split_http2_cookie_fields_leave_as_one_pair() {
    use busbar_plugin_sdk::typed::transport::Sink;

    let asked = |version| {
        parts(
            http::Request::builder()
                .version(version)
                .uri("https://h.test/")
                .header("cookie", "a=1")
                .header("x-a", "1")
                .header("cookie", "b=2")
                .header("cookie", "c=3")
                .body(())
                .unwrap(),
        )
    };
    let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    let h2 = asked(http::Version::HTTP_2);
    assert_eq!(
        named_pairs(&request_head(&h2, true).unwrap()),
        [pair("cookie", "a=1; b=2; c=3"), pair("x-a", "1")]
    );
    let h1 = asked(http::Version::HTTP_11);
    assert_eq!(
        named_pairs(&request_head(&h1, true).unwrap()),
        [
            pair("cookie", "a=1"),
            pair("cookie", "b=2"),
            pair("cookie", "c=3"),
            pair("x-a", "1"),
        ]
    );
    for p in [&h2, &h1] {
        let mut out = Reply::new();
        out.head_with(1, true, |n| write_request_head(n, p, true))
            .unwrap();
        assert_eq!(
            crate::wire::request_head_record_size(p, true),
            Some(out.as_bytes().len())
        );
    }
}

// Hyper removes these fields from the map after the slots are numbered, and a removal moves the last
// line into the gap.
#[test]
fn fields_http2_forbids_never_reach_the_map_that_orders_the_sealed_slots() {
    let mut w = Reply::new();
    w.put_text(generic::H_METHOD, "GET").expect("fits");
    w.put_text(generic::H_PATH, "/").expect("fits");
    for (name, value) in [
        ("keep-alive", "timeout=5"),
        ("Proxy-Connection", "keep-alive"),
        ("te", "gzip"),
        ("x-hop", "1"),
        ("connection", "close, X-Hop"),
    ] {
        w.put_pair(generic::PAIR, name, value.as_bytes())
            .expect("fits");
    }
    w.put(generic::H_SEALED_PAIR, &sealed_record(b"x-api-key", 7))
        .expect("fits");
    w.put(generic::H_SEALED_PAIR, &sealed_record(b"x-token", 9))
        .expect("fits");
    for (name, value) in [
        ("upgrade", "h2c"),
        ("transfer-encoding", "chunked"),
        ("te", "trailers"),
    ] {
        w.put_pair(generic::PAIR, name, value.as_bytes())
            .expect("fits");
    }
    let read = read_request_head(w.as_bytes(), true).expect("a head");
    let lines: Vec<(&str, usize)> = read
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.len()))
        .collect();
    assert_eq!(lines, [("x-api-key", 7), ("x-token", 9), ("te", 8)]);
    let kept = read_request_head(w.as_bytes(), false).expect("a head");
    assert_eq!(kept.headers.keys_len(), 9, "HTTP/1.1 carries them all");

    // Leaving a sealed line out would renumber the slots after it.
    for name in [&b"keep-alive"[..], b"te", b"x-token"] {
        let mut head = sealed_head(&[(generic::H_SEALED_PAIR, sealed_record(name, 4))]);
        head.put_pair(generic::PAIR, "connection", b"x-token")
            .expect("fits");
        assert!(read_request_head(head.as_bytes(), true).is_err());
        assert!(read_request_head(head.as_bytes(), false).is_ok());
    }
}

#[test]
fn the_sealed_header_limit_counts_every_sealed_value() {
    let one = sealed_record(b"x-api-key", 600_000);
    let two = sealed_record(b"x-token", 600_000);
    let alone = sealed_head(&[(generic::H_SEALED_PAIR, one.clone())]);
    assert!(read_request_head(alone.as_bytes(), false).is_ok());
    let both = sealed_head(&[(generic::H_SEALED_PAIR, one), (generic::H_SEALED_PAIR, two)]);
    assert!(read_request_head(both.as_bytes(), false).is_err());
}
