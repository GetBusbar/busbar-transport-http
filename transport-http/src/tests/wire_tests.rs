// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Heads between hyper's types and the kind's records: an accepted request's head records, a dial's response
//! head, trailer pairs, and core's heads read back.

use busbar_plugin_abi::records::{tag as generic, Records, Reply, U32Rec, U64Rec, Writer};

use crate::wire::{
    pairs, read_pairs, read_request_head, read_response_head, request_head, response_head,
};

fn parts(req: http::Request<()>) -> http::request::Parts {
    req.into_parts().0
}

/// An HTTP/1.1 request: method, target, authority from `host`, scheme from the conn's security, every other line
/// as a PAIR (`host` is the authority, not a line).
#[test]
fn an_accepted_request_head_is_records() {
    let req = http::Request::builder()
        .method("POST")
        .uri("/v1/chat?stream=1")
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
            "0x21 /v1/chat?stream=1",
            "0x22 api.example:8443",
            "0x23 https",
            "pair x-a=1",
            "pair x-a=2",
        ]
    );
}

/// A cleartext conn's HTTP/1.1 head states `http`.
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

/// A dial's response head: H_STATUS then the lines.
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

/// Trailers survive a round trip, repeats in order.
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

/// Core's response head is read: the status, and the plane's lines, repeats kept.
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

/// A response head with no status, a bad field name, or a bad value is refused (R_INVALID).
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

/// A dialled request head: method, path, authority, scheme, the lines, H_BODY_LEN; H_BUDGET_NS is core's.
#[test]
fn core_request_head_is_read() {
    let mut w = Reply::new();
    w.put_text(generic::H_METHOD, "POST").unwrap();
    w.put_text(generic::H_PATH, "/v1/messages").unwrap();
    w.put_text(generic::H_AUTHORITY, "api.example").unwrap();
    w.put_text(generic::H_SCHEME, "HTTPS").unwrap();
    w.put_pair(generic::PAIR, "accept", b"*/*").unwrap();
    w.put_pod(generic::H_BUDGET_NS, &U64Rec { value: 9 })
        .unwrap();
    w.put_pod(generic::H_BODY_LEN, &U64Rec { value: 42 })
        .unwrap();
    let head = read_request_head(w.as_bytes()).unwrap();
    assert_eq!(head.method, http::Method::POST);
    assert_eq!(head.path, b"/v1/messages");
    assert_eq!(head.authority.as_deref(), Some("api.example"));
    assert_eq!(head.scheme.as_deref(), Some("https"));
    assert_eq!(head.body_len, Some(42));
    assert_eq!(head.headers["accept"], "*/*");
}

/// A dialled head with no method or no path is refused.
#[test]
fn a_dialled_head_needs_a_method_and_a_path() {
    let mut no_path = Reply::new();
    no_path.put_text(generic::H_METHOD, "GET").unwrap();
    assert!(read_request_head(no_path.as_bytes()).is_err());
    let mut no_method = Reply::new();
    no_method.put_text(generic::H_PATH, "/").unwrap();
    assert!(read_request_head(no_method.as_bytes()).is_err());
}
