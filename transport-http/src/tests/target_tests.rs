// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The request target encoder, held against the URL parser 1.5.5's client serialised every upstream path with
//! (ported from the old door tests, assertions unchanged).

use std::borrow::Cow;

use crate::target::{encode_target, encode_target_borrowed, REFUSED};

#[test]
fn the_encoder_borrows_only_its_literal_origin_form_fast_path() {
    for literal in ["/", "//double//slash", "/AZaz09-_~:x?q=one&z=two"] {
        let raw = literal.as_bytes();
        let Cow::Borrowed(encoded) = encode_target_borrowed(raw).unwrap() else {
            panic!("literal target did not borrow: {literal}");
        };
        assert!(std::ptr::eq(encoded, raw));
    }
    for (raw, expected) in [
        ("/a/%2e%2e/é?q=1 2#fragment", "/%C3%A9?q=1%202"),
        ("/already%20escaped", "/already%20escaped"),
        ("relative", "/relative"),
    ] {
        let Cow::Owned(encoded) = encode_target_borrowed(raw.as_bytes()).unwrap() else {
            panic!("target did not take the normalization path: {raw}");
        };
        assert_eq!(encoded, expected.as_bytes());
    }
}

/// The request target uses the same percent encoding as the 1.5.5 client.
#[test]
fn a_target_is_percent_encoded_as_1_5_5_wrote_it() {
    let enc = |t: &str| String::from_utf8(encode_target(t.as_bytes()).unwrap()).unwrap();
    assert_eq!(
        enc("/v1beta/items/my item:act"),
        "/v1beta/items/my%20item:act"
    );
    assert_eq!(enc("/v1/a%20b"), "/v1/a%20b");
    for bad in ["/a\rb", "/a\nb", "/a\0b"] {
        assert_eq!(
            encode_target(bad.as_bytes()).err(),
            Some(REFUSED),
            "{bad:?}"
        );
    }
}

/// Target encoding matches the URL parser used by the 1.5.5 client.
#[test]
fn the_target_encoder_matches_the_url_parser_1_5_5_used() {
    let table = [
        "/v1/echo/all",
        "/v1/items/my item:act",
        "/v1/a%20b",
        "/v1/a%zz",
        "/v1/x?alt=sse",
        "/v1/x?q=a b&c=\"d\"",
        "/v1/x?q='quoted'",
        "/v1/x?q=<tag>#frag",
        "/v1/x#frag",
        "/v1/\"quoted\"/path",
        "/v1/<angle>",
        "/v1/`tick`",
        "/v1/{brace}",
        "/v1/pipe|caret^",
        "/v1/ümlaut/日本",
        "/v1/./a/../b",
        "/v1/%2e/a/%2E%2e/b",
        "/v1/a/..",
        "/v1/a/.",
        "/..",
        "",
        "/",
        "//double//slash",
        "\\v1\\back",
        "v1/relative",
        " my item",
        "\u{1}leading",
        "\t/after-tab",
        "/v1/ta\tb",
        "/v1/del\u{7f}",
        "/v1/ctl\u{1}",
        "/v1/x?",
        "/v1/x??y",
        "/v1/x ",
        "/v1/x?q=a \u{1}",
    ];
    for t in table {
        let absolute = if t.starts_with('/') || t.starts_with('\\') {
            t.to_owned()
        } else {
            format!("/{t}")
        };
        let url = url::Url::parse(&format!("http://h{absolute}")).unwrap();
        let parsed = &url[url::Position::BeforePath..url::Position::AfterQuery];
        // url 2.5.9 (RUSTSEC-2026-0592 release) puts `^` in the path percent-encode set, as the URL
        // Standard now does; the url 1.5.5's client used (2.5.8 and earlier) wrote it as is. The target
        // keeps 1.5.5's bytes, so a caret in the path is compared in that form.
        let want = if t == "/v1/pipe|caret^" {
            parsed.replace("%5E", "^")
        } else {
            parsed.to_owned()
        };
        let got = encode_target(t.as_bytes()).unwrap();
        assert_eq!(String::from_utf8(got).unwrap(), want, "{t:?}");
    }
}
