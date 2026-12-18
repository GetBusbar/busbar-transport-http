// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings document: its four keys, their defaults, what is refused, and the ALPN offer they choose.

use std::{collections::BTreeSet, time::Duration};

use busbar_plugin_sdk::fail::refused::R_CONFIG;

use crate::settings::{load, offer_for, Settings};

/// Empty bytes, blank bytes and `{}` are the defaults.
#[test]
fn empty_blank_and_empty_object_are_the_defaults() {
    for text in ["", "  \n", "{}"] {
        assert_eq!(
            load(text.as_bytes()).unwrap(),
            Settings::default(),
            "{text:?}"
        );
    }
    let d = Settings::default();
    assert!(!d.prior_knowledge && !d.http1_only);
    assert_eq!(d.request_timeout, Duration::from_secs(300));
    assert_eq!(d.body_max, 33_554_432);
}

/// Every key is read at its 1.5.5 path.
#[test]
fn every_key_is_read() {
    let s = load(
        br#"{"advanced.upstream_h2_prior_knowledge":true,"advanced.upstream_http1_only":true,
            "limits.upstream_request_timeout_secs":7,"limits.request_body_max_bytes":18446744073709551615}"#,
    )
    .unwrap();
    assert!(s.prior_knowledge && s.http1_only);
    assert_eq!(s.request_timeout, Duration::from_secs(7));
    assert_eq!(s.body_max, u64::MAX);
}

/// An unknown key, `null`, a wrong type and a zero count are refused (REFUSED R_CONFIG), as 1.5.5 refused them.
#[test]
fn bad_documents_are_refused() {
    for text in [
        "[]",
        "null",
        r#"{"surprise":1}"#,
        r#"{"advanced.upstream_http1_only":null}"#,
        r#"{"advanced.upstream_http1_only":"true"}"#,
        r#"{"advanced.upstream_h2_prior_knowledge":1}"#,
        r#"{"limits.upstream_request_timeout_secs":0}"#,
        r#"{"limits.request_body_max_bytes":0}"#,
        r#"{"limits.request_body_max_bytes":1.5}"#,
        r#"{"limits.request_body_max_bytes":-1}"#,
        r#"{"limits.request_body_max_bytes":"9"}"#,
        r#"{"limits.upstream_request_timeout_secs":null}"#,
    ] {
        let fail = load(text.as_bytes()).expect_err(text);
        assert_eq!(fail.code(), R_CONFIG, "{text}");
    }
}

/// A refusal names the key of a count or flag of the wrong type, calls an unknown key one, and never quotes
/// the document (an unknown key is the operator's text, as a value is).
#[test]
fn a_refusal_names_the_key_and_quotes_nothing() {
    for (text, says) in [
        (
            r#"{"advanced.upstream_http1_only":null}"#,
            "advanced.upstream_http1_only must be true or false",
        ),
        (
            r#"{"advanced.upstream_h2_prior_knowledge":1}"#,
            "advanced.upstream_h2_prior_knowledge must be true or false",
        ),
        (
            r#"{"limits.upstream_request_timeout_secs":null}"#,
            "limits.upstream_request_timeout_secs must be a count above 0",
        ),
        (
            r#"{"advanced.upstream_http1_only":true,"advanced.typo-9f3a":true}"#,
            "a key outside the accepted keys",
        ),
    ] {
        let fail = load(text.as_bytes()).expect_err(text);
        assert_eq!(fail.code(), R_CONFIG, "{text}");
        assert!(fail.text().contains(says), "{text}: {}", fail.text());
        assert!(
            !fail.text().contains("typo-9f3a"),
            "{text}: {}",
            fail.text()
        );
    }
}

/// The offer: both ids by default, h2 only on prior knowledge, http/1.1 only under `http1_only` (which wins).
#[test]
fn the_offer_follows_the_two_keys() {
    assert_eq!(offer_for(false, false), ["h2", "http/1.1"]);
    assert_eq!(offer_for(true, false), ["h2"]);
    assert_eq!(offer_for(false, true), ["http/1.1"]);
    assert_eq!(offer_for(true, true), ["http/1.1"]);
}

/// The schema file states exactly the keys the parser reads.
#[test]
fn the_schema_names_the_parsers_keys() {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../../settings.schema.json")).unwrap();
    let keys: BTreeSet<&str> = schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            "advanced.upstream_h2_prior_knowledge",
            "advanced.upstream_http1_only",
            "limits.request_body_max_bytes",
            "limits.upstream_request_timeout_secs",
        ])
    );
    assert_eq!(schema["additionalProperties"], false);
}

#[test]
fn deeply_nested_settings_are_refused() {
    let deep = format!("{{\"x\":{}{}}}", "[".repeat(129), "]".repeat(129));
    let fail = load(deep.as_bytes()).expect_err("deep nesting must be refused");
    assert_eq!(fail.code(), R_CONFIG);
    assert!(fail.text().contains("JSON nesting exceeds 128"));
}

#[test]
fn malformed_settings_do_not_leak_raw_input() {
    let sentinel = "secret-token-value-9f3a";
    let bad = format!(r#"{{"advanced.upstream_http1_only": "{sentinel}" broken}}"#);
    let fail = load(bad.as_bytes()).expect_err("malformed settings must be refused");
    assert_eq!(fail.code(), R_CONFIG);
    assert!(
        !fail.text().contains(sentinel),
        "raw parser error leaked input: {}",
        fail.text()
    );
}
