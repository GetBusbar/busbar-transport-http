// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The instance settings (D_SCHEMA is `settings.schema.json`): four keys at their 1.5.5 paths. Empty or blank
//! bytes mean `{}`; an unknown key, `null` and a wrong type are refused (REFUSED R_CONFIG). The text names the
//! key of a count or flag of the wrong type, calls an unknown key one, lists the accepted keys, and never
//! quotes the document.
//!
//! This plugin has no data and no older settings shape: no 1.5.5 config can hold a `transport` instance (IF
//! §8.7), so `open`'s migration (IF §7.2, round 31) is one marker read that always says "current": a key this
//! parser does not know is an unknown setting, never a newer one to convert.

use std::time::Duration;

use busbar_plugin_sdk::fail::{refused::R_CONFIG, Fail};
use serde::Deserialize;
use sonic_rs::error::Category;
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

/// `advanced.upstream_h2_prior_knowledge`.
const H2_PRIOR_KNOWLEDGE: &str = "advanced.upstream_h2_prior_knowledge";
/// `advanced.upstream_http1_only`.
const HTTP1_ONLY: &str = "advanced.upstream_http1_only";
/// `limits.upstream_request_timeout_secs`.
const REQUEST_TIMEOUT_SECS: &str = "limits.upstream_request_timeout_secs";
/// `limits.request_body_max_bytes`.
const BODY_MAX_BYTES: &str = "limits.request_body_max_bytes";

/// The default ceiling on one exchange (seconds).
const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 300;
/// The default largest request body carried (bytes).
const DEFAULT_BODY_MAX: u64 = 32 * 1024 * 1024;

/// The document in the one shape this plugin accepts. A key that is present but of the wrong type (`null`
/// included) is refused; absent is `None`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bag {
    #[serde(
        default,
        rename = "advanced.upstream_h2_prior_knowledge",
        deserialize_with = "present"
    )]
    prior_knowledge: Option<bool>,
    #[serde(
        default,
        rename = "advanced.upstream_http1_only",
        deserialize_with = "present"
    )]
    http1_only: Option<bool>,
    #[serde(
        default,
        rename = "limits.upstream_request_timeout_secs",
        deserialize_with = "present"
    )]
    request_timeout: Option<Value>,
    #[serde(
        default,
        rename = "limits.request_body_max_bytes",
        deserialize_with = "present"
    )]
    body_max: Option<Value>,
}

/// `Some` for any value the field's type accepts, so that `null` is the type's refusal and not "absent".
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// The settings in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Cleartext HTTP/2 by prior knowledge on a dial that negotiated no ALPN.
    pub prior_knowledge: bool,
    /// Pin dials to HTTP/1.1.
    pub http1_only: bool,
    /// The ceiling on one dialled exchange, from the request's head to the response body's end.
    pub request_timeout: Duration,
    /// The largest request body a dialled exchange carries.
    pub body_max: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            prior_knowledge: false,
            http1_only: false,
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
            body_max: DEFAULT_BODY_MAX,
        }
    }
}

fn refuse(text: String) -> Fail {
    Fail::refused_because(R_CONFIG, text)
}

/// A count above zero, as an unsigned integer token.
fn count(key: &str, raw: Option<Value>, default: u64) -> Result<u64, Fail> {
    match raw {
        None => Ok(default),
        Some(raw) => raw
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or_else(|| refuse(format!("settings: {key} must be a count above 0"))),
    }
}

/// Maximum JSON container nesting depth accepted in settings documents (matches `busbar_plugin_sdk::json::MAX_JSON_DEPTH`).
const MAX_JSON_DEPTH: usize = 128;

/// Returns `true` when `bytes` nests `{` or `[` deeper than `max` outside quoted strings.
fn exceeds_max_depth(bytes: &[u8], max: usize) -> bool {
    let mut depth: usize = 0;
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'"' => {
                i += 1;
                while let Some(&c) = bytes.get(i) {
                    if c == b'"' {
                        i += 1;
                        break;
                    }
                    if c == b'\\' {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            b'{' | b'[' => {
                depth += 1;
                if depth > max {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    false
}

/// Input-free reason for a `sonic_rs` failure so raw parser excerpts never leak settings text.
fn json_error_reason(e: &sonic_rs::Error) -> &'static str {
    match e.classify() {
        Category::Io => "io error while deserializing JSON",
        Category::Eof => "EOF while parsing JSON",
        Category::NotFound => "JSON member not found",
        Category::TypeUnmatched => "JSON value does not match the expected settings schema",
        Category::Syntax => "invalid JSON syntax",
        _ => "invalid JSON settings",
    }
}

/// Why a well-formed object is refused, named by key and never quoting the document: a flag that is not
/// `true` or `false` (`null` included), or a key outside the four. `None`: the parser's category says it.
fn culprit(bytes: &[u8]) -> Option<String> {
    let doc: Value = sonic_rs::from_slice(bytes).ok()?;
    doc.as_object()?.iter().find_map(|(key, value)| match key {
        H2_PRIOR_KNOWLEDGE | HTTP1_ONLY if !value.is_boolean() => {
            Some(format!("{key} must be true or false"))
        }
        H2_PRIOR_KNOWLEDGE | HTTP1_ONLY | REQUEST_TIMEOUT_SECS | BODY_MAX_BYTES => None,
        _ => Some("a key outside the accepted keys".to_owned()),
    })
}

/// Reads `bytes` (empty or blank = `{}`) and validates it.
///
/// # Errors
///
/// REFUSED R_CONFIG naming the first thing wrong.
pub fn load(bytes: &[u8]) -> Result<Settings, Fail> {
    let bytes: &[u8] = if bytes.iter().all(u8::is_ascii_whitespace) {
        b"{}"
    } else {
        bytes
    };
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(refuse(
            "settings: the document must be an object".to_owned(),
        ));
    }
    if exceeds_max_depth(bytes, MAX_JSON_DEPTH) {
        return Err(refuse(format!(
            "settings: JSON nesting exceeds {MAX_JSON_DEPTH} (keys: {H2_PRIOR_KNOWLEDGE}, {HTTP1_ONLY}, {REQUEST_TIMEOUT_SECS}, {BODY_MAX_BYTES}; flags are true or false)"
        )));
    }
    let bag: Bag = sonic_rs::from_slice(bytes).map_err(|e| {
        let reason = culprit(bytes).unwrap_or_else(|| json_error_reason(&e).to_owned());
        refuse(format!(
            "settings: {reason} (keys: {H2_PRIOR_KNOWLEDGE}, {HTTP1_ONLY}, {REQUEST_TIMEOUT_SECS}, {BODY_MAX_BYTES}; flags are true or false)"
        ))
    })?;
    let secs = count(
        REQUEST_TIMEOUT_SECS,
        bag.request_timeout,
        DEFAULT_REQUEST_TIMEOUT_SECS,
    )?;
    let body_max = count(BODY_MAX_BYTES, bag.body_max, DEFAULT_BODY_MAX)?;
    Ok(Settings {
        prior_knowledge: bag.prior_knowledge.unwrap_or(false),
        http1_only: bag.http1_only.unwrap_or(false),
        request_timeout: Duration::from_secs(secs),
        body_max,
    })
}

/// The ALPN ids an instance offers for a TLS dial or a TLS listener (IF §8.7 `offer`): h2 only on prior
/// knowledge, http/1.1 only under `http1_only`, else h2 then http/1.1. `http1_only` wins over prior knowledge.
pub fn offer_for(prior_knowledge: bool, http1_only: bool) -> &'static [&'static str] {
    match (prior_knowledge, http1_only) {
        (_, true) => &["http/1.1"],
        (true, false) => &["h2"],
        (false, false) => &["h2", "http/1.1"],
    }
}
