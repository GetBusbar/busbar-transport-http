// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Instance settings parsing and validation against `settings.schema.json`.
//! Unknown keys, `null` values, and type mismatches fail closed with `R_CONFIG` without echoing input.

use std::time::Duration;

use busbar_plugin_sdk::fail::{refused::R_CONFIG, Fail};
use serde::Deserialize;
use serde_json::error::Category;
use serde_json::Value;

const H2_PRIOR_KNOWLEDGE: &str = "advanced.upstream_h2_prior_knowledge";
const HTTP1_ONLY: &str = "advanced.upstream_http1_only";
const REQUEST_TIMEOUT_SECS: &str = "limits.upstream_request_timeout_secs";
const BODY_MAX_BYTES: &str = "limits.request_body_max_bytes";

const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 300;
const DEFAULT_BODY_MAX: u64 = 32 * 1024 * 1024;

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

// Wrap deserialized values in `Some` so explicit JSON `null` fails as a type error rather than absent.
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// Validated HTTP transport instance settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Use cleartext HTTP/2 prior knowledge on dials without ALPN.
    pub prior_knowledge: bool,
    /// Restrict dials to HTTP/1.1.
    pub http1_only: bool,
    /// Bounds the wait for the response head on each dialled exchange. Once the head arrives,
    /// this timeout no longer applies and the response body is unbounded by it.
    pub request_timeout: Duration,
    /// Maximum request body size in bytes for a dialled exchange.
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

fn count(key: &str, raw: Option<Value>, default: u64) -> Result<u64, Fail> {
    match raw {
        None => Ok(default),
        Some(raw) => raw
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or_else(|| refuse(format!("settings: {key} must be a count above 0"))),
    }
}

// Matches `busbar_plugin_sdk::json::MAX_JSON_DEPTH`.
const MAX_JSON_DEPTH: usize = 128;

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

// Map parser errors to static text so raw JSON excerpts cannot leak into diagnostics.
fn json_error_reason(e: &serde_json::Error) -> &'static str {
    match e.classify() {
        Category::Io => "io error while deserializing JSON",
        Category::Eof => "EOF while parsing JSON",
        Category::Data => "JSON value does not match the expected settings schema",
        Category::Syntax => "invalid JSON syntax",
    }
}

// Identify the offending key without quoting any input value.
fn culprit(bytes: &[u8]) -> Option<String> {
    let doc: Value = serde_json::from_slice(bytes).ok()?;
    doc.as_object()?
        .iter()
        .find_map(|(key, value)| match key.as_str() {
            H2_PRIOR_KNOWLEDGE | HTTP1_ONLY if !value.is_boolean() => {
                Some(format!("{key} must be true or false"))
            }
            H2_PRIOR_KNOWLEDGE | HTTP1_ONLY | REQUEST_TIMEOUT_SECS | BODY_MAX_BYTES => None,
            _ => Some("a key outside the accepted keys".to_owned()),
        })
}

/// Parse and validate JSON settings bytes (empty or whitespace defaults to `{}`).
///
/// # Errors
///
/// Returns `R_CONFIG` if the document is invalid JSON, exceeds depth limits, or has invalid fields.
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
    let bag: Bag = serde_json::from_slice(bytes).map_err(|e| {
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

/// ALPN protocol IDs to advertise; `http1_only` takes precedence over `prior_knowledge`.
pub fn offer_for(prior_knowledge: bool, http1_only: bool) -> &'static [&'static str] {
    match (prior_knowledge, http1_only) {
        (_, true) => &["http/1.1"],
        (true, false) => &["h2"],
        (false, false) => &["h2", "http/1.1"],
    }
}
