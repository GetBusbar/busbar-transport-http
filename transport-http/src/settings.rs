// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The instance settings (D_SCHEMA is `settings.schema.json`): four keys at their 1.5.5 paths. Empty or blank
//! bytes mean `{}`; an unknown key, `null` and a wrong type are refused (REFUSED R_CONFIG, text naming the key).
//!
//! This plugin has no data and no older settings shape: no 1.5.5 config can hold a `transport` instance (IF
//! §8.7), so `open`'s migration (IF §7.2, round 31) is one marker read that always says "current": a key this
//! parser does not know is an unknown setting, never a newer one to convert.

use std::time::Duration;

use busbar_plugin_abi::fail::{refused::R_CONFIG, Fail};
use serde::Deserialize;
use sonic_rs::RawNumber;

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
    request_timeout: Option<RawNumber>,
    #[serde(
        default,
        rename = "limits.request_body_max_bytes",
        deserialize_with = "present"
    )]
    body_max: Option<RawNumber>,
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
fn count(key: &str, raw: Option<RawNumber>, default: u64) -> Result<u64, Fail> {
    match raw {
        None => Ok(default),
        Some(raw) => raw
            .as_str()
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| refuse(format!("settings: {key} must be a count above 0"))),
    }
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
    let bag: Bag = sonic_rs::from_slice(bytes).map_err(|e| {
        refuse(format!(
            "settings: {e} (keys: {H2_PRIOR_KNOWLEDGE}, {HTTP1_ONLY}, {REQUEST_TIMEOUT_SECS}, {BODY_MAX_BYTES}; flags are true or false)"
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
