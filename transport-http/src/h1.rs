// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Zero-map HTTP/1.1 server-side fast-path request parser and response encoder matching hyper's wire output.
//! Messages outside the single-buffer keep-alive subset return `None` to fall back to hyper.

// busbar:request-path
#![cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]

use std::cell::RefCell;
use std::io::Write as _;
use std::mem::MaybeUninit;
use std::ops::Not;
use std::time::{Duration, UNIX_EPOCH};

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::typed::transport::{Head as WireHead, HeadBuf, HeadWrite, Name};
use busbar_plugin_sdk::typed::Full;
use http::{HeaderMap, HeaderName, StatusCode};

use crate::fast::WireTarget;
use crate::invalid;

// Hyper's initial read buffer size; larger requests grow the buffer and must use hyper.
pub(crate) const FIRST_READ: usize = 8192;
const MAX_LINES: usize = 64;
const NAME_MAX: usize = 64;
const DATE_LEN: usize = 29;
// Matches `http::HeaderMap` `usable_capacity(MAX_SIZE)` (`32_768 - 32_768 / 4`).
const MAP_USABLE_MAX: usize = (1 << 15) - ((1 << 15) / 4);
const NAME_LEN_MAX: usize = (1 << 16) - 1;
// Matches `http::uri::PathAndQuery` MAX_LEN (`u16::MAX - 1`).
pub(crate) const TARGET_MAX: usize = (u16::MAX - 1) as usize;

// Returns `(offset, len)` of `part` within `whole`, saturating to all-ones on overflow.
pub(crate) fn span<T>(whole: &[u8], part: &[u8]) -> (T, T)
where
    T: TryFrom<usize> + Default + Not<Output = T>,
{
    let at = (part.as_ptr() as usize).saturating_sub(whole.as_ptr() as usize);
    let fit = |n: usize| T::try_from(n).unwrap_or_else(|_| !T::default());
    (fit(at), fit(part.len()))
}

pub(crate) fn at<T>(bytes: &[u8], (from, len): (T, T)) -> &[u8]
where
    usize: TryFrom<T>,
{
    let wide = |n: T| usize::try_from(n).unwrap_or(usize::MAX);
    let from = wide(from);
    bytes
        .get(from..from.saturating_add(wide(len)))
        .unwrap_or_default()
}

fn ascii(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap_or_default()
}

// 0 = invalid tchar, 1 = valid non-uppercase tchar, 2 = valid uppercase ASCII letter (A..=Z).
const TCHAR_LUT: [u8; 256] = {
    let mut lut = [0u8; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        if c.is_ascii_uppercase() {
            lut[b] = 2;
        } else if c.is_ascii_lowercase()
            || c.is_ascii_digit()
            || matches!(
                c,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
        {
            lut[b] = 1;
        }
        b += 1;
    }
    lut
};

const FIELD_VALUE_LUT: [bool; 256] = {
    let mut lut = [false; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        lut[b] = (c >= 32 && c != 127) || c == b'\t';
        b += 1;
    }
    lut
};

const PLAIN_TARGET_LUT: [bool; 256] = {
    let mut lut = [false; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        lut[b] = c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'/'
                    | b'%'
                    | b'?'
            );
        b += 1;
    }
    lut
};

// RFC 3986 section 3.2.2 `reg-name` bytes: unreserved, `%` and sub-delims.
const REG_NAME_LUT: [bool; 256] = {
    let mut lut = [false; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        lut[b] = c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'%'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
            );
        b += 1;
    }
    lut
};

const FAST_NAME_LUT: [bool; 256] = {
    let mut lut = [false; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        lut[b] = c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.');
        b += 1;
    }
    lut
};

pub(crate) fn visible(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == b'\t' || (32..127).contains(&b))
}

pub(crate) fn has_token(value: &[u8], needle: &str) -> bool {
    if !visible(value) {
        return false;
    }
    let needle = needle.as_bytes();
    if !value.contains(&b',') {
        return value.trim_ascii().eq_ignore_ascii_case(needle);
    }
    value
        .split(|&b| b == b',')
        .any(|t| t.trim_ascii().eq_ignore_ascii_case(needle))
}

pub(crate) fn is_chunked(value: &[u8]) -> bool {
    if !visible(value) {
        return false;
    }
    let tail = match value.iter().rposition(|&b| b == b',') {
        Some(i) => &value[i + 1..],
        None => value,
    };
    tail.trim_ascii().eq_ignore_ascii_case(b"chunked")
}

pub(crate) fn from_digits(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut n = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(n)
}

/// Validates an HTTP field name in a single LUT pass, returning `(valid, has_uppercase)`.
#[inline]
pub(crate) fn field_name_case(name: &[u8]) -> (bool, bool) {
    if name.is_empty() || name.len() > NAME_LEN_MAX {
        return (false, false);
    }
    let mut has_upper = false;
    for &b in name {
        match TCHAR_LUT[usize::from(b)] {
            0 => return (false, false),
            1 => {}
            _ => has_upper = true,
        }
    }
    (true, has_upper)
}

/// Maps common ASCII HTTP methods to static `&'static str`, avoiding UTF-8 re-validation.
#[inline]
pub(crate) fn known_method(bytes: &[u8]) -> Option<&'static str> {
    match bytes.len() {
        3 if bytes == b"GET" => Some("GET"),
        3 if bytes == b"PUT" => Some("PUT"),
        4 if bytes == b"POST" => Some("POST"),
        4 if bytes == b"HEAD" => Some("HEAD"),
        5 if bytes == b"PATCH" => Some("PATCH"),
        6 if bytes == b"DELETE" => Some("DELETE"),
        7 if bytes == b"OPTIONS" => Some("OPTIONS"),
        _ => None,
    }
}

/// Fast exact-lowercase check for canonical HTTP field names emitted by core/planes.
/// A match proves both valid tchar grammar and already-lowercase ASCII in 1-2 word compares.
#[inline]
pub(crate) fn known_exact_lower(name: &[u8]) -> Option<&'static str> {
    match name.len() {
        2 if name == b"te" => Some("te"),
        4 if name == b"host" => Some("host"),
        4 if name == b"date" => Some("date"),
        4 if name == b"etag" => Some("etag"),
        4 if name == b"vary" => Some("vary"),
        6 if name == b"accept" => Some("accept"),
        6 if name == b"server" => Some("server"),
        6 if name == b"origin" => Some("origin"),
        6 if name == b"cookie" => Some("cookie"),
        6 if name == b"pragma" => Some("pragma"),
        7 if name == b"referer" => Some("referer"),
        7 if name == b"trailer" => Some("trailer"),
        7 if name == b"expires" => Some("expires"),
        8 if name == b"location" => Some("location"),
        9 if name == b"x-api-key" => Some("x-api-key"),
        10 if name == b"connection" => Some("connection"),
        10 if name == b"user-agent" => Some("user-agent"),
        10 if name == b"keep-alive" => Some("keep-alive"),
        10 if name == b"set-cookie" => Some("set-cookie"),
        11 if name == b"retry-after" => Some("retry-after"),
        12 if name == b"content-type" => Some("content-type"),
        12 if name == b"x-request-id" => Some("x-request-id"),
        13 if name == b"authorization" => Some("authorization"),
        13 if name == b"cache-control" => Some("cache-control"),
        13 if name == b"last-modified" => Some("last-modified"),
        14 if name == b"content-length" => Some("content-length"),
        15 if name == b"accept-encoding" => Some("accept-encoding"),
        15 if name == b"accept-language" => Some("accept-language"),
        15 if name == b"x-forwarded-for" => Some("x-forwarded-for"),
        16 if name == b"content-encoding" => Some("content-encoding"),
        16 if name == b"x-forwarded-host" => Some("x-forwarded-host"),
        16 if name == b"x-correlation-id" => Some("x-correlation-id"),
        17 if name == b"transfer-encoding" => Some("transfer-encoding"),
        17 if name == b"x-forwarded-proto" => Some("x-forwarded-proto"),
        22 if name == b"x-content-type-options" => Some("x-content-type-options"),
        25 if name == b"strict-transport-security" => Some("strict-transport-security"),
        _ => None,
    }
}

/// Maps common HTTP field names (any ASCII case) to static lowercase `&'static str`,
/// skipping stack lowering and UTF-8 re-validation on the hot path.
#[inline]
pub(crate) fn known_header_lower(name: &[u8]) -> Option<&'static str> {
    match name.len() {
        2 if name.eq_ignore_ascii_case(b"te") => Some("te"),
        4 if name.eq_ignore_ascii_case(b"host") => Some("host"),
        4 if name.eq_ignore_ascii_case(b"date") => Some("date"),
        4 if name.eq_ignore_ascii_case(b"etag") => Some("etag"),
        4 if name.eq_ignore_ascii_case(b"vary") => Some("vary"),
        6 if name.eq_ignore_ascii_case(b"accept") => Some("accept"),
        6 if name.eq_ignore_ascii_case(b"server") => Some("server"),
        6 if name.eq_ignore_ascii_case(b"origin") => Some("origin"),
        6 if name.eq_ignore_ascii_case(b"cookie") => Some("cookie"),
        6 if name.eq_ignore_ascii_case(b"pragma") => Some("pragma"),
        7 if name.eq_ignore_ascii_case(b"referer") => Some("referer"),
        7 if name.eq_ignore_ascii_case(b"trailer") => Some("trailer"),
        7 if name.eq_ignore_ascii_case(b"expires") => Some("expires"),
        8 if name.eq_ignore_ascii_case(b"location") => Some("location"),
        9 if name.eq_ignore_ascii_case(b"x-api-key") => Some("x-api-key"),
        10 if name.eq_ignore_ascii_case(b"connection") => Some("connection"),
        10 if name.eq_ignore_ascii_case(b"user-agent") => Some("user-agent"),
        10 if name.eq_ignore_ascii_case(b"keep-alive") => Some("keep-alive"),
        10 if name.eq_ignore_ascii_case(b"set-cookie") => Some("set-cookie"),
        11 if name.eq_ignore_ascii_case(b"retry-after") => Some("retry-after"),
        12 if name.eq_ignore_ascii_case(b"content-type") => Some("content-type"),
        12 if name.eq_ignore_ascii_case(b"x-request-id") => Some("x-request-id"),
        13 if name.eq_ignore_ascii_case(b"authorization") => Some("authorization"),
        13 if name.eq_ignore_ascii_case(b"cache-control") => Some("cache-control"),
        13 if name.eq_ignore_ascii_case(b"last-modified") => Some("last-modified"),
        14 if name.eq_ignore_ascii_case(b"content-length") => Some("content-length"),
        15 if name.eq_ignore_ascii_case(b"accept-encoding") => Some("accept-encoding"),
        15 if name.eq_ignore_ascii_case(b"accept-language") => Some("accept-language"),
        15 if name.eq_ignore_ascii_case(b"x-forwarded-for") => Some("x-forwarded-for"),
        16 if name.eq_ignore_ascii_case(b"content-encoding") => Some("content-encoding"),
        16 if name.eq_ignore_ascii_case(b"x-forwarded-host") => Some("x-forwarded-host"),
        16 if name.eq_ignore_ascii_case(b"x-correlation-id") => Some("x-correlation-id"),
        17 if name.eq_ignore_ascii_case(b"transfer-encoding") => Some("transfer-encoding"),
        17 if name.eq_ignore_ascii_case(b"x-forwarded-proto") => Some("x-forwarded-proto"),
        22 if name.eq_ignore_ascii_case(b"x-content-type-options") => {
            Some("x-content-type-options")
        }
        25 if name.eq_ignore_ascii_case(b"strict-transport-security") => {
            Some("strict-transport-security")
        }
        _ => None,
    }
}

/// Case-insensitive 64-bit fingerprint bit for fast duplicate-name detection.
/// Equal ASCII-case names always map to the same bit (zero false negatives);
/// bit collisions fall back to exact `NameGroups::build`.
#[inline]
pub(crate) fn name_bit(name: &[u8]) -> u64 {
    if name.is_empty() {
        return 1;
    }
    let len = name.len();
    let a = u64::from(name[0].to_ascii_lowercase());
    let b = u64::from(name[len >> 1].to_ascii_lowercase());
    let c = u64::from(name[len - 1].to_ascii_lowercase());
    let key = (((len as u64) & 0xFF) << 24) | (a << 16) | (b << 8) | c;
    let slot = key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 58;
    1u64 << slot
}

#[inline]
fn lower_name<'a>(name: &'a [u8], scratch: &'a mut [u8; NAME_MAX]) -> &'a str {
    if let Some(known) = known_header_lower(name) {
        return known;
    }
    if !name.iter().any(u8::is_ascii_uppercase) {
        return ascii(name);
    }
    let lowered = &mut scratch[..name.len()];
    lowered.copy_from_slice(name);
    lowered.make_ascii_lowercase();
    ascii(lowered)
}

#[inline]
const fn swar_ascii_printable(w: u64) -> bool {
    const HIGH_BIT: u64 = 0x8080_8080_8080_8080;
    const PLUS_ONE: u64 = 0x0101_0101_0101_0101;
    const PLUS_96: u64 = 0x6060_6060_6060_6060;
    if (w & HIGH_BIT) != 0 {
        return false;
    }
    // With bit 7 clear in every lane, +0x01 and +0x60 cannot carry across bytes.
    ((w.wrapping_add(PLUS_ONE)) & HIGH_BIT) == 0
        && ((w.wrapping_add(PLUS_96)) & HIGH_BIT) == HIGH_BIT
}

pub(crate) fn field_value(value: &[u8]) -> bool {
    let (chunks, rem) = value.as_chunks::<8>();
    for chunk in chunks {
        if !swar_ascii_printable(u64::from_le_bytes(*chunk))
            && !chunk.iter().all(|&b| FIELD_VALUE_LUT[usize::from(b)])
        {
            return false;
        }
    }
    rem.iter().all(|&b| FIELD_VALUE_LUT[usize::from(b)])
}

fn reg_name(name: &[u8]) -> bool {
    name.iter().all(|&b| REG_NAME_LUT[usize::from(b)])
}

// RFC 3986 section 3.2.2 `IP-literal`, without its brackets: an IPv6 address or `IPvFuture`.
fn ip_literal(literal: &[u8]) -> bool {
    if let [b'v' | b'V', future @ ..] = literal {
        let Some(dot) = future.iter().position(|&b| b == b'.') else {
            return false;
        };
        let (version, address) = (&future[..dot], &future[dot + 1..]);
        return !version.is_empty()
            && version.iter().all(u8::is_ascii_hexdigit)
            && !address.is_empty()
            && address
                .iter()
                .all(|&b| b == b':' || (b != b'%' && REG_NAME_LUT[usize::from(b)]));
    }
    ascii(literal).parse::<std::net::Ipv6Addr>().is_ok()
}

// The RFC 9110 section 7.2 `Host` grammar (`uri-host [ ":" port ]`); empty is allowed.
pub(crate) fn host_value(value: &[u8]) -> bool {
    let port = if let [b'[', rest @ ..] = value {
        let Some(end) = rest.iter().position(|&b| b == b']') else {
            return false;
        };
        if !ip_literal(&rest[..end]) {
            return false;
        }
        &rest[end + 1..]
    } else {
        let end = value.iter().position(|&b| b == b':').unwrap_or(value.len());
        if !reg_name(&value[..end]) {
            return false;
        }
        &value[end..]
    };
    match port {
        [] => true,
        [b':', digits @ ..] => digits.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

// Origin-form targets that `http::uri::PathAndQuery` accepts verbatim without re-encoding.
pub(crate) fn plain_target(path: &[u8]) -> bool {
    path.len() <= TARGET_MAX
        && path.first() == Some(&b'/')
        && path.iter().all(|&b| PLAIN_TARGET_LUT[usize::from(b)])
}

#[derive(Clone, Copy)]
pub(crate) struct ReqLine {
    name: (u16, u16),
    value: (u16, u16),
    known: Option<&'static str>,
}

#[cfg(feature = "answer-slab")]
impl ReqLine {
    #[inline]
    pub(crate) fn name_bytes<'b>(&self, bytes: &'b [u8]) -> &'b [u8] {
        at(bytes, self.name)
    }

    #[inline]
    pub(crate) fn value_bytes<'b>(&self, bytes: &'b [u8]) -> &'b [u8] {
        at(bytes, self.value)
    }

    #[inline]
    pub(crate) fn known(&self) -> Option<&'static str> {
        self.known
    }
}

pub(crate) struct Request<'a> {
    method: &'a str,
    path: &'a str,
    host: Option<(u16, u16)>,
    host_idx: u8,
    head_len: usize,
    head_size: usize,
    pub(crate) head_method: bool,
    pub(crate) te_trailers: bool,
    maybe_dup: bool,
}

#[cfg(feature = "answer-slab")]
impl<'a> Request<'a> {
    #[inline]
    pub(crate) fn method(&self) -> &'a str {
        self.method
    }

    #[inline]
    pub(crate) fn path(&self) -> &'a str {
        self.path
    }

    #[inline]
    pub(crate) fn host_bytes<'b>(&self, bytes: &'b [u8]) -> Option<&'b [u8]> {
        self.host.map(|h| at(bytes, h))
    }

    #[inline]
    pub(crate) fn host_idx(&self) -> usize {
        usize::from(self.host_idx)
    }

    #[inline]
    pub(crate) fn maybe_dup(&self) -> bool {
        self.maybe_dup
    }
}

impl Request<'_> {
    pub(crate) fn body<'b>(&self, bytes: &'b [u8]) -> &'b [u8] {
        bytes.get(self.head_len..).unwrap_or_default()
    }

    // Emit STREAM_HEAD records grouping duplicate lowercased names by first appearance (matching HeaderMap).
    pub(crate) fn write(
        &self,
        bytes: &[u8],
        lines: &[ReqLine],
        tls: bool,
        groups: &mut NameGroups,
        w: &mut impl HeadWrite,
    ) -> Result<(), Full> {
        w.method(self.method)?;
        w.path(self.path)?;
        if let Some(host) = self.host {
            w.authority(ascii(at(bytes, host)))?;
        }
        w.scheme(if tls { "https" } else { "http" })?;
        let mut scratch = [0u8; NAME_MAX];
        if !self.maybe_dup {
            let host_idx = usize::from(self.host_idx);
            for (i, line) in lines.iter().enumerate() {
                if i == host_idx {
                    continue;
                }
                let lowered = match line.known {
                    Some(k) => k,
                    None => lower_name(at(bytes, line.name), &mut scratch),
                };
                w.pair(lowered, at(bytes, line.value))?;
            }
            return Ok(());
        }
        groups.build(lines.len(), |i| at(bytes, lines[i].name));
        for first in groups.firsts() {
            if first == usize::from(self.host_idx) {
                continue;
            }
            let lowered = match lines[first].known {
                Some(k) => k,
                None => lower_name(at(bytes, lines[first].name), &mut scratch),
            };
            for i in groups.members(first) {
                w.pair(lowered, at(bytes, lines[i].value))?;
            }
        }
        Ok(())
    }

    // Exact STREAM_HEAD byte length precomputed during `parse_request_into`.
    pub(crate) fn head_record_size(&self, _bytes: &[u8], _lines: &[ReqLine]) -> Option<usize> {
        Some(self.head_size)
    }
}

// Parse a single complete keep-alive HTTP/1.1 request into a caller-reused header span buffer;
// returns `None` to fall back to hyper.
pub(crate) fn parse_request_into<'a>(
    bytes: &'a [u8],
    lines: &mut Vec<ReqLine>,
) -> Option<Request<'a>> {
    lines.clear();
    if bytes.is_empty() || bytes.len() >= FIRST_READ || matches!(bytes[0], b'\r' | b'\n') {
        return None;
    }
    let mut empty = [];
    let mut headers = [MaybeUninit::uninit(); MAX_LINES];
    let mut req = httparse::Request::new(&mut empty);
    let head_len = match req.parse_with_uninit_headers(bytes, &mut headers) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => return None,
    };
    let (raw_method, path) = (req.method?, req.path?);
    let method = known_method(raw_method.as_bytes()).unwrap_or(raw_method);
    if req.version != Some(1) || method == "CONNECT" || !plain_target(path.as_bytes()) {
        return None;
    }
    // STREAM_HEAD outer header (8) + StreamHead prefix (16) + H_SCHEME ("http"/"https", both 16).
    let mut head_size = 24usize
        .checked_add(HeadBuf::room(method.len())?)?
        .checked_add(HeadBuf::room(path.len())?)?
        .checked_add(16)?;
    let mut taken = Request {
        method,
        path,
        host: None,
        host_idx: u8::MAX,
        head_len,
        head_size,
        head_method: method == "HEAD",
        te_trailers: false,
        maybe_dup: false,
    };
    let mut length = None;
    let mut seen_host = false;
    let mut seen_mask = 0u64;
    for (idx, h) in req.headers.iter().enumerate() {
        let (name, value) = (h.name.as_bytes(), h.value);
        let known = known_header_lower(name);
        if known.is_none()
            && (name.len() > NAME_MAX || !name.iter().all(|&b| FAST_NAME_LUT[usize::from(b)]))
        {
            return None;
        }
        let bit = name_bit(name);
        if seen_mask & bit != 0 {
            taken.maybe_dup = true;
        }
        seen_mask |= bit;
        let mut is_host = false;
        if let Some(k) = known {
            match k {
                "te" if has_token(value, "trailers") => taken.te_trailers = true,
                "host" => {
                    if seen_host {
                        return None;
                    }
                    seen_host = true;
                    if !host_value(value) {
                        return None;
                    }
                    is_host = true;
                    taken.host = Some(span(bytes, value));
                    taken.host_idx = idx as u8;
                    head_size = head_size.checked_add(HeadBuf::room(value.len())?)?;
                }
                "connection" if has_token(value, "close") => return None,
                "content-length" => {
                    if length.is_some() {
                        return None;
                    }
                    length = Some(from_digits(value)?);
                }
                "transfer-encoding" => return None,
                _ => {}
            }
        } else {
            match name.len() {
                6 if name.eq_ignore_ascii_case(b"expect") => return None,
                7 if name.eq_ignore_ascii_case(b"upgrade") => return None,
                _ => {}
            }
        }
        if !is_host {
            let pair = 8usize.checked_add(name.len())?.checked_add(value.len())?;
            head_size = head_size.checked_add(HeadBuf::room(pair)?)?;
        }
        lines.push(ReqLine {
            name: span(bytes, name),
            value: span(bytes, value),
            known,
        });
    }
    if !seen_host {
        return None;
    }
    taken.head_size = head_size;
    let whole = u64::try_from(head_len)
        .ok()?
        .checked_add(length.unwrap_or(0))?;
    (whole == u64::try_from(bytes.len()).ok()?).then_some(taken)
}

const GROUP_NONE: u32 = u32::MAX;

/// Reusable O(N) field-name grouping index for HTTP/1.1 heads and trailers: preserves first-seen
/// name order and per-name value order without heap allocations once warmed.
#[derive(Default)]
pub(crate) struct NameGroups {
    buckets: Vec<u32>,
    heads: Vec<(u32, u32)>,
    next: Vec<u32>,
}

impl NameGroups {
    fn shrink(&mut self) {
        self.buckets = Vec::new();
        self.heads = Vec::new();
        self.next = Vec::new();
    }

    pub(crate) fn firsts(&self) -> impl Iterator<Item = usize> + '_ {
        self.heads.iter().map(|&(first, _)| first as usize)
    }

    /// Whether no name of the last `build` repeats.
    #[cfg(feature = "answer-slab")]
    pub(crate) fn unique(&self) -> bool {
        self.heads.len() == self.next.len()
    }

    fn group_count(&self) -> usize {
        self.heads.len()
    }

    fn last_first(&self) -> usize {
        self.heads.last().map_or(0, |&(first, _)| first as usize)
    }

    pub(crate) fn members(&self, first: usize) -> impl Iterator<Item = usize> + '_ {
        std::iter::successors(Some(first), move |&i| {
            let next = self.next[i];
            (next != GROUP_NONE).then_some(next as usize)
        })
    }

    pub(crate) fn build<'a>(&mut self, n: usize, name_at: impl Fn(usize) -> &'a [u8]) {
        const SMALL_LINEAR_MAX: usize = 6;
        self.heads.clear();
        self.next.clear();
        if n == 0 {
            return;
        }
        if n == 1 {
            self.heads.push((0, 0));
            self.next.push(GROUP_NONE);
            return;
        }
        self.next.resize(n, GROUP_NONE);
        if n <= SMALL_LINEAR_MAX {
            for i in 0..n {
                let name = name_at(i);
                let mut found = None;
                for j in 0..self.heads.len() {
                    if name_at(self.heads[j].0 as usize).eq_ignore_ascii_case(name) {
                        found = Some(j);
                        break;
                    }
                }
                if let Some(j) = found {
                    let last = &mut self.heads[j].1;
                    self.next[*last as usize] = i as u32;
                    *last = i as u32;
                } else {
                    self.heads.push((i as u32, i as u32));
                }
            }
            return;
        }
        let cap = n.saturating_mul(2).max(16).next_power_of_two();
        self.buckets.clear();
        self.buckets.resize(cap, GROUP_NONE);
        let mask = cap - 1;
        for i in 0..n {
            let name = name_at(i);
            let mut slot = (name_hash(name) as usize) & mask;
            loop {
                let entry = self.buckets[slot];
                if entry == GROUP_NONE {
                    let group_idx = self.heads.len() as u32;
                    self.buckets[slot] = group_idx;
                    self.heads.push((i as u32, i as u32));
                    break;
                }
                let (first, last) = &mut self.heads[entry as usize];
                if name_at(*first as usize).eq_ignore_ascii_case(name) {
                    self.next[*last as usize] = i as u32;
                    *last = i as u32;
                    break;
                }
                slot = (slot + 1) & mask;
            }
        }
    }
}

// Lowercase the ASCII letters `A..=Z` in all eight bytes; every other byte is unchanged.
fn fold(w: u64) -> u64 {
    let low = w & 0x7F7F_7F7F_7F7F_7F7F;
    let from_a = low + 0x3F3F_3F3F_3F3F_3F3F;
    let past_z = low + 0x2525_2525_2525_2525;
    w | (((from_a ^ past_z) & !w & 0x8080_8080_8080_8080) >> 2)
}

/// Word-at-a-time case-folding 64-bit hash over an HTTP header field name.
/// Equivalent ASCII-case names always hash identically; collisions are resolved by
/// `eq_ignore_ascii_case` in [`NameGroups::build`].
fn name_hash(name: &[u8]) -> u64 {
    const K: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut h = name.len() as u64;
    let (chunks, rem) = name.as_chunks::<8>();
    for chunk in chunks {
        let w = fold(u64::from_le_bytes(*chunk));
        h = (h.rotate_left(5) ^ w).wrapping_mul(K);
    }
    if !rem.is_empty() {
        let mut tail = [0u8; 8];
        tail[..rem.len()].copy_from_slice(rem);
        h = (h.rotate_left(5) ^ fold(u64::from_le_bytes(tail))).wrapping_mul(K);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^ (h >> 31)
}

#[derive(Default)]
pub(crate) struct Lines {
    spans: Vec<[u32; 4]>,
    groups: NameGroups,
    maybe_dup: bool,
    all_lower: bool,
    first_cl_zero: bool,
}

pub(crate) trait LineSet {
    fn count(&self) -> usize;
    fn name(&self, i: usize) -> &[u8];
    fn value(&self, i: usize) -> &[u8];
    fn maybe_dup(&self) -> bool {
        true
    }
    fn all_lower(&self) -> bool {
        false
    }
}

pub(crate) struct HeadLines<'a> {
    pub(crate) head: &'a [u8],
    pub(crate) spans: &'a [[u32; 4]],
    pub(crate) maybe_dup: bool,
    pub(crate) all_lower: bool,
}

impl LineSet for HeadLines<'_> {
    fn count(&self) -> usize {
        self.spans.len()
    }
    fn name(&self, i: usize) -> &[u8] {
        let [at, len, ..] = self.spans[i];
        self.head
            .get(at as usize..(at + len) as usize)
            .unwrap_or_default()
    }
    fn value(&self, i: usize) -> &[u8] {
        let [.., at, len] = self.spans[i];
        self.head
            .get(at as usize..(at + len) as usize)
            .unwrap_or_default()
    }
    fn maybe_dup(&self) -> bool {
        self.maybe_dup
    }
    fn all_lower(&self) -> bool {
        self.all_lower
    }
}

pub(crate) struct RefusalLines;

impl LineSet for RefusalLines {
    fn count(&self) -> usize {
        1
    }
    fn name(&self, _: usize) -> &[u8] {
        b"content-type"
    }
    fn value(&self, _: usize) -> &[u8] {
        b"text/plain; charset=utf-8"
    }
    fn maybe_dup(&self) -> bool {
        false
    }
    fn all_lower(&self) -> bool {
        true
    }
}

impl Lines {
    pub(crate) fn read(&mut self, head: &[u8]) -> Result<u16, Fail> {
        self.spans.clear();
        self.maybe_dup = false;
        self.all_lower = true;
        self.first_cl_zero = false;
        let mut status = None;
        let mut seen_mask = 0u64;
        let mut seen_cl = false;
        let offset = |part: &[u8]| {
            u32::try_from((part.as_ptr() as usize).saturating_sub(head.as_ptr() as usize))
                .unwrap_or(u32::MAX)
        };
        for rec in WireHead::of(head).fields() {
            let rec = rec.map_err(|_| invalid("the head is not well-formed records"))?;
            match rec.name {
                Name::Status => {
                    let s = rec
                        .value
                        .status()
                        .map_err(|_| invalid("H_STATUS is not a status record"))?;
                    status = Some(u16::try_from(s).map_err(|_| invalid("status out of range"))?);
                }
                Name::Pair => {
                    let (name, value) = rec
                        .value
                        .pair()
                        .map_err(|_| invalid("a head line is not a pair"))?;
                    let name_bytes = name.as_bytes();
                    if let Some(exact) = known_exact_lower(name_bytes) {
                        if !field_value(value) {
                            return Err(invalid(
                                "a head line's value holds a byte an HTTP field cannot carry",
                            ));
                        }
                        if !seen_cl && exact == "content-length" {
                            seen_cl = true;
                            self.first_cl_zero =
                                !value.is_empty() && value.iter().all(|byte| *byte == b'0');
                        }
                    } else {
                        let (valid_name, has_upper) = field_name_case(name_bytes);
                        if !valid_name {
                            return Err(invalid("a head line's name is not an HTTP field name"));
                        }
                        if !field_value(value) {
                            return Err(invalid(
                                "a head line's value holds a byte an HTTP field cannot carry",
                            ));
                        }
                        if has_upper {
                            self.all_lower = false;
                        }
                        if !seen_cl
                            && name_bytes.len() == 14
                            && name_bytes.eq_ignore_ascii_case(b"content-length")
                        {
                            seen_cl = true;
                            self.first_cl_zero =
                                !value.is_empty() && value.iter().all(|byte| *byte == b'0');
                        }
                    }
                    let bit = name_bit(name_bytes);
                    if seen_mask & bit != 0 {
                        self.maybe_dup = true;
                    }
                    seen_mask |= bit;
                    let len = |b: &[u8]| u32::try_from(b.len()).unwrap_or(u32::MAX);
                    self.spans.push([
                        offset(name_bytes),
                        len(name_bytes),
                        offset(value),
                        len(value),
                    ]);
                }
                _ => {}
            }
        }
        if self.spans.len() >= MAP_USABLE_MAX {
            let spans = &self.spans;
            self.groups.build(spans.len(), |i| {
                let [at, len, ..] = spans[i];
                head.get(at as usize..(at + len) as usize)
                    .unwrap_or_default()
            });
            let distinct = self.groups.group_count();
            if distinct > MAP_USABLE_MAX
                || (distinct == MAP_USABLE_MAX
                    && (self.groups.last_first() + 1 < spans.len()
                        || (status.is_some_and(|s| (200..=599).contains(&s))
                            && needs_chunked_append(head, spans))))
            {
                return Err(invalid("too many HTTP header fields"));
            }
        }
        status.ok_or_else(|| invalid("a response head states no H_STATUS"))
    }

    pub(crate) fn first_cl_zero(&self) -> bool {
        self.first_cl_zero
    }

    pub(crate) fn shrink(&mut self) {
        self.spans = Vec::new();
        self.groups.shrink();
        self.maybe_dup = false;
        self.all_lower = true;
        self.first_cl_zero = false;
    }

    pub(crate) fn split(&mut self) -> (&[[u32; 4]], &mut NameGroups, bool, bool) {
        (
            &self.spans,
            &mut self.groups,
            self.maybe_dup,
            self.all_lower,
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum BodyLen {
    None,
    Unknown,
    Known(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Enc {
    Length(u64),
    Chunked(Option<Vec<HeaderName>>),
}

pub(crate) struct Head {
    pub(crate) enc: Enc,
    pub(crate) last: bool,
}

#[derive(Debug)]
pub(crate) struct Refused;

// `httpdate` caps at 9999-12-31T23:59:59Z.
const LAST_DATE_SECOND: u64 = 253_402_300_799;

thread_local! {
    static DATE: RefCell<(u64, [u8; DATE_LEN])> = const { RefCell::new((u64::MAX, [0; DATE_LEN])) };
}

// Render cached IMF-fixdate from the host-supplied wall second so the plugin never reads OS clocks.
fn date_to(dst: &mut impl WireTarget, second: u64) {
    // Clamp before the lookup so no input can match the `u64::MAX` "nothing cached" key.
    let second = second.min(LAST_DATE_SECOND);
    DATE.with(|cached| {
        let mut cached = cached.borrow_mut();
        if cached.0 != second {
            let at = UNIX_EPOCH + Duration::from_secs(second);
            let mut rendered = [0u8; DATE_LEN];
            let mut w = &mut rendered[..];
            let _ = write!(w, "{}", httpdate::HttpDate::from(at));
            *cached = (second, rendered);
        }
        dst.write_plain(&cached.1);
    });
}

// Port of hyper's HTTP/1.1 `Server::encode` (statuses 200..=599, non-CONNECT) writing straight
// into any `WireTarget` (`SliceTarget` / `AnswerSlab` arena or `Vec<u8>`) with Q24 custody.
pub(crate) fn encode_head_to(
    dst: &mut impl WireTarget,
    status: StatusCode,
    lines: &impl LineSet,
    groups: &mut NameGroups,
    body: BodyLen,
    head_method: bool,
    date_second: u64,
) -> Result<Head, Refused> {
    if status == StatusCode::OK {
        dst.write_plain(b"HTTP/1.1 200 OK\r\n");
    } else {
        dst.write_plain(b"HTTP/1.1 ");
        dst.write_plain(status.as_str().as_bytes());
        dst.write_plain(b" ");
        dst.write_plain(status.canonical_reason().unwrap_or("<none>").as_bytes());
        dst.write_plain(b"\r\n");
    }
    let bodiless = matches!(status.as_u16(), 204 | 304);
    // RFC 9110 §15.3.6: 205 Reset Content carries no content while keeping zero-length framing.
    let body = if status == StatusCode::RESET_CONTENT {
        BodyLen::None
    } else {
        body
    };
    let can_chunked = !head_method && !bodiless;
    let can_length = !bodiless;
    let implicit_zero = can_length && !head_method;

    let mut is_last = false;
    let mut wrote_len = false;
    let mut enc = Enc::Length(0);
    let mut allowed: Option<Vec<HeaderName>> = None;
    let mut wrote_date = false;
    let mut is_name_written = false;
    let mut must_write_chunked = false;
    let mut prev_len: Option<u64> = None;

    let all_lower = lines.all_lower();
    if !lines.maybe_dup() {
        for i in 0..lines.count() {
            let name = lines.name(i);
            let value = lines.value(i);
            match name.len() {
                4 if name.eq_ignore_ascii_case(b"date") => {
                    wrote_date = true;
                    dst.write_plain(b"date: ");
                    dst.write_plain(value);
                    dst.write_plain(b"\r\n");
                }
                7 if name.eq_ignore_ascii_case(b"trailer") => {
                    if !can_chunked {
                        continue;
                    }
                    dst.write_plain(b"trailer: ");
                    dst.write_plain(value);
                    dst.write_plain(b"\r\n");
                    if visible(value) {
                        let names = value
                            .split(|&b| b == b',')
                            .filter_map(|s| HeaderName::from_bytes(s.trim_ascii()).ok());
                        allowed.get_or_insert_with(Vec::new).extend(names);
                    }
                }
                10 if name.eq_ignore_ascii_case(b"connection") => {
                    if !is_last && has_token(value, "close") {
                        is_last = true;
                    }
                    dst.write_plain(b"connection: ");
                    dst.write_plain(value);
                    dst.write_plain(b"\r\n");
                }
                14 if name.eq_ignore_ascii_case(b"content-length") => {
                    if wrote_len {
                        return Err(Refused);
                    }
                    match body {
                        BodyLen::Known(known) => {
                            enc = Enc::Length(known);
                            dst.write_plain(b"content-length: ");
                            dst.write_plain(value);
                            dst.write_plain(b"\r\n");
                            wrote_len = true;
                        }
                        BodyLen::Unknown => match from_digits(value) {
                            Some(len) => {
                                enc = Enc::Length(len);
                                dst.write_plain(b"content-length: ");
                                dst.write_plain(value);
                                dst.write_plain(b"\r\n");
                                wrote_len = true;
                            }
                            None => return Err(Refused),
                        },
                        BodyLen::None => {
                            if head_method {
                                wrote_len = true;
                                dst.write_plain(b"content-length: ");
                                dst.write_plain(value);
                                dst.write_plain(b"\r\n");
                            }
                        }
                    }
                }
                17 if name.eq_ignore_ascii_case(b"transfer-encoding") => {
                    if wrote_len {
                        return Err(Refused);
                    }
                    if !can_chunked {
                        continue;
                    }
                    wrote_len = true;
                    enc = Enc::Chunked(None);
                    dst.write_plain(b"transfer-encoding: ");
                    dst.write_plain(value);
                    dst.write_plain(if !is_chunked(value) {
                        b", chunked\r\n"
                    } else {
                        b"\r\n"
                    });
                }
                _ => {
                    if all_lower {
                        dst.write_plain(name);
                    } else {
                        dst.write_lower(name);
                    }
                    dst.write_plain(b": ");
                    dst.write_secret(value);
                    dst.write_plain(b"\r\n");
                }
            }
        }
    } else {
        groups.build(lines.count(), |i| lines.name(i));
        for first in groups.firsts() {
            if is_name_written {
                dst.write_plain(if must_write_chunked {
                    b", chunked\r\n"
                } else {
                    b"\r\n"
                });
            }
            is_name_written = false;
            must_write_chunked = false;
            let name = lines.name(first);
            let (cl, te, conn, dt, tr) = match name.len() {
                4 if name.eq_ignore_ascii_case(b"date") => (false, false, false, true, false),
                7 if name.eq_ignore_ascii_case(b"trailer") => (false, false, false, false, true),
                10 if name.eq_ignore_ascii_case(b"connection") => {
                    (false, false, true, false, false)
                }
                14 if name.eq_ignore_ascii_case(b"content-length") => {
                    (true, false, false, false, false)
                }
                17 if name.eq_ignore_ascii_case(b"transfer-encoding") => {
                    (false, true, false, false, false)
                }
                _ => (false, false, false, false, false),
            };
            for k in groups.members(first) {
                let value = lines.value(k);
                if cl {
                    if wrote_len && !is_name_written {
                        return Err(Refused);
                    }
                    match body {
                        BodyLen::Known(known) => {
                            if !is_name_written {
                                enc = Enc::Length(known);
                                dst.write_plain(b"content-length: ");
                                dst.write_plain(value);
                                wrote_len = true;
                                is_name_written = true;
                            }
                            continue;
                        }
                        BodyLen::Unknown => match from_digits(value) {
                            Some(len) => {
                                if let Some(prev) = prev_len {
                                    if prev != len {
                                        return Err(Refused);
                                    }
                                    continue;
                                }
                                enc = Enc::Length(len);
                                dst.write_plain(b"content-length: ");
                                dst.write_plain(value);
                                wrote_len = true;
                                is_name_written = true;
                                prev_len = Some(len);
                                continue;
                            }
                            None => return Err(Refused),
                        },
                        BodyLen::None => {
                            if !head_method {
                                continue;
                            }
                        }
                    }
                    wrote_len = true;
                } else if te {
                    if wrote_len && !is_name_written {
                        return Err(Refused);
                    }
                    if !can_chunked {
                        continue;
                    }
                    wrote_len = true;
                    must_write_chunked = !is_chunked(value);
                    if !is_name_written {
                        enc = Enc::Chunked(None);
                        is_name_written = true;
                        dst.write_plain(b"transfer-encoding: ");
                    } else {
                        dst.write_plain(b", ");
                    }
                    dst.write_plain(value);
                    continue;
                } else if conn {
                    if !is_last && has_token(value, "close") {
                        is_last = true;
                    }
                    if !is_name_written {
                        is_name_written = true;
                        dst.write_plain(b"connection: ");
                    } else {
                        dst.write_plain(b", ");
                    }
                    dst.write_plain(value);
                    continue;
                } else if dt {
                    wrote_date = true;
                } else if tr {
                    if !can_chunked {
                        continue;
                    }
                    if !is_name_written {
                        is_name_written = true;
                        dst.write_plain(b"trailer: ");
                    } else {
                        dst.write_plain(b", ");
                    }
                    dst.write_plain(value);
                    if visible(value) {
                        let names = value
                            .split(|&b| b == b',')
                            .filter_map(|s| HeaderName::from_bytes(s.trim_ascii()).ok());
                        allowed.get_or_insert_with(Vec::new).extend(names);
                    }
                    continue;
                }
                // Lowercase header names to match hyper's wire encoding.
                if all_lower {
                    dst.write_plain(name);
                } else {
                    dst.write_lower(name);
                }
                dst.write_plain(b": ");
                dst.write_secret(value);
                dst.write_plain(b"\r\n");
            }
        }
        if is_name_written {
            dst.write_plain(if must_write_chunked {
                b", chunked\r\n"
            } else {
                b"\r\n"
            });
        }
    }
    if !wrote_len {
        enc = match body {
            BodyLen::Unknown if can_chunked => {
                dst.write_plain(b"transfer-encoding: chunked\r\n");
                Enc::Chunked(None)
            }
            BodyLen::Unknown => Enc::Length(0),
            BodyLen::None | BodyLen::Known(0) => {
                if implicit_zero {
                    dst.write_plain(b"content-length: 0\r\n");
                }
                Enc::Length(0)
            }
            BodyLen::Known(len) => {
                if can_length {
                    dst.write_plain(b"content-length: ");
                    push_u64_to(dst, len);
                    dst.write_plain(b"\r\n");
                    Enc::Length(len)
                } else {
                    Enc::Length(0)
                }
            }
        };
    }
    if !can_chunked {
        enc = Enc::Length(0);
    }
    if !wrote_date {
        dst.write_plain(b"date: ");
        date_to(dst, date_second);
        dst.write_plain(b"\r\n\r\n");
    } else {
        dst.write_plain(b"\r\n");
    }
    if let (Enc::Chunked(fields), Some(names)) = (&mut enc, allowed) {
        *fields = Some(names);
    }
    Ok(Head { enc, last: is_last })
}

// Convenience wrapper encoding into a `Vec<u8>` buffer.
pub(crate) fn encode_head(
    dst: &mut Vec<u8>,
    status: StatusCode,
    lines: &impl LineSet,
    groups: &mut NameGroups,
    body: BodyLen,
    head_method: bool,
    date_second: u64,
) -> Result<Head, Refused> {
    dst.clear();
    encode_head_to(dst, status, lines, groups, body, head_method, date_second)
}

fn needs_chunked_append(head: &[u8], spans: &[[u32; 4]]) -> bool {
    spans
        .iter()
        .rev()
        .find(|[at, len, ..]| {
            head.get(*at as usize..(*at + *len) as usize)
                .is_some_and(|n| n.eq_ignore_ascii_case(b"transfer-encoding"))
        })
        .is_some_and(|[.., at, len]| {
            let value = head
                .get(*at as usize..(*at + *len) as usize)
                .unwrap_or_default();
            !is_chunked(value)
        })
}

pub(crate) fn push_u64_to(dst: &mut impl WireTarget, mut n: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    dst.write_plain(&buf[i..]);
}

#[cfg(test)]
pub(crate) fn push_u64(dst: &mut Vec<u8>, n: u64) {
    push_u64_to(dst, n);
}

pub(crate) fn format_chunk_size(mut len: usize, buf: &mut [u8; 18]) -> &[u8] {
    let mut i = 16;
    buf[16] = b'\r';
    buf[17] = b'\n';
    loop {
        i -= 1;
        buf[i] = b"0123456789ABCDEF"[len & 15];
        len >>= 4;
        if len == 0 {
            break;
        }
    }
    &buf[i..]
}

pub(crate) fn chunk_size(dst: &mut Vec<u8>, len: usize) {
    let mut buf = [0u8; 18];
    dst.extend_from_slice(format_chunk_size(len, &mut buf));
}

// RFC 9110 §6.5.1 / hyper disallowed trailer fields.
fn trailer_field(name: &HeaderName) -> bool {
    use http::header::{
        AUTHORIZATION, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
        CONTENT_TYPE, HOST, MAX_FORWARDS, SET_COOKIE, TE, TRAILER, TRANSFER_ENCODING,
    };
    !matches!(
        *name,
        AUTHORIZATION
            | CACHE_CONTROL
            | CONTENT_ENCODING
            | CONTENT_LENGTH
            | CONTENT_RANGE
            | CONTENT_TYPE
            | HOST
            | MAX_FORWARDS
            | SET_COOKIE
            | TRAILER
            | TRANSFER_ENCODING
            | TE
    )
}

pub(crate) fn encode_trailers(
    dst: &mut Vec<u8>,
    allowed: &[HeaderName],
    trailers: &HeaderMap,
) -> bool {
    let mut wrote = false;
    for (name, value) in trailers {
        if allowed.contains(name) && trailer_field(name) {
            if !wrote {
                dst.clear();
                dst.extend_from_slice(b"0\r\n");
                wrote = true;
            }
            dst.extend_from_slice(name.as_str().as_bytes());
            dst.extend_from_slice(b": ");
            crate::fast::append_protected(dst, value.as_bytes());
            dst.extend_from_slice(b"\r\n");
        }
    }
    if !wrote {
        return false;
    }
    dst.extend_from_slice(b"\r\n");
    true
}
