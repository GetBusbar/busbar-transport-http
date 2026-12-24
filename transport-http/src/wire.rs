// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Conversion between `http` header types and SDK transport head/trailer records.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::typed::transport::{Head, HeadBuf, HeadWrite, Name, Value};
use busbar_plugin_sdk::typed::Full;
use http::{HeaderMap, HeaderName, HeaderValue};
use zeroize::Zeroize;

use crate::invalid;

const fn room(len: usize) -> usize {
    len + 24
}

fn lines_room(lines: &HeaderMap) -> usize {
    lines
        .iter()
        .map(|(name, value)| room(name.as_str().len() + value.len()))
        .sum()
}

/// RFC 9112 section 3.2: an HTTP/1 request never carries more than one `Host` field or one with
/// an invalid value, and an HTTP/1.1 request must carry it.
/// HTTP/2 has different authority rules and is not restricted here.
pub(crate) fn valid_request_host(parts: &http::request::Parts) -> bool {
    if parts.version == http::Version::HTTP_2 {
        return true;
    }
    let mut hosts = parts.headers.get_all(http::header::HOST).iter();
    let first = hosts.next();
    if hosts.next().is_some() {
        return false;
    }
    match first {
        Some(host) => crate::h1::host_value(host.as_bytes()),
        None => parts.version != http::Version::HTTP_11,
    }
}

fn request_line(parts: &http::request::Parts, tls: bool) -> (&str, Option<&str>, &str) {
    let target = parts
        .uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let host = parts
        .headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok());
    let authority = parts
        .uri
        .authority()
        .map(http::uri::Authority::as_str)
        .or(host);
    let scheme = parts
        .uri
        .scheme_str()
        .unwrap_or(if tls { "https" } else { "http" });
    (target, authority, scheme)
}

// The length of the one `cookie` value that stands for several, on an HTTP/2 request that has them.
fn joined_cookie_len(parts: &http::request::Parts) -> Option<usize> {
    if parts.version != http::Version::HTTP_2 {
        return None;
    }
    let mut lines = parts.headers.get_all(http::header::COOKIE).iter();
    let first = lines.next()?.len();
    let second = lines.next()?.len();
    Some(lines.fold(first + 2 + second, |len, line| len + 2 + line.len()))
}

// RFC 9113 section 8.2.3: HTTP/2 may split `cookie` into several fields, and they are joined with
// `; ` before they leave HTTP/2. The caller wipes the joined copy.
fn joined_cookie(parts: &http::request::Parts, len: usize) -> Vec<u8> {
    let mut joined = Vec::with_capacity(len);
    for (i, line) in parts
        .headers
        .get_all(http::header::COOKIE)
        .iter()
        .enumerate()
    {
        if i > 0 {
            joined.extend_from_slice(b"; ");
        }
        crate::fast::append_protected(&mut joined, line.as_bytes());
    }
    joined
}

// Omit `host` from PAIR records because authority already carries it.
pub(crate) fn write_request_head(
    w: &mut impl HeadWrite,
    parts: &http::request::Parts,
    tls: bool,
) -> Result<(), Full> {
    let (target, authority, scheme) = request_line(parts, tls);
    w.method(parts.method.as_str())?;
    w.path(target)?;
    if let Some(authority) = authority {
        w.authority(authority)?;
    }
    w.scheme(scheme)?;
    let cookie_len = joined_cookie_len(parts);
    let mut unwritten = cookie_len;
    for (name, value) in &parts.headers {
        if name == http::header::HOST {
            continue;
        }
        if cookie_len.is_some() && name == http::header::COOKIE {
            if let Some(len) = unwritten.take() {
                let mut joined = joined_cookie(parts, len);
                let put = w.pair(name.as_str(), &joined);
                joined.zeroize();
                put?;
            }
            continue;
        }
        w.pair(name.as_str(), value.as_bytes())?;
    }
    Ok(())
}

// Exact STREAM_HEAD record byte length so capacity probes avoid double-encoding.
pub(crate) fn request_head_record_size(parts: &http::request::Parts, tls: bool) -> Option<usize> {
    let (target, authority, scheme) = request_line(parts, tls);
    // STREAM_HEAD outer header (8) + StreamHead prefix (16).
    let mut total = 24usize
        .checked_add(HeadBuf::room(parts.method.as_str().len())?)?
        .checked_add(HeadBuf::room(target.len())?)?
        .checked_add(HeadBuf::room(scheme.len())?)?;
    if let Some(authority) = authority {
        total = total.checked_add(HeadBuf::room(authority.len())?)?;
    }
    let cookie_len = joined_cookie_len(parts);
    if let Some(len) = cookie_len {
        let pair = 8usize
            .checked_add(http::header::COOKIE.as_str().len())?
            .checked_add(len)?;
        total = total.checked_add(HeadBuf::room(pair)?)?;
    }
    for (name, value) in &parts.headers {
        if name == http::header::HOST || (cookie_len.is_some() && name == http::header::COOKIE) {
            continue;
        }
        let pair = 8usize
            .checked_add(name.as_str().len())?
            .checked_add(value.len())?;
        total = total.checked_add(HeadBuf::room(pair)?)?;
    }
    Some(total)
}

pub(crate) fn response_head(parts: &http::response::Parts) -> Result<HeadBuf, Full> {
    let mut w = HeadBuf::with_capacity(room(8) + lines_room(&parts.headers));
    write_response_head(&mut w, parts)?;
    Ok(w)
}

pub(crate) fn write_response_head(
    w: &mut impl HeadWrite,
    parts: &http::response::Parts,
) -> Result<(), Full> {
    w.status(u32::from(parts.status.as_u16()))?;
    for (name, value) in &parts.headers {
        w.pair(name.as_str(), value.as_bytes())?;
    }
    Ok(())
}

pub(crate) fn pairs(trailers: &HeaderMap) -> Result<HeadBuf, Full> {
    let mut w = HeadBuf::with_capacity(lines_room(trailers));
    write_pairs(&mut w, trailers)?;
    Ok(w)
}

pub(crate) fn write_pairs(w: &mut impl HeadWrite, trailers: &HeaderMap) -> Result<(), Full> {
    for (name, value) in trailers {
        w.pair(name.as_str(), value.as_bytes())?;
    }
    Ok(())
}

fn field(name: &str, value: &[u8]) -> Result<(HeaderName, HeaderValue), Fail> {
    let n = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| invalid("a head line's name is not an HTTP field name"))?;
    let v = HeaderValue::from_bytes(value)
        .map_err(|_| invalid("a head line's value holds a byte an HTTP field cannot carry"))?;
    Ok((n, v))
}

fn append_field(headers: &mut HeaderMap, name: HeaderName, value: HeaderValue) -> Result<(), Fail> {
    headers
        .try_append(name, value)
        .map_err(|_| invalid("too many HTTP header fields"))?;
    Ok(())
}

pub(crate) fn read_pairs(bytes: &[u8]) -> Result<HeaderMap, Fail> {
    let mut map = HeaderMap::new();
    for rec in Head::of(bytes).fields() {
        let rec = rec.map_err(|_| invalid("the trailers are not well-formed records"))?;
        if rec.name != Name::Pair {
            return Err(invalid("trailers carry PAIR records only"));
        }
        let (name, value) = rec
            .value
            .pair()
            .map_err(|_| invalid("a trailer record is not a pair"))?;
        let (n, v) = field(name, value)?;
        append_field(&mut map, n, v)?;
    }
    Ok(map)
}

pub(crate) struct ResponseHead {
    pub(crate) status: u16,
    pub(crate) headers: HeaderMap,
}

// Copy `bytes` once so every HeaderValue shares a slice of the single backing buffer.
pub(crate) fn read_response_head(bytes: &[u8]) -> Result<ResponseHead, Fail> {
    let mut status = None;
    let mut headers = HeaderMap::new();
    let copy = bytes::Bytes::copy_from_slice(bytes);
    for rec in Head::of(&copy).fields() {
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
                let n = HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| invalid("a head line's name is not an HTTP field name"))?;
                let v = HeaderValue::from_maybe_shared(copy.slice_ref(value)).map_err(|_| {
                    invalid("a head line's value holds a byte an HTTP field cannot carry")
                })?;
                append_field(&mut headers, n, v)?;
            }
            _ => {}
        }
    }
    let status = status.ok_or_else(|| invalid("a response head states no H_STATUS"))?;
    Ok(ResponseHead { status, headers })
}

pub(crate) struct RequestHead<'a> {
    pub(crate) method: http::Method,
    pub(crate) path: &'a [u8],
    pub(crate) authority: Option<&'a str>,
    pub(crate) scheme: Option<&'a str>,
    pub(crate) headers: HeaderMap,
    pub(crate) body_len: Option<u64>,
    pub(crate) sealed_queries: Vec<(&'a [u8], u32)>,
    pub(crate) host: Option<HeaderValue>,
}

// Placeholder byte for sealed slots; replaced with WIRE_SEALED before bytes leave the plugin.
const FILLER: u8 = b'x';

// Limit on the sealed header value bytes one request head may declare.
const SEALED_VALUES_MAX: usize = 1 << 20;

// Add a declared sealed value length to the head's running total; `None` once over the limit.
pub(crate) fn sealed_total(total: usize, len: u32) -> Option<usize> {
    total
        .checked_add(usize::try_from(len).ok()?)
        .filter(|&n| n <= SEALED_VALUES_MAX)
}

fn sealed<'a>(value: &Value<'a>) -> Result<(&'a [u8], u32), Fail> {
    value.sealed().ok_or_else(|| {
        invalid("a sealed head record is not a name length, a value length and a name")
    })
}

pub(crate) fn valid_sealed_query_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name
            .iter()
            .all(|&b| b > 0x20 && b < 0x7f && !matches!(b, b'#' | b'&' | b'=' | b'?'))
}

// The names a request's `connection` lines list: fields meant for one HTTP/1.1 hop.
fn connection_names(bytes: &[u8]) -> Vec<&[u8]> {
    Head::of(bytes)
        .fields()
        .map_while(Result::ok)
        .filter(|rec| rec.name == Name::Pair)
        .filter_map(|rec| rec.value.pair().ok())
        .filter(|(name, value)| {
            name.eq_ignore_ascii_case("connection") && crate::h1::visible(value)
        })
        .flat_map(|(_, value)| value.split(|&b| b == b','))
        .map(<[u8]>::trim_ascii)
        .collect()
}

// RFC 9113 section 8.2.2: connection-specific fields an HTTP/2 request must not carry.
fn one_hop(name: &HeaderName, listed: &[&[u8]]) -> bool {
    matches!(
        name.as_str(),
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
    ) || listed
        .iter()
        .any(|other| other.eq_ignore_ascii_case(name.as_str().as_bytes()))
}

// When `h2` is set, `host` and the fields HTTP/2 forbids are never inserted into `headers`. Hyper
// would otherwise remove them after this, and `HeaderMap::remove` swaps the last entry into the gap,
// which would reorder the sealed slots.
pub(crate) fn read_request_head(bytes: &[u8], h2: bool) -> Result<RequestHead<'_>, Fail> {
    let listed = if h2 {
        connection_names(bytes)
    } else {
        Vec::new()
    };
    let mut host = None;
    let mut method = None;
    let mut path = None;
    let mut authority = None;
    let mut scheme = None;
    let mut body_len = None;
    let mut headers = HeaderMap::new();
    let mut sealed_queries = Vec::new();
    let mut saw_sealed_pair = false;
    let mut sealed_bytes = 0;
    // Share one copy for all plain HeaderValues while keeping path/authority/scheme borrowed from `bytes`.
    let copy = bytes::Bytes::copy_from_slice(bytes);
    for (rec, kept) in Head::of(bytes).fields().zip(Head::of(&copy).fields()) {
        let rec = rec.map_err(|_| invalid("the head is not well-formed records"))?;
        match rec.name {
            // Request target precedes headers on the wire, so sealed queries must precede sealed headers.
            Name::SealedQuery => {
                if saw_sealed_pair {
                    return Err(invalid(
                        "a sealed query value is declared after a sealed header value",
                    ));
                }
                let (name, len) = sealed(&rec.value)?;
                if !valid_sealed_query_name(name) {
                    return Err(invalid(
                        "a sealed query's name holds a byte a query parameter name cannot carry",
                    ));
                }
                sealed_queries.push((name, len));
            }
            // Reject duplicate names for sealed headers because HeaderMap groups by first insertion order.
            Name::SealedPair => {
                let (name, len) = sealed(&rec.value)?;
                let name = HeaderName::from_bytes(name)
                    .map_err(|_| invalid("a sealed header's name is not a field name"))?;
                // Leaving a sealed line out would renumber every slot after it.
                if h2 && (name == http::header::TE || one_hop(&name, &listed)) {
                    return Err(invalid(
                        "a sealed header's name is one HTTP/2 does not carry",
                    ));
                }
                if headers.contains_key(&name) {
                    return Err(invalid(
                        "a sealed header's name repeats a line already in the head",
                    ));
                }
                sealed_bytes = sealed_total(sealed_bytes, len)
                    .ok_or_else(|| invalid("a sealed value is too long"))?;
                let filler = vec![
                    FILLER;
                    usize::try_from(len)
                        .map_err(|_| invalid("a sealed value is too long"))?
                ];
                let mut value = HeaderValue::from_maybe_shared(bytes::Bytes::from(filler))
                    .map_err(|_| invalid("a sealed value is too long"))?;
                value.set_sensitive(true);
                append_field(&mut headers, name, value)?;
                saw_sealed_pair = true;
            }
            Name::Method => {
                let m = rec
                    .value
                    .text()
                    .map_err(|_| invalid("H_METHOD is not text"))?;
                method = Some(
                    http::Method::from_bytes(m.as_bytes())
                        .map_err(|_| invalid("H_METHOD is not an HTTP method"))?,
                );
            }
            Name::Path => path = Some(rec.value.bytes()),
            Name::Authority => {
                authority = Some(
                    rec.value
                        .text()
                        .map_err(|_| invalid("H_AUTHORITY is not text"))?,
                );
            }
            Name::Scheme => {
                scheme = Some(
                    rec.value
                        .text()
                        .map_err(|_| invalid("H_SCHEME is not text"))?,
                );
            }
            Name::BodyLen => {
                body_len = Some(
                    rec.value
                        .number()
                        .map_err(|_| invalid("H_BODY_LEN is not a length record"))?,
                );
            }
            Name::Pair => {
                let (name, value) = rec
                    .value
                    .pair()
                    .map_err(|_| invalid("a head line is not a pair"))?;
                let n = HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| invalid("a head line's name is not an HTTP field name"))?;
                let shared = match kept.as_ref().ok().and_then(|k| k.value.pair().ok()) {
                    Some((_, kept)) => copy.slice_ref(kept),
                    None => bytes::Bytes::copy_from_slice(value),
                };
                let v = HeaderValue::from_maybe_shared(shared).map_err(|_| {
                    invalid("a head line's value holds a byte an HTTP field cannot carry")
                })?;
                if h2 {
                    if n == http::header::HOST {
                        host = Some(v);
                        continue;
                    }
                    if one_hop(&n, &listed) || (n == http::header::TE && v != "trailers") {
                        continue;
                    }
                }
                if saw_sealed_pair && headers.get(&n).is_some_and(HeaderValue::is_sensitive) {
                    return Err(invalid("a plain line repeats a sealed header's name"));
                }
                append_field(&mut headers, n, v)?;
            }
            _ => {}
        }
    }
    Ok(RequestHead {
        method: method.ok_or_else(|| invalid("a request head states no H_METHOD"))?,
        path: path.ok_or_else(|| invalid("a request head states no H_PATH"))?,
        authority,
        scheme,
        headers,
        body_len,
        sealed_queries,
        host,
    })
}

// Appends sealed query fillers (`name=<filler>`) and returns `(offset, len)` spans in slot order,
// or `None` before the target would grow past the length an HTTP target can have.
pub(crate) fn try_seal_target<'a>(
    target: &mut Vec<u8>,
    queries: impl ExactSizeIterator<Item = (&'a [u8], u32)>,
) -> Option<Vec<(u32, u32)>> {
    if queries.len() == 0 {
        return Some(Vec::new());
    }
    let mut spans = Vec::with_capacity(queries.len());
    let mut has_query = target.contains(&b'?');
    for (name, len) in queries {
        // Two separators: `?` or `&` before the name, `=` after it.
        let end = target
            .len()
            .checked_add(name.len())?
            .checked_add(2)?
            .checked_add(usize::try_from(len).ok()?)?;
        if end > crate::h1::TARGET_MAX {
            return None;
        }
        target.push(if has_query { b'&' } else { b'?' });
        has_query = true;
        target.extend_from_slice(name);
        target.push(b'=');
        spans.push((u32::try_from(target.len()).ok()?, len));
        target.resize(end, FILLER);
    }
    Some(spans)
}

#[cfg(test)]
pub(crate) fn seal_target<'a>(
    target: &mut Vec<u8>,
    queries: impl ExactSizeIterator<Item = (&'a [u8], u32)>,
) -> Vec<(u32, u32)> {
    try_seal_target(target, queries).unwrap_or_default()
}
