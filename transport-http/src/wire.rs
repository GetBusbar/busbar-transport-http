// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Heads and trailers between hyper's types and the transport kind's records (IF §3, §8.7): nested head records
//! (H_METHOD, H_PATH, H_AUTHORITY, H_SCHEME or H_STATUS, then PAIR*, plus the core-written H_BUDGET_NS and
//! H_BODY_LEN on a dial) and PAIR trailers.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::typed::transport::{Head, HeadBuf, HeadWrite, Name, Value};
use busbar_plugin_sdk::typed::Full;
use http::{HeaderMap, HeaderName, HeaderValue};

use crate::invalid;

/// Room for one record of `len` body bytes: its head, a pair's prefix and the padding to the next record.
const fn room(len: usize) -> usize {
    len + 24
}

/// Room for every line of `lines` as a PAIR, so the buffer a head is written into is allocated once.
fn lines_room(lines: &HeaderMap) -> usize {
    lines
        .iter()
        .map(|(name, value)| room(name.as_str().len() + value.len()))
        .sum()
}

/// RFC 9112 §3.2: an HTTP/1.1 request must carry exactly one `Host` header field.
/// HTTP/1.0 and HTTP/2 have different authority rules and are not restricted here.
pub(crate) fn valid_request_host(parts: &http::request::Parts) -> bool {
    parts.version != http::Version::HTTP_11
        || parts.headers.get_all(http::header::HOST).iter().count() == 1
}

/// The target, authority and scheme of an accepted request's head.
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

/// Writes the head of an accepted request as STREAM_HEAD's nested records. `tls` = the conn came in over TLS
/// (the scheme an HTTP/1.1 head does not carry). Every field line but `host` (the authority carries it) is a
/// PAIR.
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
    for (name, value) in &parts.headers {
        if name == http::header::HOST {
            continue;
        }
        w.pair(name.as_str(), value.as_bytes())?;
    }
    Ok(())
}

/// Exact byte length of the `STREAM_HEAD` record [`write_request_head`] emits, computed arithmetically
/// so capacity checks do not encode the request head twice.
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
    for (name, value) in &parts.headers {
        if name == http::header::HOST {
            continue;
        }
        let pair = 8usize
            .checked_add(name.as_str().len())?
            .checked_add(value.len())?;
        total = total.checked_add(HeadBuf::room(pair)?)?;
    }
    Some(total)
}

/// The head of a dialled exchange's response: H_STATUS then every field line as a PAIR.
pub(crate) fn response_head(parts: &http::response::Parts) -> Result<HeadBuf, Full> {
    let mut w = HeadBuf::with_capacity(room(8) + lines_room(&parts.headers));
    write_response_head(&mut w, parts)?;
    Ok(w)
}

/// Writes a response head into any head writer.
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

/// Trailers as PAIR records.
pub(crate) fn pairs(trailers: &HeaderMap) -> Result<HeadBuf, Full> {
    let mut w = HeadBuf::with_capacity(lines_room(trailers));
    write_pairs(&mut w, trailers)?;
    Ok(w)
}

/// Writes trailers into any head writer.
pub(crate) fn write_pairs(w: &mut impl HeadWrite, trailers: &HeaderMap) -> Result<(), Full> {
    for (name, value) in trailers {
        w.pair(name.as_str(), value.as_bytes())?;
    }
    Ok(())
}

/// One PAIR record read as a header line, refused when its name or value is not one this wire can carry.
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

/// PAIR records (a trailers piece) as a header map.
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

/// The head core wrote for a response to an accepted request (`emit(E_HEAD)`, ROLE_SERVER): H_STATUS and the
/// response lines core supplied.
pub(crate) struct ResponseHead {
    pub(crate) status: u16,
    pub(crate) headers: HeaderMap,
}

/// Reads `bytes` as a response head. The head is copied once, and every line's value is a view of that one
/// copy (one block for all the values, not one per line); the name of a line outside the standard names
/// is its own.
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
                // `value` is read from the copy: a view of it, no block of its own.
                let v = HeaderValue::from_maybe_shared(copy.slice_ref(value)).map_err(|_| {
                    invalid("a head line's value holds a byte an HTTP field cannot carry")
                })?;
                append_field(&mut headers, n, v)?;
            }
            // H_BUDGET_NS and H_BODY_LEN are a dial's facts; a response head carries neither.
            _ => {}
        }
    }
    let status = status.ok_or_else(|| invalid("a response head states no H_STATUS"))?;
    Ok(ResponseHead { status, headers })
}

/// The head core wrote for a dialled request (`emit(E_HEAD)`, ROLE_CLIENT), already merged with the offer's
/// default lines and signed.
pub(crate) struct RequestHead<'a> {
    pub(crate) method: http::Method,
    pub(crate) path: &'a [u8],
    pub(crate) authority: Option<&'a str>,
    pub(crate) scheme: Option<&'a str>,
    pub(crate) headers: HeaderMap,
    pub(crate) body_len: Option<u64>,
    /// Sealed query pairs, in slot order (slots 0..): the percent-encoded name and the value's length.
    pub(crate) sealed_queries: Vec<(&'a [u8], u32)>,
    /// The `host` line, when it was kept aside (`drop_host`).
    pub(crate) host: Option<HeaderValue>,
}

/// The byte a sealed value's filler is made of. It never reaches the wire and says nothing about the value.
const FILLER: u8 = b'x';

/// Reads a sealed record: the name and the sealed value's length.
fn sealed<'a>(value: &Value<'a>) -> Result<(&'a [u8], u32), Fail> {
    value.sealed().ok_or_else(|| {
        invalid("a sealed head record is not a name length, a value length and a name")
    })
}

/// Reads `bytes` as a dialled request's head. The path, authority and scheme are lent from `bytes`.
/// `drop_host`: the wire states the authority itself (HTTP/2): a `host` line is kept aside, never among the
/// lines. (It is not removed afterwards: removing a line moves the last line into its place, which would
/// reorder the sealed lines, and sealed slots are covered in the order the engine declared them.)
pub(crate) fn read_request_head(bytes: &[u8], drop_host: bool) -> Result<RequestHead<'_>, Fail> {
    let mut host = None;
    let mut method = None;
    let mut path = None;
    let mut authority = None;
    let mut scheme = None;
    let mut body_len = None;
    let mut headers = HeaderMap::new();
    let mut sealed_queries = Vec::new();
    let mut saw_sealed_pair = false;
    // The head is copied once, and every plain line's value is a view of that one copy (as in
    // `read_response_head`); the path, authority and scheme stay lent from `bytes`. Both walks read the
    // same records in the same order.
    let copy = bytes::Bytes::copy_from_slice(bytes);
    for (rec, kept) in Head::of(bytes).fields().zip(Head::of(&copy).fields()) {
        let rec = rec.map_err(|_| invalid("the head is not well-formed records"))?;
        match rec.name {
            // The wire carries the target before the lines, and sealed slots are covered in slot order
            // (rule L9): a sealed query after a sealed line could never be covered in order.
            Name::SealedQuery => {
                if saw_sealed_pair {
                    return Err(invalid(
                        "a sealed query value is declared after a sealed header value",
                    ));
                }
                sealed_queries.push(sealed(&rec.value)?);
            }
            // The serializer writes lines in the order of their names' first appearance: a sealed line
            // whose name already appeared would be written before the sealed lines declared ahead of it.
            Name::SealedPair => {
                let (name, len) = sealed(&rec.value)?;
                let name = HeaderName::from_bytes(name)
                    .map_err(|_| invalid("a sealed header's name is not a field name"))?;
                if headers.contains_key(&name) {
                    return Err(invalid(
                        "a sealed header's name repeats a line already in the head",
                    ));
                }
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
                if drop_host && n == http::header::HOST {
                    host = Some(v);
                    continue;
                }
                if saw_sealed_pair && headers.get(&n).is_some_and(HeaderValue::is_sensitive) {
                    return Err(invalid("a plain line repeats a sealed header's name"));
                }
                append_field(&mut headers, n, v)?;
            }
            // H_BUDGET_NS is the exchange's deadline: core enforces it; this wire states no deadline line.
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

/// Appends the sealed query pairs to an encoded target, each as `name=` and a filler of the value's
/// length, and returns where each filler sits (offset and length in the target), in slot order.
pub(crate) fn seal_target<'a>(
    target: &mut Vec<u8>,
    queries: impl ExactSizeIterator<Item = (&'a [u8], u32)>,
) -> Vec<(u32, u32)> {
    if queries.len() == 0 {
        return Vec::new();
    }
    let mut spans = Vec::with_capacity(queries.len());
    let mut has_query = target.contains(&b'?');
    for (name, len) in queries {
        target.push(if has_query { b'&' } else { b'?' });
        has_query = true;
        target.extend_from_slice(name);
        target.push(b'=');
        let at = u32::try_from(target.len()).unwrap_or(u32::MAX);
        target.resize(target.len() + len as usize, FILLER);
        spans.push((at, len));
    }
    spans
}
