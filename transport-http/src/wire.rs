// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Heads and trailers between hyper's types and the transport kind's records (IF §3, §8.7): nested head records
//! (H_METHOD, H_PATH, H_AUTHORITY, H_SCHEME or H_STATUS, then PAIR*, plus the core-written H_BUDGET_NS and
//! H_BODY_LEN on a dial) and PAIR trailers.

use busbar_plugin_abi::fail::{refused::R_INVALID, Fail};
use busbar_plugin_abi::records::{tag as generic, Full, Records, Reply, U32Rec, U64Rec, Writer};
use http::{HeaderMap, HeaderName, HeaderValue};

fn invalid(text: &'static str) -> Fail {
    Fail::refused_because(R_INVALID, text)
}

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

/// The head of an accepted request, as STREAM_HEAD's nested records, in a buffer of its own (allocated once,
/// at its size). The session writes them straight into its answer instead ([`write_request_head`]).
#[cfg(test)]
pub(crate) fn request_head(parts: &http::request::Parts, tls: bool) -> Result<Reply, Full> {
    let (target, authority, scheme) = request_line(parts, tls);
    let mut w = Reply::with_capacity(
        room(parts.method.as_str().len())
            + room(target.len())
            + room(authority.map_or(0, str::len))
            + room(scheme.len())
            + lines_room(&parts.headers),
    );
    write_request_head(&mut w, parts, tls)?;
    Ok(w)
}

/// Writes the head of an accepted request as STREAM_HEAD's nested records. `tls` = the conn came in over TLS
/// (the scheme an HTTP/1.1 head does not carry). Every field line but `host` (the authority carries it) is a
/// PAIR.
pub(crate) fn write_request_head(
    w: &mut impl Writer,
    parts: &http::request::Parts,
    tls: bool,
) -> Result<(), Full> {
    let (target, authority, scheme) = request_line(parts, tls);
    w.put_text(generic::H_METHOD, parts.method.as_str())?;
    w.put_text(generic::H_PATH, target)?;
    if let Some(authority) = authority {
        w.put_text(generic::H_AUTHORITY, authority)?;
    }
    w.put_text(generic::H_SCHEME, scheme)?;
    for (name, value) in &parts.headers {
        if name == http::header::HOST {
            continue;
        }
        w.put_pair(generic::PAIR, name.as_str(), value.as_bytes())?;
    }
    Ok(())
}

/// The head of a dialled exchange's response: H_STATUS then every field line as a PAIR.
pub(crate) fn response_head(parts: &http::response::Parts) -> Result<Reply, Full> {
    let mut w = Reply::with_capacity(room(8) + lines_room(&parts.headers));
    w.put_pod(
        generic::H_STATUS,
        &U32Rec {
            value: u32::from(parts.status.as_u16()),
            _r: 0,
        },
    )?;
    for (name, value) in &parts.headers {
        w.put_pair(generic::PAIR, name.as_str(), value.as_bytes())?;
    }
    Ok(w)
}

/// Trailers as PAIR records.
pub(crate) fn pairs(trailers: &HeaderMap) -> Result<Reply, Full> {
    let mut w = Reply::with_capacity(lines_room(trailers));
    for (name, value) in trailers {
        w.put_pair(generic::PAIR, name.as_str(), value.as_bytes())?;
    }
    Ok(w)
}

/// One PAIR record read as a header line, refused when its name or value is not one this wire can carry.
fn field(name: &str, value: &[u8]) -> Result<(HeaderName, HeaderValue), Fail> {
    let n = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| invalid("a head line's name is not an HTTP field name"))?;
    let v = HeaderValue::from_bytes(value)
        .map_err(|_| invalid("a head line's value holds a byte an HTTP field cannot carry"))?;
    Ok((n, v))
}

/// PAIR records (a trailers piece) as a header map.
pub(crate) fn read_pairs(bytes: &[u8]) -> Result<HeaderMap, Fail> {
    let mut map = HeaderMap::new();
    for rec in Records::new(bytes) {
        let rec = rec.map_err(|_| invalid("the trailers are not well-formed records"))?;
        if rec.tag != generic::PAIR {
            return Err(invalid("trailers carry PAIR records only"));
        }
        let (name, value) = rec
            .pair()
            .map_err(|_| invalid("a trailer record is not a pair"))?;
        let (n, v) = field(name, value)?;
        map.append(n, v);
    }
    Ok(map)
}

/// The head core wrote for a response to an accepted request (`emit(E_HEAD)`, ROLE_SERVER): H_STATUS and the
/// the response lines core supplied.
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
    for rec in Records::new(&copy) {
        let rec = rec.map_err(|_| invalid("the head is not well-formed records"))?;
        match rec.tag {
            generic::H_STATUS => {
                let s: U32Rec = rec
                    .pod()
                    .map_err(|_| invalid("H_STATUS is not a status record"))?;
                status = Some(u16::try_from(s.value).map_err(|_| invalid("status out of range"))?);
            }
            generic::PAIR => {
                let (name, value) = rec
                    .pair()
                    .map_err(|_| invalid("a head line is not a pair"))?;
                let n = HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| invalid("a head line's name is not an HTTP field name"))?;
                // `value` is read from the copy: a view of it, no block of its own.
                let v = HeaderValue::from_maybe_shared(copy.slice_ref(value)).map_err(|_| {
                    invalid("a head line's value holds a byte an HTTP field cannot carry")
                })?;
                headers.append(n, v);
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
    /// How many sealed header values the head declares (slots after the queries', in line order). Each
    /// is in `headers` as a filler of the value's length, marked sensitive: the serializer writes no byte
    /// of it and marks its place.
    pub(crate) sealed_pairs: u32,
    /// The `host` line, when it was kept aside (`drop_host`).
    pub(crate) host: Option<HeaderValue>,
}

/// The byte a sealed value's filler is made of. It never reaches the wire and says nothing about the value.
const FILLER: u8 = b'x';

/// H_SEALED_PAIR and H_SEALED_QUERY (head vocabulary, core-written, a dial's head only): a header line or a
/// query pair whose value core writes itself. Body: `{ name_len: u32, len: u32 }` then the name. The slot of
/// each is its position among the sealed records of the head. ASSUMED numbers (beside H_BUDGET_NS 0x0025 and
/// H_BODY_LEN 0x0026) and layout, until the head vocabulary of the contract states them.
pub(crate) const H_SEALED_PAIR: u16 = 0x0027;
pub(crate) const H_SEALED_QUERY: u16 = 0x0028;

/// Reads a sealed record's body: the name and the sealed value's length.
fn sealed(body: &[u8]) -> Result<(&[u8], u32), Fail> {
    let bad = || invalid("a sealed head record is not a name length, a value length and a name");
    let fixed = body.get(..8).ok_or_else(bad)?;
    let name_len = u32::from_le_bytes([fixed[0], fixed[1], fixed[2], fixed[3]]);
    let len = u32::from_le_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
    let name = body
        .get(8..)
        .filter(|name| u32::try_from(name.len()).is_ok_and(|n| n == name_len))
        .ok_or_else(bad)?;
    if name.is_empty() || len == 0 {
        return Err(bad());
    }
    Ok((name, len))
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
    let mut sealed_pairs = 0u32;
    for rec in Records::new(bytes) {
        let rec = rec.map_err(|_| invalid("the head is not well-formed records"))?;
        match rec.tag {
            // The wire carries the target before the lines, and sealed slots are covered in slot order
            // (rule L9): a sealed query after a sealed line could never be covered in order.
            H_SEALED_QUERY => {
                if sealed_pairs != 0 {
                    return Err(invalid(
                        "a sealed query value is declared after a sealed header value",
                    ));
                }
                sealed_queries.push(sealed(rec.body)?);
            }
            // The serializer writes lines in the order of their names' first appearance: a sealed line
            // whose name already appeared would be written before the sealed lines declared ahead of it.
            H_SEALED_PAIR => {
                let (name, len) = sealed(rec.body)?;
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
                let mut value = HeaderValue::from_bytes(&filler)
                    .map_err(|_| invalid("a sealed value is too long"))?;
                value.set_sensitive(true);
                headers.append(name, value);
                sealed_pairs += 1;
            }
            generic::PAIR if sealed_pairs != 0 => {
                // A plain line after a sealed one: accepted only under a name not yet in the head, for
                // the same ordering reason.
                let (name, value) = rec
                    .pair()
                    .map_err(|_| invalid("a head line is not a pair"))?;
                let (n, v) = field(name, value)?;
                if drop_host && n == http::header::HOST {
                    host = Some(v);
                    continue;
                }
                if headers.get(&n).is_some_and(HeaderValue::is_sensitive) {
                    return Err(invalid("a plain line repeats a sealed header's name"));
                }
                headers.append(n, v);
            }
            generic::H_METHOD => {
                let m = rec.text().map_err(|_| invalid("H_METHOD is not text"))?;
                method = Some(
                    http::Method::from_bytes(m.as_bytes())
                        .map_err(|_| invalid("H_METHOD is not an HTTP method"))?,
                );
            }
            generic::H_PATH => path = Some(rec.body),
            generic::H_AUTHORITY => {
                authority = Some(rec.text().map_err(|_| invalid("H_AUTHORITY is not text"))?);
            }
            generic::H_SCHEME => {
                scheme = Some(rec.text().map_err(|_| invalid("H_SCHEME is not text"))?);
            }
            generic::H_BODY_LEN => {
                let n: U64Rec = rec
                    .pod()
                    .map_err(|_| invalid("H_BODY_LEN is not a length record"))?;
                body_len = Some(n.value);
            }
            generic::PAIR => {
                let (name, value) = rec
                    .pair()
                    .map_err(|_| invalid("a head line is not a pair"))?;
                let (n, v) = field(name, value)?;
                if drop_host && n == http::header::HOST {
                    host = Some(v);
                    continue;
                }
                headers.append(n, v);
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
        sealed_pairs,
        host,
    })
}

/// Appends the sealed query pairs to an encoded target, each as `name=` and a filler of the value's
/// length, and returns where each filler sits (offset and length in the target), in slot order.
pub(crate) fn seal_target(target: &mut Vec<u8>, queries: &[(&[u8], u32)]) -> Vec<(u32, u32)> {
    let mut spans = Vec::with_capacity(queries.len());
    let mut has_query = target.contains(&b'?');
    for (name, len) in queries {
        target.push(if has_query { b'&' } else { b'?' });
        has_query = true;
        target.extend_from_slice(name);
        target.push(b'=');
        let at = u32::try_from(target.len()).unwrap_or(u32::MAX);
        target.resize(target.len() + *len as usize, FILLER);
        spans.push((at, *len));
    }
    spans
}
