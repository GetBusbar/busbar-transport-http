// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Heads and trailers between hyper's types and the transport kind's records (IF §3, §8.7): nested head records
//! (H_METHOD, H_PATH, H_AUTHORITY, H_SCHEME or H_STATUS, then PAIR*, plus the core-written H_BUDGET_NS and
//! H_BODY_LEN on a dial) and PAIR trailers.

use busbar_plugin_abi::fail::{refused::R_INVALID, Fail};
use busbar_plugin_abi::records::{tag as generic, Full, Records, Reply, U32Rec, U64Rec, Writer};
use http::{HeaderMap, HeaderName, HeaderValue};

fn invalid(text: impl Into<std::borrow::Cow<'static, str>>) -> Fail {
    Fail::refused_because(R_INVALID, text)
}

/// The head of an accepted request, as STREAM_HEAD's nested records. `tls` = the conn came in over TLS (the
/// scheme an HTTP/1.1 head does not carry). Every field line but `host` (the authority carries it) is a PAIR.
pub(crate) fn request_head(parts: &http::request::Parts, tls: bool) -> Result<Reply, Full> {
    let mut w = Reply::new();
    w.put_text(generic::H_METHOD, parts.method.as_str())?;
    let target = parts
        .uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    w.put_text(generic::H_PATH, target)?;
    let host = parts
        .headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok());
    let authority = parts
        .uri
        .authority()
        .map(http::uri::Authority::as_str)
        .or(host);
    if let Some(authority) = authority {
        w.put_text(generic::H_AUTHORITY, authority)?;
    }
    let scheme = parts
        .uri
        .scheme_str()
        .unwrap_or(if tls { "https" } else { "http" });
    w.put_text(generic::H_SCHEME, scheme)?;
    for (name, value) in &parts.headers {
        if name == http::header::HOST {
            continue;
        }
        w.put_pair(generic::PAIR, name.as_str(), value.as_bytes())?;
    }
    Ok(w)
}

/// The head of a dialled exchange's response: H_STATUS then every field line as a PAIR.
pub(crate) fn response_head(parts: &http::response::Parts) -> Result<Reply, Full> {
    let mut w = Reply::new();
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
    let mut w = Reply::new();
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
/// plane's lines.
pub(crate) struct ResponseHead {
    pub(crate) status: u16,
    pub(crate) headers: HeaderMap,
}

/// Reads `bytes` as a response head.
pub(crate) fn read_response_head(bytes: &[u8]) -> Result<ResponseHead, Fail> {
    let mut status = None;
    let mut headers = HeaderMap::new();
    for rec in Records::new(bytes) {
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
                let (n, v) = field(name, value)?;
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
pub(crate) struct RequestHead {
    pub(crate) method: http::Method,
    pub(crate) path: Vec<u8>,
    pub(crate) authority: Option<String>,
    pub(crate) scheme: Option<String>,
    pub(crate) headers: HeaderMap,
    pub(crate) body_len: Option<u64>,
}

/// Reads `bytes` as a dialled request's head.
pub(crate) fn read_request_head(bytes: &[u8]) -> Result<RequestHead, Fail> {
    let mut method = None;
    let mut path = None;
    let mut authority = None;
    let mut scheme = None;
    let mut body_len = None;
    let mut headers = HeaderMap::new();
    for rec in Records::new(bytes) {
        let rec = rec.map_err(|_| invalid("the head is not well-formed records"))?;
        match rec.tag {
            generic::H_METHOD => {
                let m = rec.text().map_err(|_| invalid("H_METHOD is not text"))?;
                method = Some(
                    http::Method::from_bytes(m.as_bytes())
                        .map_err(|_| invalid("H_METHOD is not an HTTP method"))?,
                );
            }
            generic::H_PATH => path = Some(rec.body.to_vec()),
            generic::H_AUTHORITY => {
                authority = Some(
                    rec.text()
                        .map_err(|_| invalid("H_AUTHORITY is not text"))?
                        .to_owned(),
                );
            }
            generic::H_SCHEME => {
                scheme = Some(
                    rec.text()
                        .map_err(|_| invalid("H_SCHEME is not text"))?
                        .to_ascii_lowercase(),
                );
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
    })
}
