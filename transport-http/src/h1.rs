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

const TCHAR_LUT: [bool; 256] = {
    let mut lut = [false; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        lut[b] = c.is_ascii_alphanumeric()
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
            );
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

pub(crate) fn field_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= NAME_LEN_MAX
        && name.iter().all(|&b| TCHAR_LUT[usize::from(b)])
}

pub(crate) fn field_value(value: &[u8]) -> bool {
    value.iter().all(|&b| FIELD_VALUE_LUT[usize::from(b)])
}

// Bytes of the RFC 9110 section 7.2 `Host` grammar (`uri-host [ ":" port ]`); empty is allowed.
pub(crate) fn host_value(value: &[u8]) -> bool {
    value.iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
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
                    | b':'
                    | b'['
                    | b']'
            )
    })
}

// Origin-form targets that `http::uri::PathAndQuery` accepts verbatim without re-encoding.
pub(crate) fn plain_target(path: &[u8]) -> bool {
    path.len() <= TARGET_MAX
        && path.first() == Some(&b'/')
        && path.iter().all(|&b| PLAIN_TARGET_LUT[usize::from(b)])
}

pub(crate) type ReqLine = ((u16, u16), (u16, u16));

pub(crate) struct Request {
    method: (u16, u16),
    path: (u16, u16),
    host: Option<(u16, u16)>,
    head_len: usize,
    pub(crate) head_method: bool,
    pub(crate) te_trailers: bool,
}

impl Request {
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
        w.method(ascii(at(bytes, self.method)))?;
        w.path(ascii(at(bytes, self.path)))?;
        if let Some(host) = self.host {
            w.authority(ascii(at(bytes, host)))?;
        }
        w.scheme(if tls { "https" } else { "http" })?;
        groups.build(lines.len(), |i| at(bytes, lines[i].0));
        for first in groups.firsts() {
            let name = at(bytes, lines[first].0);
            if name.len() == 4 && name.eq_ignore_ascii_case(b"host") {
                continue;
            }
            let mut lowered = [0u8; NAME_MAX];
            let lowered = &mut lowered[..name.len()];
            lowered.copy_from_slice(name);
            lowered.make_ascii_lowercase();
            let lowered = ascii(lowered);
            for i in groups.members(first) {
                w.pair(lowered, at(bytes, lines[i].1))?;
            }
        }
        Ok(())
    }

    // Exact STREAM_HEAD byte length so capacity probes avoid double-encoding.
    pub(crate) fn head_record_size(&self, bytes: &[u8], lines: &[ReqLine]) -> Option<usize> {
        // STREAM_HEAD outer header (8) + StreamHead prefix (16) + H_SCHEME ("http"/"https", both 16).
        let mut total = 24usize
            .checked_add(HeadBuf::room(usize::from(self.method.1))?)?
            .checked_add(HeadBuf::room(usize::from(self.path.1))?)?
            .checked_add(16)?;
        if let Some((_, len)) = self.host {
            total = total.checked_add(HeadBuf::room(usize::from(len))?)?;
        }
        for &(name, value) in lines {
            if name.1 == 4 && at(bytes, name).eq_ignore_ascii_case(b"host") {
                continue;
            }
            let pair = 8usize
                .checked_add(usize::from(name.1))?
                .checked_add(usize::from(value.1))?;
            total = total.checked_add(HeadBuf::room(pair)?)?;
        }
        Some(total)
    }
}

// Parse a single complete keep-alive HTTP/1.1 request into a caller-reused header span buffer;
// returns `None` to fall back to hyper.
pub(crate) fn parse_request_into(bytes: &[u8], lines: &mut Vec<ReqLine>) -> Option<Request> {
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
    let (method, path) = (req.method?, req.path?);
    if req.version != Some(1) || method == "CONNECT" || !plain_target(path.as_bytes()) {
        return None;
    }
    let mut taken = Request {
        method: span(bytes, method.as_bytes()),
        path: span(bytes, path.as_bytes()),
        host: None,
        head_len,
        head_method: method == "HEAD",
        te_trailers: false,
    };
    let mut length = None;
    let mut seen_host = false;
    for h in req.headers.iter() {
        let (name, value) = (h.name.as_bytes(), h.value);
        if name.len() > NAME_MAX || !name.iter().all(|&b| FAST_NAME_LUT[usize::from(b)]) {
            return None;
        }
        match name.len() {
            2 if name.eq_ignore_ascii_case(b"te") => {
                if has_token(value, "trailers") {
                    taken.te_trailers = true;
                }
            }
            4 if name.eq_ignore_ascii_case(b"host") => {
                if seen_host {
                    return None;
                }
                seen_host = true;
                if !host_value(value) {
                    return None;
                }
                taken.host = Some(span(bytes, value));
            }
            6 if name.eq_ignore_ascii_case(b"expect") => return None,
            7 if name.eq_ignore_ascii_case(b"upgrade") => return None,
            10 if name.eq_ignore_ascii_case(b"connection") => {
                if has_token(value, "close") {
                    return None;
                }
            }
            14 if name.eq_ignore_ascii_case(b"content-length") => {
                if length.is_some() {
                    return None;
                }
                length = Some(from_digits(value)?);
            }
            17 if name.eq_ignore_ascii_case(b"transfer-encoding") => return None,
            _ => {}
        }
        lines.push((span(bytes, name), span(bytes, value)));
    }
    if !seen_host {
        return None;
    }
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
}

pub(crate) trait LineSet {
    fn count(&self) -> usize;
    fn name(&self, i: usize) -> &[u8];
    fn value(&self, i: usize) -> &[u8];
}

pub(crate) struct HeadLines<'a> {
    pub(crate) head: &'a [u8],
    pub(crate) spans: &'a [[u32; 4]],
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
}

impl Lines {
    pub(crate) fn read(&mut self, head: &[u8]) -> Result<u16, Fail> {
        self.spans.clear();
        let mut status = None;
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
                    if !field_name(name.as_bytes()) {
                        return Err(invalid("a head line's name is not an HTTP field name"));
                    }
                    if !field_value(value) {
                        return Err(invalid(
                            "a head line's value holds a byte an HTTP field cannot carry",
                        ));
                    }
                    let len = |b: &[u8]| u32::try_from(b.len()).unwrap_or(u32::MAX);
                    self.spans.push([
                        offset(name.as_bytes()),
                        len(name.as_bytes()),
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

    pub(crate) fn shrink(&mut self) {
        self.spans = Vec::new();
        self.groups.shrink();
    }

    pub(crate) fn split(&mut self) -> (&[[u32; 4]], &mut NameGroups) {
        (&self.spans, &mut self.groups)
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
fn date(dst: &mut Vec<u8>, second: u64) {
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
        dst.extend_from_slice(&cached.1);
    });
}

// Port of hyper's HTTP/1.1 `Server::encode` (statuses 200..=599, non-CONNECT) with lowercased names.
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
    if status == StatusCode::OK {
        dst.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    } else {
        dst.extend_from_slice(b"HTTP/1.1 ");
        dst.extend_from_slice(status.as_str().as_bytes());
        dst.push(b' ');
        dst.extend_from_slice(status.canonical_reason().unwrap_or("<none>").as_bytes());
        dst.extend_from_slice(b"\r\n");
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

    groups.build(lines.count(), |i| lines.name(i));
    for first in groups.firsts() {
        if is_name_written {
            dst.extend_from_slice(if must_write_chunked {
                b", chunked\r\n"
            } else {
                b"\r\n"
            });
        }
        is_name_written = false;
        must_write_chunked = false;
        let name = lines.name(first);
        let is = |want: &str| name.eq_ignore_ascii_case(want.as_bytes());
        let (cl, te, conn, dt, tr) = (
            is("content-length"),
            is("transfer-encoding"),
            is("connection"),
            is("date"),
            is("trailer"),
        );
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
                            dst.extend_from_slice(b"content-length: ");
                            dst.extend_from_slice(value);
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
                            dst.extend_from_slice(b"content-length: ");
                            dst.extend_from_slice(value);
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
                    dst.extend_from_slice(b"transfer-encoding: ");
                } else {
                    dst.extend_from_slice(b", ");
                }
                dst.extend_from_slice(value);
                continue;
            } else if conn {
                if !is_last && has_token(value, "close") {
                    is_last = true;
                }
                if !is_name_written {
                    is_name_written = true;
                    dst.extend_from_slice(b"connection: ");
                } else {
                    dst.extend_from_slice(b", ");
                }
                dst.extend_from_slice(value);
                continue;
            } else if dt {
                wrote_date = true;
            } else if tr {
                if !can_chunked {
                    continue;
                }
                if !is_name_written {
                    is_name_written = true;
                    dst.extend_from_slice(b"trailer: ");
                } else {
                    dst.extend_from_slice(b", ");
                }
                dst.extend_from_slice(value);
                if visible(value) {
                    let names = value
                        .split(|&b| b == b',')
                        .filter_map(|s| HeaderName::from_bytes(s.trim_ascii()).ok());
                    allowed.get_or_insert_with(Vec::new).extend(names);
                }
                continue;
            }
            // Lowercase header names to match hyper's wire encoding.
            let start = dst.len();
            dst.extend_from_slice(name);
            dst[start..].make_ascii_lowercase();
            dst.extend_from_slice(b": ");
            dst.extend_from_slice(value);
            dst.extend_from_slice(b"\r\n");
        }
    }
    if is_name_written {
        dst.extend_from_slice(if must_write_chunked {
            b", chunked\r\n"
        } else {
            b"\r\n"
        });
    }
    if !wrote_len {
        enc = match body {
            BodyLen::Unknown if can_chunked => {
                dst.extend_from_slice(b"transfer-encoding: chunked\r\n");
                Enc::Chunked(None)
            }
            BodyLen::Unknown => Enc::Length(0),
            BodyLen::None | BodyLen::Known(0) => {
                if implicit_zero {
                    dst.extend_from_slice(b"content-length: 0\r\n");
                }
                Enc::Length(0)
            }
            BodyLen::Known(len) => {
                if can_length {
                    dst.extend_from_slice(b"content-length: ");
                    push_u64(dst, len);
                    dst.extend_from_slice(b"\r\n");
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
        dst.extend_from_slice(b"date: ");
        date(dst, date_second);
        dst.extend_from_slice(b"\r\n\r\n");
    } else {
        dst.extend_from_slice(b"\r\n");
    }
    if let (Enc::Chunked(fields), Some(names)) = (&mut enc, allowed) {
        *fields = Some(names);
    }
    Ok(Head { enc, last: is_last })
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

pub(crate) fn push_u64(dst: &mut Vec<u8>, mut n: u64) {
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
    dst.extend_from_slice(&buf[i..]);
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
            dst.extend_from_slice(value.as_bytes());
            dst.extend_from_slice(b"\r\n");
        }
    }
    if !wrote {
        return false;
    }
    dst.extend_from_slice(b"\r\n");
    true
}
