// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HTTP/1.1 FAST PATH'S CODEC (SR6): the accepted side's request read and response written without
//! hyper, for the messages it can take whole, byte for byte as hyper (our fork, at the pinned rev) frames
//! them. Anything else is hyper's ([`parse_request`] answers `None`).
//!
//! * A request is read in ONE walk of its bytes (`httparse`, hyper's own parser, with hyper's default
//!   configuration) and written as STREAM_HEAD's nested records from that walk ([`Request::write`]): no
//!   `http::request::Parts`, no header map.
//! * A response head is read in ONE walk of the engine's records ([`Lines::read`], the checks and refusal
//!   texts of `wire::read_response_head`) and encoded from that walk ([`encode_head`], a port of hyper's
//!   `Server::encode_headers` with lower-case names: the same lines, in a header map's order, the same
//!   framing lines, the same refusals).
//! * Bodies are framed as hyper's `Encoder` frames them ([`Enc`]): a stated length, or chunked with
//!   upper-case hex sizes and its last chunk `0\r\n\r\n`.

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

/// The most bytes hyper's first read of a conn takes (its read buffer's first size). A request shorter
/// than this is read whole by hyper's first read, so its body is ONE inbound piece there too, and that read
/// leaves hyper's read size as it was; one that fills the read grows it (hyper doubles it), so a request
/// of this many bytes or more is hyper's.
pub(crate) const FIRST_READ: usize = 8192;
/// The most lines a request the fast path takes may carry (hyper takes 100: more go to hyper).
const MAX_LINES: usize = 64;
/// The longest line name the fast path lowers on the stack (longer go to hyper).
const NAME_MAX: usize = 64;
/// hyper's IMF-fixdate length (`Sun, 06 Nov 1994 08:49:37 GMT`).
const DATE_LEN: usize = 29;
/// A header map's most entries (`http`'s MAX_SIZE): one more line is "too many".
const MAP_MAX: usize = 1 << 15;
/// `http`'s longest header name.
const NAME_LEN_MAX: usize = (1 << 16) - 1;

/// The bytes of `part`, a view into `whole`, as (offset, length), each `T`'s largest (every bit set) when it
/// does not fit.
pub(crate) fn span<T>(whole: &[u8], part: &[u8]) -> (T, T)
where
    T: TryFrom<usize> + Default + Not<Output = T>,
{
    let at = (part.as_ptr() as usize).saturating_sub(whole.as_ptr() as usize);
    let fit = |n: usize| T::try_from(n).unwrap_or_else(|_| !T::default());
    (fit(at), fit(part.len()))
}

/// The bytes a [`span`] names in `bytes` (none when they are not all there).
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

/// ASCII, as `str` (every caller has checked the bytes are ASCII).
fn ascii(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap_or_default()
}

/// A byte `HeaderValue::to_str` takes.
pub(crate) fn visible(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == b'\t' || (32..127).contains(&b))
}

/// `HeaderValue::to_str`.
pub(crate) fn to_str(bytes: &[u8]) -> Option<&str> {
    visible(bytes).then(|| ascii(bytes))
}

/// hyper's `connection_has`: one of the value's comma-separated tokens is `needle`.
pub(crate) fn has_token(value: &[u8], needle: &str) -> bool {
    to_str(value).is_some_and(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case(needle)))
}

/// hyper's `is_chunked_`: the last encoding is `chunked`.
pub(crate) fn is_chunked(value: &[u8]) -> bool {
    to_str(value)
        .and_then(|s| s.rsplit(',').next())
        .is_some_and(|e| e.trim().eq_ignore_ascii_case("chunked"))
}

/// hyper's `from_digits`: a content length, digits only.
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

/// A byte of an HTTP token (`tchar`): what `HeaderName::from_bytes` takes.
fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// `HeaderName::from_bytes` takes `name`.
pub(crate) fn field_name(name: &[u8]) -> bool {
    !name.is_empty() && name.len() <= NAME_LEN_MAX && name.iter().all(|&b| tchar(b))
}

/// `HeaderValue::from_bytes` takes `value`.
pub(crate) fn field_value(value: &[u8]) -> bool {
    value.iter().all(|&b| (b >= 32 && b != 127) || b == b'\t')
}

/// A request target the fast path takes as written: origin form, and only bytes `http::uri::PathAndQuery`
/// keeps as they are (no fragment, nothing it would refuse or re-encode).
pub(crate) fn plain_target(path: &[u8]) -> bool {
    path.first() == Some(&b'/')
        && path
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/%?".contains(&b))
}

/// A request the fast path takes whole: its head, and its body (stated by `content-length`) in the same
/// bytes and nothing after it. Offsets are into those bytes (fewer than [`FIRST_READ`]).
pub(crate) struct Request {
    method: (u16, u16),
    path: (u16, u16),
    /// The first `host` line's value, when it is text (the authority hyper's parts give).
    host: Option<(u16, u16)>,
    lines: [((u16, u16), (u16, u16)); MAX_LINES],
    n: usize,
    head_len: usize,
    /// The method is HEAD: the answer carries no body.
    pub(crate) head_method: bool,
    /// A `te` line asks for trailers: hyper writes the answer's trailers.
    pub(crate) te_trailers: bool,
}

impl Request {
    /// The request's body (empty: none).
    pub(crate) fn body<'b>(&self, bytes: &'b [u8]) -> &'b [u8] {
        bytes.get(self.head_len..).unwrap_or_default()
    }

    /// STREAM_HEAD's nested records, as `wire::write_request_head` writes them from hyper's parts: the
    /// method, the target, the authority, the scheme, then every line but `host` as a PAIR under its
    /// lowered name, lines of one name together where the first of them stood (a header map's order).
    pub(crate) fn write(
        &self,
        bytes: &[u8],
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
        let lines = &self.lines[..self.n];
        groups.build(lines.len(), |i| at(bytes, lines[i].0));
        for first in groups.firsts() {
            let name = at(bytes, lines[first].0);
            if name.eq_ignore_ascii_case(b"host") {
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

    /// Exact byte length of the `STREAM_HEAD` record [`Self::write`] emits, computed arithmetically so
    /// capacity checks do not encode the request head twice.
    pub(crate) fn head_record_size(&self, bytes: &[u8]) -> Option<usize> {
        // STREAM_HEAD outer header (8) + StreamHead prefix (16) + H_SCHEME ("http"/"https", both 16).
        let mut total = 24usize
            .checked_add(HeadBuf::room(usize::from(self.method.1))?)?
            .checked_add(HeadBuf::room(usize::from(self.path.1))?)?
            .checked_add(16)?;
        if let Some((_, len)) = self.host {
            total = total.checked_add(HeadBuf::room(usize::from(len))?)?;
        }
        for &(name, value) in &self.lines[..self.n] {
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

/// Reads `bytes` as ONE whole request the fast path takes, in one walk. `None`: hyper's (a head not whole,
/// a body not all here, bytes after the message, HTTP/1.0, CONNECT, an upgrade, an expectation, a
/// `connection: close`, a transfer coding, more than one length, missing or repeated `host`, a target or a
/// line name off the plain set, anything hyper would refuse).
pub(crate) fn parse_request(bytes: &[u8]) -> Option<Request> {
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
        lines: [((0, 0), (0, 0)); MAX_LINES],
        n: 0,
        head_len,
        head_method: method == "HEAD",
        te_trailers: false,
    };
    let mut length = None;
    let mut seen_host = false;
    for h in req.headers.iter() {
        let (name, value) = (h.name.as_bytes(), h.value);
        if name.len() > NAME_MAX
            || !name
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return None;
        }
        let is = |want: &str| name.eq_ignore_ascii_case(want.as_bytes());
        if is("transfer-encoding") || is("upgrade") || is("expect") {
            return None;
        }
        if is("connection") && has_token(value, "close") {
            return None;
        }
        if is("content-length") {
            if length.is_some() {
                return None;
            }
            length = Some(from_digits(value)?);
        }
        if is("te") && has_token(value, "trailers") {
            taken.te_trailers = true;
        }
        if is("host") {
            if seen_host {
                return None;
            }
            seen_host = true;
            if visible(value) {
                taken.host = Some(span(bytes, value));
            }
        }
        taken.lines[taken.n] = (span(bytes, name), span(bytes, value));
        taken.n += 1;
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

    pub(crate) fn members(&self, first: usize) -> impl Iterator<Item = usize> + '_ {
        std::iter::successors(Some(first), move |&i| {
            let next = self.next[i];
            (next != GROUP_NONE).then_some(next as usize)
        })
    }

    pub(crate) fn build<'a>(&mut self, n: usize, name_at: impl Fn(usize) -> &'a [u8]) {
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

/// Word-at-a-time case-folding 64-bit hash over an HTTP header field name.
/// Equivalent ASCII-case names always hash identically; collisions are resolved by
/// `eq_ignore_ascii_case` in [`NameGroups::build`].
fn name_hash(name: &[u8]) -> u64 {
    const K: u64 = 0x9E37_79B9_7F4A_7C15;
    const FOLD: u64 = 0x2020_2020_2020_2020;
    let mut h = name.len() as u64;
    let (chunks, rem) = name.as_chunks::<8>();
    for chunk in chunks {
        let w = u64::from_le_bytes(*chunk) | FOLD;
        h = (h.rotate_left(5) ^ w).wrapping_mul(K);
    }
    if !rem.is_empty() {
        let mut tail = [0u8; 8];
        tail[..rem.len()].copy_from_slice(rem);
        h = (h.rotate_left(5) ^ (u64::from_le_bytes(tail) | FOLD)).wrapping_mul(K);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^ (h >> 31)
}

/// The lines of an engine's response head, read in one walk: (name, value) offsets into its records.
#[derive(Default)]
pub(crate) struct Lines {
    spans: Vec<[u32; 4]>,
    /// The reusable grouping index, kept with the lines so neither is made per response.
    groups: NameGroups,
}

/// The lines a head is encoded with.
pub(crate) trait LineSet {
    fn count(&self) -> usize;
    fn name(&self, i: usize) -> &[u8];
    fn value(&self, i: usize) -> &[u8];
}

/// The lines of a head's records.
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

/// A refusal's one line.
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
    /// Reads `head` (the HEAD piece) as `wire::read_response_head` does, with its checks in its order and
    /// its refusal texts: the status, and every PAIR's place.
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
                    if self.spans.len() >= MAP_MAX {
                        return Err(invalid("too many HTTP header fields"));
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
        status.ok_or_else(|| invalid("a response head states no H_STATUS"))
    }

    /// Gives back what the tables grew to (the idle notice).
    pub(crate) fn shrink(&mut self) {
        self.spans = Vec::new();
        self.groups.shrink();
    }

    /// The lines and the grouping index, apart.
    pub(crate) fn split(&mut self) -> (&[[u32; 4]], &mut NameGroups) {
        (&self.spans, &mut self.groups)
    }
}

/// What hyper's dispatcher knows of a response body when it encodes the head.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum BodyLen {
    /// The body is over before it starts (`is_end_stream`).
    None,
    /// A body of no stated size.
    Unknown,
    /// A body of exactly this size.
    Known(u64),
}

/// How the body after a head is framed (hyper's `Encoder`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Enc {
    /// `n` bytes more (0: the message is whole).
    Length(u64),
    /// Chunked; `Some`: the trailer fields the head announced (written only when the request takes them).
    Chunked(Option<Vec<HeaderName>>),
}

/// An encoded head: how its body is framed, and whether the conn closes after the message.
pub(crate) struct Head {
    pub(crate) enc: Enc,
    pub(crate) last: bool,
}

/// hyper refused to encode the head (its `new_user_header`): nothing is written for it.
#[derive(Debug)]
pub(crate) struct Refused;

/// The last second `httpdate` renders (`9999-12-31T23:59:59Z`): a later host reading states that.
const LAST_DATE_SECOND: u64 = 253_402_300_799;

thread_local! {
    /// The `date:` value of the second it was made for (one rendering per second, as hyper caches its own).
    static DATE: RefCell<(u64, [u8; DATE_LEN])> = const { RefCell::new((u64::MAX, [0; DATE_LEN])) };
}

/// The `date:` value of `second`, the host's wall clock in Unix seconds (`HostExt::now_s`, read once at the
/// entry of the call), appended to `dst`: hyper's IMF-fixdate, made by hyper's own renderer. No clock is read
/// here. Only the fast path writes this line; on hyper's connections hyper writes its own (`auto_date_header`
/// stays on), so the plugin itself never reads the OS clock.
fn date(dst: &mut Vec<u8>, second: u64) {
    DATE.with(|cached| {
        let mut cached = cached.borrow_mut();
        if cached.0 != second {
            let at = UNIX_EPOCH + Duration::from_secs(second.min(LAST_DATE_SECOND));
            let mut rendered = [0u8; DATE_LEN];
            let mut w = &mut rendered[..];
            let _ = write!(w, "{}", httpdate::HttpDate::from(at));
            *cached = (second, rendered);
        }
        dst.extend_from_slice(&cached.1);
    });
}

/// hyper's `Server::encode` for an HTTP/1.1 answer (lower-case names, no reason phrase of its own, a
/// method that is not CONNECT, a status in 200..=599): the status line, the lines in a header map's order
/// with hyper's handling of `content-length`, `transfer-encoding`, `connection`, `date` and `trailer`, the
/// framing line hyper adds, the `date:` line of the host's `date_second` when the head states none (where
/// hyper writes its own), and the empty line. `dst` is cleared first.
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
        // A new name: the line of the one before it ends.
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
                if let Some(text) = to_str(value) {
                    let names = text
                        .split(',')
                        .filter_map(|s| HeaderName::from_bytes(s.trim().as_bytes()).ok());
                    allowed.get_or_insert_with(Vec::new).extend(names);
                }
                continue;
            }
            // A plain line, under its lowered name.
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
            // Close-delimited, which a body that cannot be carried makes empty below.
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

/// Appends `n` as ASCII decimal digits without going through `core::fmt`.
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

/// A chunk's size line (`{len:X}\r\n`).
pub(crate) fn chunk_size(dst: &mut Vec<u8>, mut len: usize) {
    let mut buf = [0u8; 18];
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
    dst.extend_from_slice(&buf[i..]);
}

/// The fields hyper never writes as trailers.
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

/// hyper's `encode_trailers` for a chunked body whose head announced `allowed`: the last chunk with the
/// announced, valid trailers, in a header map's order. `false`: none is left, nothing was written.
pub(crate) fn encode_trailers(
    dst: &mut Vec<u8>,
    allowed: &[HeaderName],
    trailers: HeaderMap,
) -> bool {
    let mut kept = HeaderMap::new();
    let mut current = None;
    for (name, value) in trailers {
        if let Some(name) = name {
            current = Some(name);
        }
        let Some(name) = current.as_ref() else {
            continue;
        };
        if allowed.contains(name) && trailer_field(name) {
            kept.append(name.clone(), value);
        }
    }
    if kept.is_empty() {
        return false;
    }
    dst.clear();
    dst.extend_from_slice(b"0\r\n");
    for (name, value) in &kept {
        dst.extend_from_slice(name.as_str().as_bytes());
        dst.extend_from_slice(b": ");
        dst.extend_from_slice(value.as_bytes());
        dst.extend_from_slice(b"\r\n");
    }
    dst.extend_from_slice(b"\r\n");
    true
}
