// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Client-side HTTP/1.1 keep-alive fast path serving complete requests without hyper tasks.
//! Hand-off to hyper occurs before accepting any unsupported request, preserving exact wire parity.

use std::borrow::Cow;
use std::collections::VecDeque;

use busbar_plugin_sdk::fail::{
    failed::{F_LIMIT, F_PROTOCOL},
    Fail,
};
use busbar_plugin_sdk::memio::records::{
    self, piece, WireEnd, END_FAILED, END_FLUSH, PART_MAX, WIRE_CONTROL, WIRE_PAYLOAD,
};
use busbar_plugin_sdk::memio::{Ended, MemIo, MemLabels, MemStream, Shape};
use busbar_plugin_sdk::typed::transport::{close, Backlog, Head, HeadBuf, HeadWrite, Name};
use busbar_plugin_sdk::typed::Full;
use zeroize::{Zeroize, Zeroizing};

use crate::fast::{
    append_protected, grow_wiped, known, parts_wire_size, put, wipe_free, SliceTarget, WireTarget,
    HOLD_MAX,
};
#[cfg(feature = "answer-slab")]
use crate::fast::{lower_names, slab_name};
use crate::h1::{at, span, NameGroups};
use crate::hub::{
    is_whole, Call, Event, Wire, HIGH_WATER, JOIN_BELOW, RESET_PROTOCOL, RESET_TIMEOUT,
};
use crate::settings::Settings;
use crate::{h1, invalid, target, wire, wire_part_size};
use crate::{Put, WireOutput, WIRE_END_SIZE, WIRE_SEALED_SIZE};

const READ_FIRST: usize = h1::FIRST_READ;
const READ_MAX: usize = HOLD_MAX;
const MAX_HEADERS: usize = 100;
const PIECE: usize = 16 * 1024;
const EXTENSIONS_LIMIT: u64 = 16 * 1024;
const TRAILER_LIMIT: usize = 16 * 1024;
// Matches hyper's `DecodedLength::MAX_LEN`.
const LEN_MAX: u64 = u64::MAX - 2;
const LINES_MAX: usize = 64;
const METHOD_MAX: usize = 20;

#[derive(Clone, Copy)]
struct Line {
    name: (u32, u32),
    value: (u32, u32),
    sealed: u32,
}

struct ReqHead {
    method: (u32, u32),
    path: (u32, u32),
    authority: Option<(u32, u32)>,
    body_len: Option<u64>,
    has_host: bool,
    cl_lines: u8,
    cl_value: Option<u64>,
    maybe_dup: bool,
    all_lower: bool,
}

fn read_request(
    bytes: &[u8],
    lines: &mut Vec<Line>,
    queries: &mut Vec<((u32, u32), u32)>,
) -> Option<ReqHead> {
    lines.clear();
    queries.clear();
    let (mut method, mut path, mut authority, mut body_len) = (None, None, None, None);
    let mut saw_sealed_pair = false;
    let mut sealed_bytes = 0;
    let mut has_host = false;
    let mut cl_lines = 0u8;
    let mut cl_value = None;
    let mut maybe_dup = false;
    let mut all_lower = true;
    let mut seen_mask = 0u64;
    for rec in Head::of(bytes).fields() {
        let rec = rec.ok()?;
        match rec.name {
            Name::SealedQuery => {
                if saw_sealed_pair {
                    return None;
                }
                let (name, len) = rec.value.sealed()?;
                if !wire::valid_sealed_query_name(name) {
                    return None;
                }
                queries.push((span(bytes, name), len));
            }
            Name::SealedPair => {
                let (name, len) = rec.value.sealed()?;
                let (valid_name, has_upper) = h1::field_name_case(name);
                if !valid_name || lines.len() >= LINES_MAX {
                    return None;
                }
                if has_upper {
                    all_lower = false;
                }
                let bit = h1::name_bit(name);
                if seen_mask & bit != 0 {
                    maybe_dup = true;
                }
                seen_mask |= bit;
                match name.len() {
                    4 if name.eq_ignore_ascii_case(b"host") => has_host = true,
                    6 if name.eq_ignore_ascii_case(b"expect") => return None,
                    7 if name.eq_ignore_ascii_case(b"upgrade") => return None,
                    10 if name.eq_ignore_ascii_case(b"connection") => return None,
                    14 if name.eq_ignore_ascii_case(b"content-length") => return None,
                    17 if name.eq_ignore_ascii_case(b"transfer-encoding") => return None,
                    _ => {}
                }
                sealed_bytes = wire::sealed_total(sealed_bytes, len)?;
                lines.push(Line {
                    name: span(bytes, name),
                    value: (0, 0),
                    sealed: len,
                });
                saw_sealed_pair = true;
            }
            Name::Method => {
                let m = rec.value.text().ok()?;
                if m.is_empty()
                    || m.len() > METHOD_MAX
                    || !m.bytes().all(|b| b.is_ascii_uppercase())
                    || m == "CONNECT"
                {
                    return None;
                }
                method = Some(span(bytes, m.as_bytes()));
            }
            Name::Path => path = Some(span(bytes, rec.value.bytes())),
            Name::Authority => authority = Some(span(bytes, rec.value.text().ok()?.as_bytes())),
            Name::Scheme => {
                rec.value.text().ok()?;
            }
            Name::BodyLen => {
                body_len = Some(rec.value.number().ok()?);
            }
            Name::Pair => {
                let (name, value) = rec.value.pair().ok()?;
                let name = name.as_bytes();
                if lines.len() >= LINES_MAX {
                    return None;
                }
                if let Some(exact) = h1::known_exact_lower(name) {
                    if !h1::field_value(value) {
                        return None;
                    }
                    match exact {
                        "host" => has_host = true,
                        "connection" | "transfer-encoding" => return None,
                        "content-length" => {
                            if cl_lines > 0 {
                                return None;
                            }
                            cl_lines = 1;
                            cl_value = Some(h1::from_digits(value)?);
                        }
                        _ => {}
                    }
                } else {
                    let (valid_name, has_upper) = h1::field_name_case(name);
                    if !valid_name || !h1::field_value(value) {
                        return None;
                    }
                    if has_upper {
                        all_lower = false;
                    }
                    match name.len() {
                        4 if name.eq_ignore_ascii_case(b"host") => has_host = true,
                        6 if name.eq_ignore_ascii_case(b"expect") => return None,
                        7 if name.eq_ignore_ascii_case(b"upgrade") => return None,
                        10 if name.eq_ignore_ascii_case(b"connection") => return None,
                        14 if name.eq_ignore_ascii_case(b"content-length") => {
                            if cl_lines > 0 {
                                return None;
                            }
                            cl_lines = 1;
                            cl_value = Some(h1::from_digits(value)?);
                        }
                        17 if name.eq_ignore_ascii_case(b"transfer-encoding") => return None,
                        _ => {}
                    }
                }
                let bit = h1::name_bit(name);
                if seen_mask & bit != 0 {
                    maybe_dup = true;
                }
                seen_mask |= bit;
                lines.push(Line {
                    name: span(bytes, name),
                    value: span(bytes, value),
                    sealed: 0,
                });
            }
            _ => {}
        }
    }
    Some(ReqHead {
        method: method?,
        path: path?,
        authority,
        body_len,
        has_host,
        cl_lines,
        cl_value,
        maybe_dup,
        all_lower,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ck {
    Start,
    Size,
    SizeLws,
    Ext,
    SizeLf,
    Body,
    BodyCr,
    BodyLf,
    Trailer,
    TrailerLf,
    EndCr,
    EndLf,
    End,
}

struct Chunked {
    st: Ck,
    size: u64,
    ext: u64,
    trailers: Option<Vec<u8>>,
    count: usize,
}

impl Chunked {
    // The length is kept, so a caller can see every byte is zero.
    fn wipe(&mut self) {
        if let Some(trailers) = &mut self.trailers {
            // Spare capacity is never written without passing through `grow_wiped`.
            trailers.as_mut_slice().zeroize();
            #[cfg(test)]
            crate::hub::cost::wiped(trailers);
        }
    }
}

// Wipe trailer bytes left by a failed, timed out or reset exchange.
impl Drop for Chunked {
    fn drop(&mut self) {
        self.wipe();
    }
}

enum Dec {
    Length(u64),
    Chunked(Chunked),
    Eof,
}

enum Phase {
    Head {
        // Bytes already buffered from a partial head read; skip reparsing until more bytes arrive.
        partial: Option<usize>,
    },
    Body(Dec),
}

struct Exchange {
    id: u64,
    head_method: bool,
    deadline: u64,
    phase: Phase,
    keep_alive: bool,
}

type Lines = [((u32, u32), (u32, u32))];

#[derive(Clone, Copy)]
enum ClState {
    None,
    Valid(u64),
    Bad,
}

impl ClState {
    fn observe(self, value: &[u8]) -> Self {
        if matches!(self, Self::Bad) {
            return Self::Bad;
        }
        if !h1::visible(value) {
            return Self::Bad;
        }
        let mut cur = match self {
            Self::None => None,
            Self::Valid(n) => Some(n),
            Self::Bad => return Self::Bad,
        };
        if !value.contains(&b',') {
            match h1::from_digits(value.trim_ascii()) {
                Some(n) if cur.is_none_or(|l| l == n) => Self::Valid(n),
                _ => Self::Bad,
            }
        } else {
            for v in value.split(|&b| b == b',') {
                match h1::from_digits(v.trim_ascii()) {
                    Some(n) if cur.is_none_or(|l| l == n) => cur = Some(n),
                    _ => return Self::Bad,
                }
            }
            cur.map_or(Self::Bad, Self::Valid)
        }
    }
}

struct ParsedHead {
    len: usize,
    code: u16,
    version: u8,
    maybe_dup: bool,
    wire_size: Option<usize>,
    last_te: Option<(u32, u32)>,
    cl: ClState,
    saw_close: bool,
    saw_keep_alive: bool,
}

// Add one PAIR record to a head's size; `None` once it cannot be counted.
fn with_pair(total: Option<usize>, name: usize, value: usize) -> Option<usize> {
    let pair = 8usize.checked_add(name)?.checked_add(value)?;
    total?.checked_add(HeadBuf::room(pair)?)
}

// STREAM_HEAD outer header (8), StreamHead prefix (16) and H_STATUS (16).
const HEAD_RECORDS: usize = 40;

enum Outcome {
    More,
    Done,
    Fail,
}

enum Told<'a> {
    Head {
        stream: u64,
        end: bool,
        status: u16,
        bytes: &'a [u8],
        lines: &'a Lines,
        maybe_dup: bool,
        wire_size: Option<usize>,
    },
    Body {
        stream: u64,
        bytes: &'a [u8],
    },
    Trailers {
        stream: u64,
        bytes: &'a [u8],
        lines: &'a Lines,
        maybe_dup: bool,
    },
    End(u64),
    Reset {
        stream: u64,
        code: u32,
    },
}

#[inline]
fn lower_name<'a>(name: &'a [u8], lowered: &'a mut [u8; 64], long: &'a mut Vec<u8>) -> &'a str {
    if let Some(known) = h1::known_header_lower(name) {
        return known;
    }
    if !name.iter().any(u8::is_ascii_uppercase) {
        return std::str::from_utf8(name).unwrap_or_default();
    }
    let lower: &[u8] = if name.len() <= lowered.len() {
        let l = &mut lowered[..name.len()];
        l.copy_from_slice(name);
        l.make_ascii_lowercase();
        l
    } else {
        long.clear();
        long.extend(name.iter().map(u8::to_ascii_lowercase));
        long.as_slice()
    };
    std::str::from_utf8(lower).unwrap_or_default()
}

fn put_lines(
    w: &mut impl HeadWrite,
    bytes: &[u8],
    lines: &Lines,
    groups: &mut NameGroups,
    maybe_dup: bool,
) -> Result<(), Full> {
    let mut lowered = [0u8; 64];
    let mut long = Vec::new();
    if !maybe_dup {
        for &(n_span, v_span) in lines {
            let lower = lower_name(at(bytes, n_span), &mut lowered, &mut long);
            w.pair(lower, at(bytes, v_span))?;
        }
        return Ok(());
    }
    groups.build(lines.len(), |i| at(bytes, lines[i].0));
    for first in groups.firsts() {
        let lower = lower_name(at(bytes, lines[first].0), &mut lowered, &mut long);
        for i in groups.members(first) {
            w.pair(lower, at(bytes, lines[i].1))?;
        }
    }
    Ok(())
}

fn put_told(w: &mut impl Put, t: &Told<'_>, groups: &mut NameGroups) -> Result<(), Full> {
    match *t {
        Told::Head {
            stream,
            end,
            status,
            bytes,
            lines,
            maybe_dup,
            ..
        } => w.head_with(stream, end, |n| {
            n.status(u32::from(status))?;
            put_lines(n, bytes, lines, groups, maybe_dup)
        }),
        Told::Body { stream, bytes } => w.body(stream, 0, bytes),
        Told::Trailers {
            stream,
            bytes,
            lines,
            maybe_dup,
        } => w.trailers_with(stream, |n| put_lines(n, bytes, lines, groups, maybe_dup)),
        Told::End(stream) => w.stream_end(stream),
        Told::Reset { stream, code } => w.reset(stream, code, 0),
    }
}

impl Told<'_> {
    /// Record sizes include the stream prefix and the nested status and PAIR records.
    fn fits_before_control(&self, out: &mut impl Put) -> bool {
        let (base, lines): (usize, &Lines) = match self {
            Told::Head { wire_size, .. } => {
                return wire_size.is_some_and(|need| out.fits_before_control(need));
            }
            Told::Trailers { lines, .. } => (16, lines),
            Told::Body { bytes, .. } => return out.fits_before_control(24 + bytes.len()),
            Told::End(_) => return out.fits_before_control(16),
            Told::Reset { .. } => return out.fits_before_control(24),
        };
        lines
            .iter()
            .try_fold(base, |total, &((_, name), (_, value))| {
                let pair = 8usize
                    .checked_add(name as usize)?
                    .checked_add(value as usize)?;
                total.checked_add(HeadBuf::room(pair)?)
            })
            .is_some_and(|need| out.fits_before_control(need))
    }
}

/// One atomic SDK backlog per deferred record so a smaller answer can take a prefix.
#[derive(Default)]
struct Events {
    owed: VecDeque<Event>,
    wrote: bool,
    full: bool,
}

impl Events {
    fn tell(&mut self, out: &mut impl Put, t: &Told<'_>, groups: &mut NameGroups) {
        if self.owed.is_empty() && t.fits_before_control(out) && put_told(out, t, groups).is_ok() {
            self.wrote = true;
            return;
        }
        let mut record = Backlog::new();
        if put_told(&mut record, t, groups).is_err() {
            self.full = true;
        } else {
            let stream = match *t {
                Told::Head { stream, .. }
                | Told::Body { stream, .. }
                | Told::Trailers { stream, .. }
                | Told::End(stream)
                | Told::Reset { stream, .. } => stream,
            };
            self.owed.push_back(Event::Raw {
                stream,
                records: record,
            });
        }
    }

    /// Drain in order before wire output. Only the final record can use the control slot, and
    /// only when the connection needs neither a wake nor a close.
    fn drain(&mut self, out: &mut impl Put, control: bool) -> Result<(), Fail> {
        let mut progressed = false;
        while let Some(record) = self.owed.front() {
            let needs_tail = self.owed.len() > 1 || control;
            if (needs_tail && !record.fits_before_control(out)) || record.write_one(out).is_err() {
                if !progressed {
                    return Err(Fail::failed_because(
                        F_LIMIT,
                        "the answer cannot fit the first deferred response record",
                    ));
                }
                break;
            }
            self.owed.pop_front();
            progressed = true;
        }
        Ok(())
    }
}

// Fast scan matching hyper's `is_complete_fast` to avoid reparsing incomplete heads.
fn is_complete_fast(bytes: &[u8], prev_len: usize) -> bool {
    let start = prev_len.saturating_sub(3).min(bytes.len());
    let bytes = &bytes[start..];
    for (i, b) in bytes.iter().copied().enumerate() {
        if b == b'\r' {
            if bytes[i + 1..].chunks(3).next() == Some(&b"\n\r\n"[..]) {
                return true;
            }
        } else if b == b'\n'
            && (bytes.get(i + 1) == Some(&b'\n')
                || bytes[i + 1..].chunks(2).next() == Some(&b"\r\n"[..]))
        {
            return true;
        }
    }
    false
}

fn hex(size: u64, b: u8) -> Option<u64> {
    let d = match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => return None,
    };
    size.checked_mul(16)?.checked_add(u64::from(d))
}

fn push_trailer(ck: &mut Chunked, b: u8) -> Result<(), ()> {
    let Some(t) = ck.trailers.as_mut() else {
        return Err(());
    };
    grow_wiped(t, 1);
    t.push(b);
    if t.len() >= TRAILER_LIMIT {
        return Err(());
    }
    Ok(())
}

// Mirrors hyper's chunked decoder.
fn decode_chunked(
    ck: &mut Chunked,
    buf: &[u8],
    at: &mut usize,
    acc: &mut Vec<u8>,
    eof: bool,
    mut on_chunk: impl FnMut(&[u8]),
) -> Result<bool, ()> {
    loop {
        match ck.st {
            Ck::End => return Ok(true),
            Ck::Body => {
                let avail = buf.len() - *at;
                if avail == 0 {
                    return if eof { Err(()) } else { Ok(false) };
                }
                let n = usize::try_from(ck.size).map_or(avail, |s| s.min(avail));
                let chunk = &buf[*at..*at + n];
                *at += n;
                ck.size -= n as u64;
                if ck.size == 0 {
                    ck.st = Ck::BodyCr;
                }
                if chunk.len() >= JOIN_BELOW {
                    if !acc.is_empty() {
                        on_chunk(acc);
                        acc.as_mut_slice().zeroize();
                        acc.clear();
                    }
                    on_chunk(chunk);
                } else {
                    if !acc.is_empty() && acc.len() + chunk.len() > PIECE {
                        on_chunk(acc);
                        acc.as_mut_slice().zeroize();
                        acc.clear();
                    }
                    append_protected(acc, chunk);
                }
                continue;
            }
            _ => {}
        }
        let Some(&b) = buf.get(*at) else {
            return if eof { Err(()) } else { Ok(false) };
        };
        *at += 1;
        ck.st = match ck.st {
            Ck::Start => {
                ck.size = hex(ck.size, b).ok_or(())?;
                Ck::Size
            }
            Ck::Size => match b {
                b'\t' | b' ' => Ck::SizeLws,
                b';' => Ck::Ext,
                b'\r' => Ck::SizeLf,
                _ => {
                    ck.size = hex(ck.size, b).ok_or(())?;
                    Ck::Size
                }
            },
            Ck::SizeLws => match b {
                b'\t' | b' ' => Ck::SizeLws,
                b';' => Ck::Ext,
                b'\r' => Ck::SizeLf,
                _ => return Err(()),
            },
            Ck::Ext => match b {
                b'\r' => Ck::SizeLf,
                b'\n' => return Err(()),
                _ => {
                    ck.ext += 1;
                    if ck.ext >= EXTENSIONS_LIMIT {
                        return Err(());
                    }
                    Ck::Ext
                }
            },
            Ck::SizeLf => {
                if b != b'\n' {
                    return Err(());
                }
                if ck.size == 0 {
                    Ck::EndCr
                } else {
                    Ck::Body
                }
            }
            Ck::BodyCr => {
                if b != b'\r' {
                    return Err(());
                }
                Ck::BodyLf
            }
            Ck::BodyLf => {
                if b != b'\n' {
                    return Err(());
                }
                Ck::Start
            }
            Ck::Trailer => {
                push_trailer(ck, b)?;
                if b == b'\n' {
                    return Err(());
                }
                if b == b'\r' {
                    Ck::TrailerLf
                } else {
                    Ck::Trailer
                }
            }
            Ck::TrailerLf => {
                if b != b'\n' {
                    return Err(());
                }
                if ck.count >= MAX_HEADERS {
                    return Err(());
                }
                ck.count += 1;
                push_trailer(ck, b)?;
                Ck::EndCr
            }
            Ck::EndCr => {
                if b == b'\r' {
                    if ck.trailers.is_some() {
                        push_trailer(ck, b)?;
                    }
                    Ck::EndLf
                } else if b == b'\n' {
                    return Err(());
                } else {
                    if ck.trailers.is_some() {
                        push_trailer(ck, b)?;
                    } else {
                        let mut t = Vec::with_capacity(64);
                        t.push(b);
                        ck.trailers = Some(t);
                    }
                    Ck::Trailer
                }
            }
            Ck::EndLf => {
                if b != b'\n' {
                    return Err(());
                }
                if ck.trailers.is_some() {
                    push_trailer(ck, b)?;
                }
                Ck::End
            }
            Ck::Body | Ck::End => ck.st,
        };
    }
}

// Move `v[n..]` to `v[..v.len() - n]` byte-wise without SIMD/memmove staging (Q24 custody).
#[inline(never)]
fn shift_front_protected(v: &mut [u8], n: usize) {
    for at in n..v.len() {
        v[at - n] = std::hint::black_box(v[at]);
    }
}

struct DialHeadParts<'a> {
    head: &'a [u8],
    method: &'a [u8],
    target: &'a [u8],
    spans: &'a [(u32, u32)],
    lines: &'a [Line],
    host: Option<&'a [u8]>,
    length: Option<u64>,
    v10: bool,
    all_lower: bool,
    maybe_dup: bool,
}

fn encode_dial_head_to(
    dst: &mut impl WireTarget,
    marks: &mut Vec<(usize, u32)>,
    groups: &NameGroups,
    p: &DialHeadParts<'_>,
) {
    dst.write_plain(p.method);
    dst.write_plain(b" ");
    if p.spans.is_empty() {
        dst.write_secret(p.target);
    } else {
        let mut from = 0usize;
        for &(offset, len) in p.spans {
            let (offset, len) = (offset as usize, len as usize);
            dst.write_secret(p.target.get(from..offset).unwrap_or_default());
            marks.push((dst.written(), len as u32));
            from = offset + len;
        }
        dst.write_secret(p.target.get(from..).unwrap_or_default());
    }
    dst.write_plain(if p.v10 {
        b" HTTP/1.0\r\n"
    } else {
        b" HTTP/1.1\r\n"
    });
    if !p.maybe_dup {
        for other in p.lines {
            let name = at(p.head, other.name);
            if p.all_lower {
                dst.write_plain(name);
            } else {
                dst.write_lower(name);
            }
            dst.write_plain(b": ");
            if other.sealed != 0 {
                marks.push((dst.written(), other.sealed));
            } else {
                dst.write_secret(at(p.head, other.value));
            }
            dst.write_plain(b"\r\n");
        }
    } else {
        for first in groups.firsts() {
            let name = at(p.head, p.lines[first].name);
            let has_upper = !p.all_lower && name.iter().any(u8::is_ascii_uppercase);
            for i in groups.members(first) {
                let other = &p.lines[i];
                if has_upper {
                    dst.write_lower(name);
                } else {
                    dst.write_plain(name);
                }
                dst.write_plain(b": ");
                if other.sealed != 0 {
                    marks.push((dst.written(), other.sealed));
                } else {
                    dst.write_secret(at(p.head, other.value));
                }
                dst.write_plain(b"\r\n");
            }
        }
    }
    if let Some(host) = p.host {
        dst.write_plain(b"host: ");
        dst.write_plain(host);
        dst.write_plain(b"\r\n");
    }
    if let Some(n) = p.length {
        dst.write_plain(b"content-length: ");
        h1::push_u64_to(dst, n);
        dst.write_plain(b"\r\n");
    }
    if p.v10 {
        dst.write_plain(b"connection: keep-alive\r\n");
    }
    dst.write_plain(b"\r\n");
}

// Shift remaining bytes to the front without SIMD/memmove staging and zeroize the vacated tail.
pub(crate) fn consume(v: &mut Vec<u8>, n: usize) {
    let n = n.min(v.len());
    if n == 0 {
        return;
    }
    let left = v.len() - n;
    shift_front_protected(v, n);
    v[left..].zeroize();
    v.truncate(left);
}

struct Leaving<'a> {
    reqs: &'a mut Vec<(u64, Wire)>,
}

impl Leaving<'_> {
    fn open(&self, stream: u64) -> Option<&Wire> {
        self.reqs
            .iter()
            .find(|(id, w)| *id == stream && w.open())
            .map(|(_, w)| w)
    }

    fn get(&mut self, stream: u64) -> Option<&mut Wire> {
        self.reqs
            .iter_mut()
            .find(|(id, _)| *id == stream)
            .map(|(_, w)| w)
    }
}

impl Shape for Leaving<'_> {
    fn label(&self, stream: u64, class: u32) -> (u64, u32) {
        self.open(stream)
            .map_or((0, WIRE_CONTROL), |w| w.label(stream, class))
    }

    fn wrote(&mut self, stream: u64, class: u32, len: usize) {
        if let Some(w) = self.get(stream) {
            w.wrote(class, len);
        }
    }

    fn sealed(&self, stream: u64, _slot: u32, _offset: u32, _len: u32) -> Option<u64> {
        self.open(stream).map(|_| stream)
    }

    fn end(&mut self, stream: u64, how: Ended) -> Option<(u64, u32, u32)> {
        let (how, arg) = self.get(stream)?.end(how)?;
        Some((stream, how, arg))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Pieces<'a> {
    pub(crate) stream: u64,
    pub(crate) pieces: u32,
    pub(crate) arg: u32,
    pub(crate) blobs: &'a [&'a [u8]],
}

pub(crate) struct Dial {
    io: MemStream,
    labels: MemLabels,
    pub(crate) highest: u64,
    ex: Option<Exchange>,
    reqs: Vec<(u64, Wire)>,
    rbuf: Vec<u8>,
    eof: bool,
    over: bool,
    pub(crate) no_new: bool,
    pub(crate) notice: crate::hub::CloseNotice,
    pub(crate) v10: bool,
    events: Events,
    wire_pending: bool,
    mio_dirty: bool,
    ends: Vec<WireEnd>,
    buf: Vec<u8>,
    acc: Vec<u8>,
    lines: Vec<Line>,
    groups: NameGroups,
    queries: Vec<((u32, u32), u32)>,
    hdrs: Vec<((u32, u32), (u32, u32))>,
    marks: Vec<(usize, u32)>,
    #[cfg(feature = "answer-slab")]
    names: Vec<u8>,
    // The head `try_ingest_slab` parsed and declined, with its lines in `hdrs`.
    ahead: Option<ParsedHead>,
}

impl Dial {
    pub(crate) fn new(io: MemStream, labels: MemLabels) -> Dial {
        Dial {
            io,
            labels,
            highest: 0,
            ex: None,
            reqs: Vec::new(),
            rbuf: Vec::new(),
            eof: false,
            over: false,
            no_new: false,
            notice: crate::hub::CloseNotice::default(),
            v10: false,
            events: Events::default(),
            wire_pending: false,
            mio_dirty: false,
            ends: Vec::new(),
            buf: Vec::new(),
            acc: Vec::new(),
            lines: Vec::new(),
            groups: NameGroups::default(),
            queries: Vec::new(),
            hdrs: Vec::new(),
            marks: Vec::new(),
            #[cfg(feature = "answer-slab")]
            names: Vec::new(),
            ahead: None,
        }
    }

    pub(crate) fn hand_over(&mut self) -> (VecDeque<Event>, Vec<WireEnd>, Vec<(u64, Wire)>) {
        (
            std::mem::take(&mut self.events.owed),
            std::mem::take(&mut self.ends),
            std::mem::take(&mut self.reqs),
        )
    }

    fn tell(&mut self, out: &mut impl Put, t: &Told<'_>) {
        self.events.tell(out, t, &mut self.groups);
    }

    fn close_conn(&mut self) {
        self.over = true;
        self.no_new = true;
        self.ex = None;
        wipe_free(&mut self.rbuf);
    }

    fn expire_if_due(&mut self, now: u64) {
        if self.over {
            return;
        }
        if let Some(id) = self
            .ex
            .as_ref()
            .filter(|e| matches!(e.phase, Phase::Head { .. }) && now >= e.deadline)
            .map(|e| e.id)
        {
            self.events.owed.push_back(Event::Reset {
                stream: id,
                code: RESET_TIMEOUT,
                flags: 0,
            });
            self.close_conn();
        }
    }

    // Returns `Ok(false)` to hand off an unsupported request untouched to hyper.
    pub(crate) fn emit(
        &mut self,
        now: u64,
        set: Pieces<'_>,
        settings: &Settings,
        mio: &mut MemIo,
        out: &mut impl Put,
    ) -> Result<bool, Fail> {
        let Pieces {
            stream,
            pieces,
            arg,
            blobs,
        } = set;
        if pieces & piece::TOGETHER != 0 {
            if pieces & !piece::TOGETHER != 0 {
                return Err(invalid("RESET, REFUSE, CONSUMED and CLOSE each come alone"));
            }
            let mut it = blobs.iter().copied();
            let mut next = || {
                it.next()
                    .ok_or_else(|| invalid("a piece that carries bytes has no entry"))
            };
            let whole = is_whole(pieces, arg);
            if pieces & piece::HEAD != 0 {
                if stream != 0 {
                    return Err(invalid(
                        "a request head opens a stream: it comes on stream 0",
                    ));
                }
                if self.over || self.no_new || self.ex.is_some() {
                    #[cfg(feature = "answer-slab")]
                    {
                        use busbar_plugin_sdk::slab::{flags, op, SlabBuilder};
                        let mut slab = SlabBuilder::new(op::TRANSPORT_EMIT);
                        slab.flag(flags::T_STREAM_BUSY);
                        if out.write_slab(&slab).is_ok() {
                            return Ok(true);
                        }
                    }
                    records::put_stream_busy(out)?;
                    return Ok(true);
                }
                let head = next()?;
                if pieces & piece::BODY != 0
                    && blobs
                        .get(1)
                        .is_some_and(|b| b.len() as u64 > settings.body_max)
                {
                    return Err(Fail::failed_because(
                        F_LIMIT,
                        "the request body is over limits.request_body_max_bytes",
                    ));
                }
                let body: Option<&[u8]> = if whole {
                    Some(&[][..])
                } else if pieces == piece::HEAD | piece::BODY | piece::END {
                    blobs.get(1).copied()
                } else {
                    None
                };
                let taken = match body {
                    Some(body) => self.take(now, head, body, whole, settings),
                    _ => None,
                };
                let Some(id) = taken else {
                    return Ok(false);
                };
                let sent = if whole {
                    &[][..]
                } else {
                    body.unwrap_or_default()
                };
                #[cfg(feature = "answer-slab")]
                if self.emit_slab(id, sent, out) {
                    return Ok(true);
                }
                out.opened(id)?;
                if !self.emit_direct(id, sent, out) {
                    self.enqueue_memio(id, sent);
                }
                self.finish(mio, out, now, Call::Emit, false)?;
                return Ok(true);
            }
            // Fast-path requests are already complete on the wire; validate stream/trailers only.
            if pieces & piece::BODY != 0 {
                next()?;
                known(self.highest, stream)?;
            }
            if pieces & piece::TRAILERS != 0 {
                let pairs = next()?;
                known(self.highest, stream)?;
                wire::read_pairs(pairs)?;
            }
            if pieces & piece::END != 0 {
                known(self.highest, stream)?;
            }
            self.expire_if_due(now);
            self.finish(mio, out, now, Call::Emit, false)?;
            return Ok(true);
        }
        match pieces {
            piece::CLOSE => {
                if arg == close::REVOKED {
                    if self.ex.is_some() {
                        self.close_conn();
                    }
                    self.over = true;
                } else if self.ex.is_none() {
                    self.over = true;
                }
                self.finish(mio, out, now, Call::Goodbye, false)?;
                return Ok(true);
            }
            piece::RESET | piece::REFUSE => {
                known(self.highest, stream)?;
                self.events.owed.retain(|event| event.stream() != stream);
                if let Some((_, wire)) = self.reqs.iter_mut().find(|(id, _)| *id == stream) {
                    wire.cancelled = true;
                }
                if self.ex.as_ref().is_some_and(|e| e.id == stream) {
                    self.close_conn();
                }
            }
            piece::CONSUMED => {
                return Err(invalid(
                    "this session stated no S_MULTIPLEX: it takes no CONSUMED",
                ))
            }
            p if p & piece::IDLE != 0 => {
                return Err(invalid("a dialled conn takes no idle notice"));
            }
            _ => return Err(Fail::unsupported()),
        }
        self.expire_if_due(now);
        self.finish(mio, out, now, Call::Emit, false)?;
        Ok(true)
    }

    fn take(
        &mut self,
        now: u64,
        head: &[u8],
        body: &[u8],
        whole: bool,
        settings: &Settings,
    ) -> Option<u64> {
        let req = read_request(head, &mut self.lines, &mut self.queries)?;
        if req.body_len.is_some_and(|n| n > settings.body_max) {
            return None;
        }
        let m = body.len() as u64;
        if req.body_len.is_some_and(|n| n != m)
            || (!whole && (req.body_len.is_none() || body.len() >= HIGH_WATER))
            || (req.cl_lines > 0 && req.cl_value != Some(m))
        {
            return None;
        }
        let lines = &self.lines;
        if req.maybe_dup {
            self.groups.build(lines.len(), |i| at(head, lines[i].name));
            // Reordering a repeated sealed name would change its slot. Leave it to hyper.
            if self.groups.firsts().any(|first| {
                self.groups
                    .members(first)
                    .skip(1)
                    .any(|i| lines[first].sealed != 0 || lines[i].sealed != 0)
            }) {
                return None;
            }
        }
        let method = at(head, req.method);
        let mut owned_target = None;
        let (target, spans, known_plain) =
            match target::encode_target_borrowed(at(head, req.path)).ok()? {
                Cow::Borrowed(path) if self.queries.is_empty() => {
                    (path, Vec::new(), path.len() <= h1::TARGET_MAX)
                }
                encoded => {
                    let target = owned_target.insert(Zeroizing::new(encoded.into_owned()));
                    let queries = self
                        .queries
                        .iter()
                        .map(|(name, len)| (at(head, *name), *len));
                    let spans = wire::try_seal_target(target, queries)?;
                    (target.as_slice(), spans, false)
                }
            };
        if !known_plain && !h1::plain_target(target) {
            return None;
        }
        #[cfg(test)]
        crate::hub::cost::walked_out(1);
        let host = if req.has_host {
            None
        } else {
            req.authority
                .map(|a| at(head, a))
                .filter(|a| h1::field_value(a))
        };
        let length = match req.body_len {
            Some(n) if req.cl_lines == 0 => Some(n),
            None if whole && req.cl_lines == 0 && matches!(method, b"POST" | b"PUT" | b"PATCH") => {
                Some(0)
            }
            _ => None,
        };

        let need = head.len() + target.len() + host.map_or(0, <[u8]>::len) + 96;
        let old_len = self.buf.len();
        if self.buf.capacity() < need {
            self.buf.as_mut_slice().zeroize();
            self.buf.clear();
            grow_wiped(&mut self.buf, need);
        }
        if self.buf.len() < need {
            self.buf.resize(need, 0);
        }
        self.marks.clear();
        let parts = DialHeadParts {
            head,
            method,
            target,
            spans: &spans,
            lines: &self.lines,
            host,
            length,
            v10: self.v10,
            all_lower: req.all_lower,
            maybe_dup: req.maybe_dup,
        };
        let (written, overflowed) = {
            let mut slice_target = SliceTarget::new(&mut self.buf);
            encode_dial_head_to(&mut slice_target, &mut self.marks, &self.groups, &parts);
            (slice_target.written(), slice_target.overflowed())
        };
        if overflowed {
            self.buf.as_mut_slice().zeroize();
            self.buf.clear();
            self.marks.clear();
            encode_dial_head_to(&mut self.buf, &mut self.marks, &self.groups, &parts);
        } else {
            if written < old_len {
                self.buf[written..old_len].zeroize();
            }
            self.buf.truncate(written);
        }
        drop(owned_target);

        let id = self.highest + 1;
        self.highest = id;
        let limit = u64::try_from(settings.request_timeout.as_nanos()).unwrap_or(u64::MAX);
        self.ex = Some(Exchange {
            id,
            head_method: method == b"HEAD",
            deadline: now.saturating_add(limit),
            phase: Phase::Head { partial: None },
            keep_alive: true,
        });
        Some(id)
    }

    fn direct_wire_size(&self, sent: &[u8]) -> Option<usize> {
        let mut total = 0usize;
        let mut was = 0usize;
        for &(mark, _) in &self.marks {
            total = total.checked_add(parts_wire_size(mark - was)?)?;
            total = total.checked_add(WIRE_SEALED_SIZE)?;
            was = mark;
        }
        total = total.checked_add(parts_wire_size(self.buf.len() - was)?)?;
        total = total.checked_add(parts_wire_size(sent.len())?)?;
        total.checked_add(WIRE_END_SIZE)
    }

    // Emit the entire outbound request answer (OPENED + WIRE_CONTROL + WIRE_SEALED + WIRE_PAYLOAD
    // + WIRE_END + WAKE_AT) as one `AnswerSlab` record, keeping WIRE_CONTROL in the protected
    // secret region via `SlabBuilder::wire_control`.
    #[cfg(feature = "answer-slab")]
    fn emit_slab(&mut self, id: u64, sent: &[u8], out: &mut impl Put) -> bool {
        if self.mio_dirty
            || !self.ends.is_empty()
            || !self.reqs.is_empty()
            || !self.events.owed.is_empty()
            || self.over
            || self.no_new
            || self.notice.needs(false)
            || self.marks.iter().any(|(_, len)| *len == 0)
        {
            return false;
        }
        use busbar_plugin_sdk::slab::{op, SlabBuilder};
        let mut slab = SlabBuilder::new(op::TRANSPORT_EMIT);
        slab.stream_opened(id);
        let mut was = 0usize;
        for (slot, &(mark, len)) in self.marks.iter().enumerate() {
            for piece in self.buf[was..mark].chunks(PART_MAX) {
                if !piece.is_empty() {
                    slab.wire_control(id, piece);
                }
            }
            slab.wire_sealed(id, u32::try_from(slot).unwrap_or(u32::MAX), 0, len);
            was = mark;
        }
        for piece in self.buf[was..].chunks(PART_MAX) {
            if !piece.is_empty() {
                slab.wire_control(id, piece);
            }
        }
        for piece in sent.chunks(PART_MAX) {
            if !piece.is_empty() {
                slab.wire_payload(id, piece);
            }
        }
        slab.wire_end(id, END_FLUSH, 0);
        if let Some(deadline) = self.ex.as_ref().map(|e| e.deadline) {
            slab.wake_at(deadline);
        }
        if out.write_slab(&slab).is_ok() {
            self.wire_pending = false;
            true
        } else {
            false
        }
    }

    // Emit direct WIRE_PART + WIRE_SEALED + WIRE_END records atomically into `out` when the whole
    // request fits with the 16-byte trailing control reserve; otherwise fall back to MemIo.
    fn emit_direct(&mut self, id: u64, sent: &[u8], out: &mut impl Put) -> bool {
        if self.mio_dirty
            || !self.ends.is_empty()
            || !self.reqs.is_empty()
            || !self.events.owed.is_empty()
        {
            return false;
        }
        if self.marks.is_empty() && self.buf.len() <= PART_MAX && sent.len() <= PART_MAX {
            let head_need = if self.buf.is_empty() {
                Some(0)
            } else {
                wire_part_size(self.buf.len())
            };
            let body_need = if sent.is_empty() {
                Some(0)
            } else {
                wire_part_size(sent.len())
            };
            let Some(need) = head_need
                .and_then(|h| h.checked_add(body_need?))
                .and_then(|t| t.checked_add(WIRE_END_SIZE))
            else {
                return false;
            };
            if !out.fits_before_control(need) {
                return false;
            }
            if !self.buf.is_empty() {
                let _ = out.part(id, WIRE_CONTROL, &self.buf);
            }
            if !sent.is_empty() {
                let _ = out.part(id, WIRE_PAYLOAD, sent);
            }
            let _ = out.end(id, END_FLUSH, 0);
            self.wire_pending = false;
            return true;
        }
        if self.marks.iter().any(|(_, len)| *len == 0) {
            return false;
        }
        let Some(need) = self.direct_wire_size(sent) else {
            return false;
        };
        if !out.fits_before_control(need) {
            return false;
        }
        let mut was = 0usize;
        for (slot, &(mark, len)) in self.marks.iter().enumerate() {
            for piece in self.buf[was..mark].chunks(PART_MAX) {
                let _ = out.part(id, WIRE_CONTROL, piece);
            }
            let _ = out.sealed(id, u32::try_from(slot).unwrap_or(u32::MAX), 0, len);
            was = mark;
        }
        for piece in self.buf[was..].chunks(PART_MAX) {
            let _ = out.part(id, WIRE_CONTROL, piece);
        }
        for piece in sent.chunks(PART_MAX) {
            let _ = out.part(id, WIRE_PAYLOAD, piece);
        }
        let _ = out.end(id, END_FLUSH, 0);
        self.wire_pending = false;
        true
    }

    fn enqueue_memio(&mut self, id: u64, sent: &[u8]) {
        self.mio_dirty = true;
        let mut was = 0usize;
        for (slot, &(mark, len)) in self.marks.iter().enumerate() {
            put(&mut self.io, &self.labels, id, false, &self.buf[was..mark]);
            self.labels
                .sealed(id, u32::try_from(slot).unwrap_or(u32::MAX), 0, len);
            was = mark;
        }
        put(&mut self.io, &self.labels, id, false, &self.buf[was..]);
        put(&mut self.io, &self.labels, id, true, sent);
        self.labels.end(id, Ended::Flush);
        self.reqs.push((
            id,
            Wire {
                told: true,
                handed: true,
                engine_ended: true,
                body_given: sent.len() as u64,
                ..Wire::default()
            },
        ));
    }

    // Emit a single-read keep-alive outbound `TRANSPORT_INGEST` AnswerSlab (TAKEN + HEAD + BODY
    // + END) without mutating session state unless `out.write_slab` succeeds.
    #[cfg(feature = "answer-slab")]
    pub(crate) fn try_ingest_slab(&mut self, now: u64, bytes: &[u8], out: &mut impl Put) -> bool {
        self.ahead = None;
        if self.over
            || self.eof
            || bytes.is_empty()
            || !self.rbuf.is_empty()
            || self.mio_dirty
            || !self.ends.is_empty()
            || !self.reqs.is_empty()
            || !self.events.owed.is_empty()
            || self.no_new
            || self.notice.needs(false)
        {
            return false;
        }
        let Some((ex_id, head_method)) = self
            .ex
            .as_ref()
            .filter(|e| now < e.deadline && matches!(e.phase, Phase::Head { partial: None }))
            .map(|e| (e.id, e.head_method))
        else {
            return false;
        };
        let limit = bytes.len().min(READ_FIRST);
        let Ok(Some(parsed)) = self.parse_from(bytes, 0, limit) else {
            return false;
        };
        if !self.put_ingest_slab(ex_id, head_method, bytes, &parsed, out) {
            // `ingest` reads the same bytes next, and takes this head instead of parsing it again.
            self.ahead = Some(parsed);
            return false;
        }
        #[cfg(test)]
        crate::hub::cost::walked_in(1);
        self.v10 = false;
        self.ex = None;
        self.wire_pending = false;
        true
    }

    #[cfg(feature = "answer-slab")]
    fn put_ingest_slab(
        &mut self,
        ex_id: u64,
        head_method: bool,
        bytes: &[u8],
        parsed: &ParsedHead,
        out: &mut impl Put,
    ) -> bool {
        let Ok(taken_u32) = u32::try_from(bytes.len()) else {
            return false;
        };
        if parsed.code == 100
            || parsed.code == 101
            || (102..=199).contains(&parsed.code)
            || parsed.code > 599
            || parsed.version != 1
            || parsed.saw_close
            || parsed.last_te.is_some()
        {
            return false;
        }
        let body: Option<&[u8]> = if parsed.code == 204 || parsed.code == 304 || head_method {
            None
        } else {
            match parsed.cl {
                ClState::Valid(0) => None,
                ClState::Valid(n) if n <= PIECE as u64 => {
                    let body_len = n as usize;
                    if bytes.len() - parsed.len != body_len {
                        return false;
                    }
                    Some(&bytes[parsed.len..parsed.len + body_len])
                }
                _ => return false,
            }
        };
        if body.is_none() && bytes.len() != parsed.len {
            return false;
        }
        let hdrs = &self.hdrs;
        if parsed.maybe_dup {
            // Different names can share a fingerprint bit; only a real repeat needs grouping.
            self.groups.build(hdrs.len(), |i| at(bytes, hdrs[i].0));
            if !self.groups.unique() {
                return false;
            }
        }
        lower_names(
            &mut self.names,
            hdrs.iter().map(|&(n_span, _)| at(bytes, n_span)),
        );
        let mut lowered = &self.names[..];
        use busbar_plugin_sdk::slab::{flags, known_header, op, SlabBuilder};
        let mut slab = SlabBuilder::new(op::TRANSPORT_INGEST);
        slab.taken(taken_u32)
            .stream(ex_id)
            .status(parsed.code)
            .flag(flags::T_HEAD);
        for &(n_span, v_span) in hdrs {
            let name = at(bytes, n_span);
            let val = at(bytes, v_span);
            if let Some(k) = h1::known_header_lower(name) {
                let kid = known_header::from_str(k);
                if kid != 0 {
                    slab.pair_known(kid, val, 0);
                } else {
                    slab.pair(k, val, 0);
                }
            } else {
                let Some(name) = slab_name(name, &mut lowered) else {
                    return false;
                };
                slab.pair(name, val, 0);
            }
        }
        if let Some(body) = body {
            slab.body_secret(body).flag(flags::T_STREAM_END);
        } else {
            slab.flag(flags::T_END_STREAM);
        }
        out.write_slab(&slab).is_ok()
    }

    pub(crate) fn ingest(
        &mut self,
        now: u64,
        bytes: &[u8],
        mio: &mut MemIo,
        out: &mut impl Put,
    ) -> Result<(), Fail> {
        let deferred = !self.events.owed.is_empty();
        if !self.over {
            if self.ex.is_none() {
                // Any byte or EOF arriving between exchanges closes the idle connection.
                self.close_conn();
            } else {
                let late = self
                    .ex
                    .as_ref()
                    .is_some_and(|e| matches!(e.phase, Phase::Head { .. }) && now >= e.deadline);
                if bytes.is_empty() {
                    self.eof = true;
                    self.read_buffered(out);
                } else if self.rbuf.is_empty() {
                    self.read_borrowed(bytes, out);
                } else {
                    append_protected(&mut self.rbuf, bytes);
                    self.read_buffered(out);
                }
                if late
                    && self
                        .ex
                        .as_ref()
                        .is_some_and(|e| matches!(e.phase, Phase::Head { .. }))
                {
                    self.time_out(out);
                }
            }
        }
        self.finish(mio, out, now, Call::Ingest, deferred)
    }

    pub(crate) fn timer(
        &mut self,
        now: u64,
        mio: &mut MemIo,
        out: &mut impl Put,
    ) -> Result<(), Fail> {
        let deferred = !self.events.owed.is_empty();
        if !self.over
            && self
                .ex
                .as_ref()
                .is_some_and(|e| matches!(e.phase, Phase::Head { .. }) && now >= e.deadline)
        {
            self.time_out(out);
        }
        self.finish(mio, out, now, Call::Ingest, deferred)
    }

    fn time_out(&mut self, out: &mut impl Put) {
        if let Some(id) = self.ex.as_ref().map(|e| e.id) {
            self.tell(
                out,
                &Told::Reset {
                    stream: id,
                    code: RESET_TIMEOUT,
                },
            );
        }
        self.close_conn();
    }

    fn read_from(&mut self, buf: &[u8], out: &mut impl Put) -> Option<(Exchange, Outcome, usize)> {
        let mut ex = self.ex.take()?;
        let mut at = 0usize;
        let outcome = loop {
            if matches!(ex.phase, Phase::Body(_)) {
                break self.body_from(buf, &mut ex, &mut at, out);
            }
            if let Some(outcome) = self.head_from(buf, &mut ex, &mut at, out) {
                break outcome;
            }
        };
        Some((ex, outcome, at))
    }

    fn finish_read(
        &mut self,
        ex: Exchange,
        outcome: Outcome,
        has_trailing: bool,
        out: &mut impl Put,
    ) {
        match outcome {
            Outcome::More => self.ex = Some(ex),
            Outcome::Fail => {
                self.tell(
                    out,
                    &Told::Reset {
                        stream: ex.id,
                        code: RESET_PROTOCOL,
                    },
                );
                self.close_conn();
            }
            Outcome::Done => {
                // Close if non-keep-alive, trailing bytes arrived after response, or peer sent EOF.
                if !ex.keep_alive || has_trailing || self.eof {
                    self.close_conn();
                }
            }
        }
    }

    fn read_borrowed(&mut self, bytes: &[u8], out: &mut impl Put) {
        let Some((ex, outcome, at)) = self.read_from(bytes, out) else {
            return;
        };
        let rem = &bytes[at.min(bytes.len())..];
        if !rem.is_empty() && matches!(outcome, Outcome::More) {
            append_protected(&mut self.rbuf, rem);
        }
        self.finish_read(ex, outcome, !rem.is_empty(), out);
    }

    fn read_buffered(&mut self, out: &mut impl Put) {
        let mut rbuf = std::mem::take(&mut self.rbuf);
        let res = self.read_from(&rbuf, out);
        if let Some((ex, outcome, at)) = res {
            consume(&mut rbuf, at);
            let has_trailing = !rbuf.is_empty();
            self.rbuf = rbuf;
            self.finish_read(ex, outcome, has_trailing, out);
        } else {
            self.rbuf = rbuf;
        }
    }

    fn head_from(
        &mut self,
        buf: &[u8],
        ex: &mut Exchange,
        at: &mut usize,
        out: &mut impl Put,
    ) -> Option<Outcome> {
        loop {
            let Phase::Head { partial } = ex.phase else {
                return None;
            };
            let have = buf.len() - *at;
            if have == 0 {
                ex.phase = Phase::Head { partial: None };
                return Some(if self.eof {
                    Outcome::Fail
                } else {
                    Outcome::More
                });
            }
            let mut parsed = None;
            let mut tried = partial;
            // hyper's first read of a head is at most READ_FIRST bytes; after a partial read it parses again
            // only when the end of a head can be in what it read since.
            if tried.is_none() {
                let limit = have.min(READ_FIRST);
                let first = match self.ahead.take() {
                    Some(parsed) => Ok(Some(parsed)),
                    None => self.parse_from(buf, *at, limit),
                };
                match first {
                    Err(()) => return Some(Outcome::Fail),
                    Ok(Some(p)) => parsed = Some(p),
                    Ok(None) => tried = Some(limit),
                }
            }
            if parsed.is_none() {
                if let Some(prev) = tried.filter(|prev| have > *prev) {
                    let limit = have.min(READ_MAX);
                    let view = &buf[*at..*at + limit];
                    if is_complete_fast(view, prev) {
                        match self.parse_from(buf, *at, limit) {
                            Err(()) => return Some(Outcome::Fail),
                            Ok(Some(p)) => parsed = Some(p),
                            Ok(None) => {}
                        }
                    }
                }
            }
            let Some(parsed) = parsed else {
                let held = have.min(READ_MAX);
                if held >= READ_MAX {
                    return Some(Outcome::Fail);
                }
                ex.phase = Phase::Head {
                    partial: Some(held),
                };
                return Some(if self.eof {
                    Outcome::Fail
                } else {
                    Outcome::More
                });
            };
            let (len, code, version) = (parsed.len, parsed.code, parsed.version);
            if code == 100 || (102..=199).contains(&code) {
                *at += len;
                ex.phase = Phase::Head { partial: None };
                continue;
            }
            let bytes = &buf[*at..];
            let upgrade = code == 101;
            let dec = if upgrade || code == 204 || code == 304 || ex.head_method {
                None
            } else if let Some(last_te) = parsed.last_te {
                if version == 0 {
                    return Some(Outcome::Fail);
                }
                if h1::is_chunked(h1::at(bytes, last_te)) {
                    Some(Dec::Chunked(Chunked {
                        st: Ck::Start,
                        size: 0,
                        ext: 0,
                        trailers: None,
                        count: 0,
                    }))
                } else {
                    Some(Dec::Eof)
                }
            } else {
                match parsed.cl {
                    ClState::None => Some(Dec::Eof),
                    ClState::Valid(n) if n > LEN_MAX => return Some(Outcome::Fail),
                    ClState::Valid(0) => None,
                    ClState::Valid(n) => Some(Dec::Length(n)),
                    ClState::Bad => return Some(Outcome::Fail),
                }
            };
            // hyper's keep-alive: HTTP/1.1 keeps unless a `connection` line says close; HTTP/1.0 only when one
            // says keep-alive (and a close said once is never undone).
            let saw_close = parsed.saw_close;
            let keep = if saw_close {
                false
            } else {
                version == 1 || parsed.saw_keep_alive
            };
            #[cfg(test)]
            crate::hub::cost::walked_in(1);
            let head_at = *at;
            self.v10 = version == 0;
            if saw_close {
                self.no_new = true;
            }
            ex.keep_alive = keep && !upgrade;
            *at += len;
            // Fused single-read response fast path: emit HEAD + BODY + END in one room check
            // when a complete Content-Length body (<= PIECE) arrived in the same read.
            if let Some(Dec::Length(n)) = &dec {
                if self.events.owed.is_empty() && *n <= PIECE as u64 {
                    let body_len = *n as usize;
                    if buf.len() - *at >= body_len {
                        let body = &buf[*at..*at + body_len];
                        let batch_need = parsed.wire_size.and_then(|h| {
                            let b = 16usize.checked_add(body_len).and_then(HeadBuf::room)?;
                            h.checked_add(b)?.checked_add(16)
                        });
                        if batch_need.is_some_and(|need| out.fits_before_control(need))
                            && out
                                .head_with(ex.id, false, |w| {
                                    w.status(u32::from(code))?;
                                    put_lines(
                                        w,
                                        &buf[head_at..],
                                        &self.hdrs,
                                        &mut self.groups,
                                        parsed.maybe_dup,
                                    )
                                })
                                .is_ok()
                        {
                            self.events.wrote = true;
                            if out.body(ex.id, 0, body).is_err() {
                                self.events.tell(
                                    out,
                                    &Told::Body {
                                        stream: ex.id,
                                        bytes: body,
                                    },
                                    &mut self.groups,
                                );
                                self.events.tell(out, &Told::End(ex.id), &mut self.groups);
                            } else if out.stream_end(ex.id).is_err() {
                                self.events.tell(out, &Told::End(ex.id), &mut self.groups);
                            }
                            *at += body_len;
                            return Some(Outcome::Done);
                        }
                    }
                }
            }
            let end = dec.is_none();
            let t = Told::Head {
                stream: ex.id,
                end,
                status: code,
                bytes: &buf[head_at..],
                lines: &self.hdrs,
                maybe_dup: parsed.maybe_dup,
                wire_size: parsed.wire_size,
            };
            self.events.tell(out, &t, &mut self.groups);
            return match dec {
                None => Some(Outcome::Done),
                Some(dec) => {
                    ex.phase = Phase::Body(dec);
                    None
                }
            };
        }
    }

    // RFC 9112 section 6.3: `transfer-encoding` overrides `content-length`, which must be removed before
    // the head is forwarded. The lines are left grouped by name in the order hyper's
    // `HeaderMap::remove` leaves them: the last name takes the removed one's place.
    fn drop_content_length(&mut self, view: &[u8]) {
        let hdrs = &self.hdrs;
        self.groups.build(hdrs.len(), |i| at(view, hdrs[i].0));
        let mut firsts: Vec<usize> = self.groups.firsts().collect();
        if let Some(i) = firsts
            .iter()
            .position(|&i| at(view, hdrs[i].0).eq_ignore_ascii_case(b"content-length"))
        {
            firsts.swap_remove(i);
        }
        let kept = firsts
            .into_iter()
            .flat_map(|first| self.groups.members(first))
            .map(|i| hdrs[i])
            .collect();
        self.hdrs = kept;
    }

    fn parse_from(
        &mut self,
        buf: &[u8],
        from: usize,
        limit: usize,
    ) -> Result<Option<ParsedHead>, ()> {
        #[cfg(test)]
        crate::hub::cost::parsed_in();
        let view = &buf[from..from + limit];
        let mut empty = [];
        let mut headers = [std::mem::MaybeUninit::uninit(); MAX_HEADERS];
        let mut res = httparse::Response::new(&mut empty);
        let len = match httparse::ParserConfig::default().parse_response_with_uninit_headers(
            &mut res,
            view,
            &mut headers,
        ) {
            Ok(httparse::Status::Complete(len)) => len,
            Ok(httparse::Status::Partial) => return Ok(None),
            Err(_) => return Err(()),
        };
        let (Some(code), Some(version)) = (res.code, res.version) else {
            return Err(());
        };
        if code < 100 {
            return Err(());
        }
        self.hdrs.clear();
        let mut seen_mask = 0u64;
        let mut maybe_dup = false;
        let mut wire_size = Some(HEAD_RECORDS);
        let mut last_te = None;
        let mut cl = ClState::None;
        let mut saw_close = false;
        let mut saw_keep_alive = false;
        for h in res.headers.iter() {
            let name = h.name.as_bytes();
            let value = h.value;
            if name.len() >= 1 << 16 {
                return Err(());
            }
            let bit = h1::name_bit(name);
            if seen_mask & bit != 0 {
                maybe_dup = true;
            }
            seen_mask |= bit;
            wire_size = with_pair(wire_size, name.len(), value.len());
            let n_span = span(view, name);
            let v_span = span(view, value);
            match name.len() {
                10 if name.eq_ignore_ascii_case(b"connection") => {
                    if !saw_close {
                        if h1::has_token(value, "close") {
                            saw_close = true;
                        } else if version == 0 && !saw_keep_alive {
                            saw_keep_alive = h1::has_token(value, "keep-alive");
                        }
                    }
                }
                14 if name.eq_ignore_ascii_case(b"content-length") => {
                    cl = cl.observe(value);
                }
                17 if name.eq_ignore_ascii_case(b"transfer-encoding") => {
                    last_te = Some(v_span);
                }
                _ => {}
            }
            self.hdrs.push((n_span, v_span));
        }
        if last_te.is_some() && !matches!(cl, ClState::None) {
            self.drop_content_length(view);
            seen_mask = 0;
            maybe_dup = false;
            wire_size = Some(HEAD_RECORDS);
            for &(n_span, v_span) in &self.hdrs {
                let (name, value) = (at(view, n_span), at(view, v_span));
                let bit = h1::name_bit(name);
                maybe_dup |= seen_mask & bit != 0;
                seen_mask |= bit;
                wire_size = with_pair(wire_size, name.len(), value.len());
            }
        }
        Ok(Some(ParsedHead {
            len,
            code,
            version,
            maybe_dup,
            wire_size,
            last_te,
            cl,
            saw_close,
            saw_keep_alive,
        }))
    }

    fn body_from(
        &mut self,
        buf: &[u8],
        ex: &mut Exchange,
        at: &mut usize,
        out: &mut impl Put,
    ) -> Outcome {
        let eof = self.eof;
        let total = buf.len();
        let avail = total - *at;
        let id = ex.id;
        let events = &mut self.events;
        let groups = &mut self.groups;
        let acc = &mut self.acc;
        let mut emit_body = |bytes: &[u8]| {
            for piece in bytes.chunks(PIECE) {
                events.tell(
                    out,
                    &Told::Body {
                        stream: id,
                        bytes: piece,
                    },
                    groups,
                );
            }
        };
        let r = match &mut ex.phase {
            Phase::Body(Dec::Length(rem)) => {
                let n = usize::try_from(*rem).map_or(avail, |r| r.min(avail));
                let start = *at;
                *at += n;
                *rem -= n as u64;
                if n > 0 {
                    emit_body(&buf[start..start + n]);
                }
                if *rem == 0 {
                    Ok(true)
                } else if eof {
                    Err(())
                } else {
                    Ok(false)
                }
            }
            Phase::Body(Dec::Eof) => {
                let start = *at;
                *at += avail;
                if avail > 0 {
                    emit_body(&buf[start..start + avail]);
                }
                Ok(eof && *at == total)
            }
            Phase::Body(Dec::Chunked(ck)) => decode_chunked(ck, buf, at, acc, eof, &mut emit_body),
            Phase::Head { .. } => Ok(false),
        };
        if !acc.is_empty() {
            emit_body(acc);
            // Zeroize only the populated slice; spare capacity is never written outside `grow_wiped`.
            acc.as_mut_slice().zeroize();
            acc.clear();
        }
        match r {
            Err(()) => Outcome::Fail,
            Ok(false) => Outcome::More,
            Ok(true) => {
                let trailers = match &mut ex.phase {
                    Phase::Body(Dec::Chunked(ck)) => ck.trailers.take().map(|t| (t, ck.count)),
                    _ => None,
                };
                if let Some((mut t, count)) = trailers {
                    let told = self.trailers(ex.id, &t, count, out);
                    t.zeroize();
                    if told.is_err() {
                        return Outcome::Fail;
                    }
                }
                self.tell(out, &Told::End(ex.id));
                Outcome::Done
            }
        }
    }

    fn trailers(&mut self, id: u64, t: &[u8], count: usize, out: &mut impl Put) -> Result<(), ()> {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let slots = headers.get_mut(..count).ok_or(())?;
        let parsed = match httparse::parse_headers(t, slots) {
            Ok(httparse::Status::Complete((_, parsed))) => parsed,
            _ => return Err(()),
        };
        let mut lines = std::mem::take(&mut self.hdrs);
        lines.clear();
        let mut seen_mask = 0u64;
        let mut maybe_dup = false;
        for h in parsed.iter() {
            if !h1::field_value(h.value) {
                self.hdrs = lines;
                return Err(());
            }
            let name = h.name.as_bytes();
            let bit = h1::name_bit(name);
            if seen_mask & bit != 0 {
                maybe_dup = true;
            }
            seen_mask |= bit;
            lines.push((span(t, name), span(t, h.value)));
        }
        self.tell(
            out,
            &Told::Trailers {
                stream: id,
                bytes: t,
                lines: &lines,
                maybe_dup,
            },
        );
        self.hdrs = lines;
        Ok(())
    }

    fn finish(
        &mut self,
        mio: &mut MemIo,
        out: &mut impl Put,
        now: u64,
        call: Call,
        deferred: bool,
    ) -> Result<(), Fail> {
        if self.events.full {
            return Err(Fail::failed_because(
                F_LIMIT,
                "a response record exceeds the backlog limit",
            ));
        }
        // While a record was waiting, `tell` queued every new record behind it. We now know whether
        // the last record also needs room for a deadline, a close or a retry of pending wire output.
        if deferred {
            // MemIo may own an unwritten WIRE_END even after Leaving retired its request.
            let control = self.over
                || self.notice.needs(self.no_new && !self.over)
                || self.ex.is_some()
                || !self.reqs.is_empty()
                || !self.ends.is_empty()
                || self.mio_dirty;
            self.events.drain(out, control)?;
        }
        let progressed = std::mem::take(&mut self.events.wrote) || deferred;
        let waiting = !self.events.owed.is_empty();
        let mut wire = WireOutput::new(out);
        let (left_full, left_held, left_fault) = if self.mio_dirty {
            let mut leaving = Leaving {
                reqs: &mut self.reqs,
            };
            let left = mio.flush(&mut wire, &mut leaving);
            if !left.full && left.held == 0 && !left.fault {
                self.mio_dirty = false;
            }
            (left.full, left.held, left.fault)
        } else {
            (false, 0, false)
        };
        if left_fault {
            return Err(Fail::failed_because(
                F_PROTOCOL,
                "the serializer wrote a byte it stated no label for",
            ));
        }
        if call == Call::Goodbye {
            if left_full {
                return Err(Fail::failed_because(
                    F_LIMIT,
                    "the goodbye answer cannot fit all pending output",
                ));
            }
            for (id, w) in self.reqs.iter_mut() {
                if !w.ended {
                    w.ended = true;
                    self.ends.push(WireEnd {
                        stream: *id,
                        how: END_FAILED,
                        arg: 0,
                    });
                }
            }
        }
        self.reqs.retain(|(_, w)| !w.ended);
        let mut ends_left = false;
        while let Some(end) = self.ends.pop() {
            if end.put(&mut wire).is_err() {
                self.ends.push(end);
                ends_left = true;
                break;
            }
        }
        wire.check_retry(
            &mut self.wire_pending,
            left_full || ends_left,
            call == Call::Ingest && !progressed && !waiting,
        )?;
        let pending = waiting || left_full || ends_left;
        let notice = self.notice.write(
            &mut wire,
            call,
            self.no_new && !self.over,
            pending || self.over || self.ex.is_some(),
            !progressed && !pending,
        )?;
        let unfinished = pending || notice;
        let closed = self.over && !unfinished && left_held == 0;
        match call {
            Call::Goodbye => {
                if ends_left {
                    return Err(Fail::failed_because(
                        F_LIMIT,
                        "the goodbye answer cannot fit all stream end marks",
                    ));
                }
                out.close(close::GRACEFUL)?;
            }
            _ => {
                let wake = if unfinished || (closed && call != Call::Ingest) {
                    Some(now)
                } else {
                    self.ex
                        .as_ref()
                        .filter(|e| matches!(e.phase, Phase::Head { .. }))
                        .map(|e| e.deadline)
                };
                if let Some(ns) = wake {
                    out.wake_at(ns)?;
                }
                if closed && call == Call::Ingest {
                    out.close(close::GRACEFUL)?;
                }
            }
        }
        Ok(())
    }
}

// Wipe buffered peer bytes and encoded request heads before freeing backing allocations.
impl Drop for Dial {
    fn drop(&mut self) {
        self.rbuf.zeroize();
        self.buf.zeroize();
        self.acc.zeroize();
    }
}
