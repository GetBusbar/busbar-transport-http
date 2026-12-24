// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Server-side HTTP/1.1 keep-alive fast path serving single-buffer requests without hyper tasks.
//! Produces identical `MemIo` wire labels, end marks, timers, and hand-off state as hyper.

use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Waker};

use busbar_plugin_sdk::fail::{
    failed::{F_LIMIT, F_PROTOCOL},
    refused, Fail,
};
use busbar_plugin_sdk::memio::records::{
    WireEnd, END_FAILED, PART_MAX, WIRE_CONTROL, WIRE_PAYLOAD,
};
use busbar_plugin_sdk::memio::{Ended, MemIo, MemLabels, MemStream, Shape};
use busbar_plugin_sdk::typed::transport::{close, piece, HeadBuf};
use http::{HeaderMap, StatusCode};
use hyper::rt::Write as _;
use zeroize::Zeroize;

use crate::h1::{self, BodyLen, Enc, HeadLines, Lines, RefusalLines};
use crate::hub::{Call, Event, Wire, FIRST_STREAM, HIGH_WATER, RESET_CANCEL};
use crate::server::bodiless;
use crate::{invalid, wire_part_size, Put, WireOutput, WIRE_END_SIZE};

pub(crate) const HEAD_TIMEOUT_NS: u64 = crate::server::HEADER_READ_TIMEOUT.as_nanos() as u64;

// Matches hyper's `DEFAULT_MAX_BUFFER_SIZE`; bytes beyond this spill to `MemIo`.
pub(crate) const HOLD_MAX: usize = 8192 + 4096 * 100;

enum Phase {
    Unanswered,
    // Bodiless response head (204/304/HEAD/content-length: 0) held in `Fast::held` until END arrives.
    Held(StatusCode),
    Given { status: StatusCode, held: bool },
    Refused(StatusCode),
    Writing(Enc),
    Done,
}

pub(crate) struct Stream {
    id: u64,
    head_method: bool,
    te_trailers: bool,
    phase: Phase,
    wire: Wire,
    queue: bool,
    ended: bool,
    trailers: Option<HeaderMap>,
    last: bool,
    full: bool,
}

pub(crate) struct Fast {
    io: MemStream,
    labels: MemLabels,
    pub(crate) highest: u64,
    stream: Option<Stream>,
    finishing: Vec<Stream>,
    closing: bool,
    events: VecDeque<Event>,
    wire_pending: bool,
    mio_dirty: bool,
    ends: Vec<WireEnd>,
    // Bytes arriving while a message is in flight; zeroized when drained.
    pending: Vec<u8>,
    piped: bool,
    pub(crate) eof: bool,
    pub(crate) over: bool,
    pub(crate) since: Option<u64>,
    pub(crate) armed: bool,
    buf: Vec<u8>,
    lines: Lines,
    pub(crate) req_lines: Vec<h1::ReqLine>,
    #[cfg(feature = "answer-slab")]
    names: Vec<u8>,
    held: Vec<u8>,
    // Set if another HEAD overwrote `lines` before a held head received END.
    lines_stale: bool,
    pub(crate) wall: u64,
}

fn pick<'a>(
    stream: &'a mut Option<Stream>,
    finishing: &'a mut [Stream],
    id: u64,
) -> Option<&'a mut Stream> {
    if stream.as_ref().is_some_and(|s| s.id == id) {
        return stream.as_mut();
    }
    finishing.iter_mut().find(|s| s.id == id)
}

pub(crate) fn known(highest: u64, stream: u64) -> Result<(), Fail> {
    if stream != 0 && stream <= highest {
        Ok(())
    } else {
        Err(Fail::refused_because(
            refused::R_NOT_FOUND,
            "no such stream on this conn",
        ))
    }
}

struct Leaving<'a> {
    stream: &'a mut Option<Stream>,
    finishing: &'a mut [Stream],
}

impl Leaving<'_> {
    fn open(&self, id: u64) -> Option<&Stream> {
        self.stream
            .iter()
            .chain(self.finishing.iter())
            .find(|s| s.id == id)
            .filter(|s| s.wire.open())
    }

    fn get(&mut self, id: u64) -> Option<&mut Stream> {
        pick(&mut *self.stream, &mut *self.finishing, id)
    }
}

impl Shape for Leaving<'_> {
    fn label(&self, stream: u64, class: u32) -> (u64, u32) {
        self.open(stream)
            .map_or((0, WIRE_CONTROL), |s| s.wire.label(stream, class))
    }

    fn wrote(&mut self, stream: u64, class: u32, len: usize) {
        if let Some(s) = self.get(stream) {
            s.wire.wrote(class, len);
        }
    }

    fn sealed(&self, stream: u64, _slot: u32, _offset: u32, _len: u32) -> Option<u64> {
        self.open(stream).map(|s| s.id)
    }

    fn end(&mut self, stream: u64, how: Ended) -> Option<(u64, u32, u32)> {
        let (how, arg) = self.get(stream)?.wire.end(how)?;
        Some((stream, how, arg))
    }
}

pub(crate) fn put(
    io: &mut MemStream,
    labels: &MemLabels,
    stream: u64,
    payload: bool,
    bytes: &[u8],
) {
    if bytes.is_empty() {
        return;
    }
    labels.span(stream, payload, bytes.len());
    let mut cx = Context::from_waker(Waker::noop());
    let _ = Pin::new(io).poll_write(&mut cx, bytes);
}

pub(crate) fn parts_wire_size(len: usize) -> Option<usize> {
    if len == 0 {
        return Some(0);
    }
    let full = len / PART_MAX;
    let rem = len % PART_MAX;
    let mut total = full.checked_mul(wire_part_size(PART_MAX)?)?;
    if rem > 0 {
        total = total.checked_add(wire_part_size(rem)?)?;
    }
    Some(total)
}

fn put_dirty(
    io: &mut MemStream,
    labels: &MemLabels,
    dirty: &mut bool,
    stream: u64,
    payload: bool,
    bytes: &[u8],
) {
    if bytes.is_empty() {
        return;
    }
    *dirty = true;
    put(io, labels, stream, payload, bytes);
}

fn end_dirty(labels: &MemLabels, dirty: &mut bool, stream: u64, how: Ended) {
    *dirty = true;
    labels.end(stream, how);
}

// Copy `old` into a fresh buffer of `cap` bytes via `secure::copy_bytes` (no SIMD/memcpy staging) and
// wipe all of `old`, which is left at its full capacity so a caller can see every byte is zero.
pub(crate) fn copy_and_wipe(old: &mut Vec<u8>, cap: usize) -> Vec<u8> {
    let mut grown = Vec::with_capacity(cap);
    if !old.is_empty() {
        grown.resize(old.len(), 0);
        busbar_plugin_sdk::secure::copy_bytes(&mut grown, old);
    }
    old.resize(old.capacity(), 0);
    old.as_mut_slice().zeroize();
    grown
}

// Grow `v` into a fresh buffer, zeroizing the old backing allocation before free.
pub(crate) fn grow_wiped(v: &mut Vec<u8>, more: usize) {
    if v.capacity() - v.len() >= more {
        return;
    }
    let cap = v.len().saturating_add(more).max(v.capacity() * 2);
    let grown = copy_and_wipe(v, cap);
    *v = grown;
}

// Whether an `AnswerSlab`, which borrows its names, needs a lowercase copy of this one.
#[cfg(feature = "answer-slab")]
fn needs_lower(name: &[u8]) -> bool {
    name.iter().any(u8::is_ascii_uppercase) && h1::known_header_lower(name).is_none()
}

// Put a lowercase copy of every name that needs one into `lowered`, back to back.
#[cfg(feature = "answer-slab")]
pub(crate) fn lower_names<'a>(lowered: &mut Vec<u8>, names: impl Iterator<Item = &'a [u8]>) {
    lowered.clear();
    for name in names.filter(|name| needs_lower(name)) {
        let from = lowered.len();
        lowered.extend_from_slice(name);
        lowered[from..].make_ascii_lowercase();
    }
}

// `name` as a slab takes it. Called in the order `lower_names` saw the names: a copy it made is the
// next one at the front of `lowered`.
#[cfg(feature = "answer-slab")]
pub(crate) fn slab_name<'a>(name: &'a [u8], lowered: &mut &'a [u8]) -> Option<&'a str> {
    if !needs_lower(name) {
        return std::str::from_utf8(name).ok();
    }
    let (copy, rest) = lowered.split_at_checked(name.len())?;
    *lowered = rest;
    std::str::from_utf8(copy).ok()
}

// Append `src` into `dst` via `secure::copy_bytes` (preventing SIMD/memcpy register staging
// under Q24 custody) and zeroize any replaced backing buffer on growth.
pub(crate) fn append_protected(dst: &mut Vec<u8>, src: &[u8]) {
    if src.is_empty() {
        return;
    }
    grow_wiped(dst, src.len());
    let start = dst.len();
    dst.resize(start + src.len(), 0);
    busbar_plugin_sdk::secure::copy_bytes(&mut dst[start..], src);
}

/// Direct HTTP/1.1 wire byte target backing either a fixed slice (`SliceTarget`, e.g. an
/// `AnswerSlab` arena or pre-sized scratch slice) or a growable `Vec<u8>`, preserving Q24
/// custody separation between public structural bytes and secret header/target values.
pub(crate) trait WireTarget {
    /// Current number of bytes written to this target.
    fn written(&self) -> usize;
    /// Append public structural bytes (status line, lowercased names, delimiters, dates).
    fn write_plain(&mut self, bytes: &[u8]);
    /// Append potentially sensitive bytes (header/trailer values, targets) via `secure::copy_bytes`.
    fn write_secret(&mut self, bytes: &[u8]);
    /// Append an ASCII header name lowercased in place without heap allocation.
    fn write_lower(&mut self, bytes: &[u8]);
}

impl WireTarget for Vec<u8> {
    #[inline]
    fn written(&self) -> usize {
        self.len()
    }

    #[inline]
    fn write_plain(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        grow_wiped(self, bytes.len());
        self.extend_from_slice(bytes);
    }

    #[inline]
    fn write_secret(&mut self, bytes: &[u8]) {
        append_protected(self, bytes);
    }

    #[inline]
    fn write_lower(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        grow_wiped(self, bytes.len());
        let start = self.len();
        self.extend_from_slice(bytes);
        self[start..].make_ascii_lowercase();
    }
}

/// Zero-reallocation `WireTarget` writing directly into a pre-reserved `&mut [u8]` slice
/// (used both for pre-sized scratch slices and Wave B `AnswerSlab` arena writers).
pub(crate) struct SliceTarget<'a> {
    dst: &'a mut [u8],
    pos: usize,
    overflowed: bool,
}

impl<'a> SliceTarget<'a> {
    #[inline]
    pub(crate) fn new(dst: &'a mut [u8]) -> Self {
        Self {
            dst,
            pos: 0,
            overflowed: false,
        }
    }

    #[inline]
    pub(crate) fn overflowed(&self) -> bool {
        self.overflowed
    }
}

impl WireTarget for SliceTarget<'_> {
    #[inline]
    fn written(&self) -> usize {
        self.pos
    }

    #[inline]
    fn write_plain(&mut self, bytes: &[u8]) {
        if bytes.is_empty() || self.overflowed {
            return;
        }
        let Some(end) = self.pos.checked_add(bytes.len()) else {
            self.overflowed = true;
            return;
        };
        if let Some(slot) = self.dst.get_mut(self.pos..end) {
            slot.copy_from_slice(bytes);
            self.pos = end;
        } else {
            self.overflowed = true;
        }
    }

    #[inline]
    fn write_secret(&mut self, bytes: &[u8]) {
        if bytes.is_empty() || self.overflowed {
            return;
        }
        let Some(end) = self.pos.checked_add(bytes.len()) else {
            self.overflowed = true;
            return;
        };
        if let Some(slot) = self.dst.get_mut(self.pos..end) {
            busbar_plugin_sdk::secure::copy_bytes(slot, bytes);
            self.pos = end;
        } else {
            self.overflowed = true;
        }
    }

    #[inline]
    fn write_lower(&mut self, bytes: &[u8]) {
        if bytes.is_empty() || self.overflowed {
            return;
        }
        let Some(end) = self.pos.checked_add(bytes.len()) else {
            self.overflowed = true;
            return;
        };
        if let Some(slot) = self.dst.get_mut(self.pos..end) {
            for (d, &b) in slot.iter_mut().zip(bytes) {
                *d = b.to_ascii_lowercase();
            }
            self.pos = end;
        } else {
            self.overflowed = true;
        }
    }
}

pub(crate) fn wipe_free(v: &mut Vec<u8>) {
    v.zeroize();
    *v = Vec::new();
}

const HEAD_ROOM: usize = 256;

impl Fast {
    pub(crate) fn new(io: MemStream, labels: MemLabels) -> Fast {
        Fast {
            io,
            labels,
            highest: 0,
            stream: None,
            finishing: Vec::new(),
            closing: false,
            events: VecDeque::new(),
            wire_pending: false,
            mio_dirty: false,
            ends: Vec::new(),
            pending: Vec::new(),
            piped: false,
            eof: false,
            over: false,
            since: None,
            armed: false,
            buf: Vec::new(),
            lines: Lines::default(),
            req_lines: Vec::new(),
            #[cfg(feature = "answer-slab")]
            names: Vec::new(),
            held: Vec::new(),
            lines_stale: false,
            wall: 0,
        }
    }

    pub(crate) fn in_message(&self) -> bool {
        self.stream
            .as_ref()
            .is_some_and(|s| !matches!(s.phase, Phase::Done))
    }

    fn quiet(&self) -> bool {
        self.stream.is_none()
            && self.finishing.is_empty()
            && self.ends.is_empty()
            && self.events.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn open_count(&self) -> usize {
        usize::from(self.stream.is_some()) + self.finishing.len()
    }

    #[cfg(test)]
    pub(crate) fn held_len(&self) -> usize {
        self.pending.len()
    }

    pub(crate) fn has_pending(&self) -> bool {
        !self.pending.is_empty() || self.piped
    }

    pub(crate) fn has_mio_pending(&self) -> bool {
        self.mio_dirty
    }

    // Input bytes this path may still take while a message is in flight.
    pub(crate) fn room(&self) -> usize {
        if self.piped {
            0
        } else {
            HOLD_MAX.saturating_sub(self.pending.len())
        }
    }

    // Buffer pipelined bytes up to `HOLD_MAX`; overflow spills into `MemIo` for hyper handover.
    // `ServerSession::ingest_bounded` never offers more than `room`.
    pub(crate) fn hold(&mut self, mio: &mut MemIo, bytes: &[u8]) {
        if !self.piped && self.pending.len().saturating_add(bytes.len()) <= HOLD_MAX {
            append_protected(&mut self.pending, bytes);
            return;
        }
        if !self.piped {
            self.piped = true;
            if !self.pending.is_empty() {
                self.mio_dirty = true;
                mio.feed(&self.pending);
            }
            wipe_free(&mut self.pending);
        }
        // Empty `mio.feed` signals EOF; only feed non-empty slices here.
        if !bytes.is_empty() {
            self.mio_dirty = true;
            mio.feed(bytes);
        }
    }

    pub(crate) fn hold_eof(&mut self, mio: &mut MemIo) {
        if self.piped && !self.eof {
            self.mio_dirty = true;
            mio.feed(&[]);
        }
        self.eof = true;
    }

    pub(crate) fn take_piped(&mut self) -> bool {
        std::mem::take(&mut self.piped)
    }

    pub(crate) fn keep_piped(&mut self) {
        self.piped = true;
    }

    pub(crate) fn take_pending(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending)
    }

    // Give back what `take_pending` took, when nothing arrived since.
    pub(crate) fn put_back(&mut self, read: Vec<u8>) {
        debug_assert!(self.pending.is_empty() && !self.piped);
        self.pending = read;
    }

    pub(crate) fn wipe_pending(&mut self, mut read: Vec<u8>) {
        // Spare capacity is never written without passing through `grow_wiped`.
        read.as_mut_slice().zeroize();
        read.clear();
        if self.pending.is_empty() {
            self.pending = read;
        }
    }

    pub(crate) fn arm(&mut self, now: u64, http1: bool) {
        if self.armed || self.over || !self.quiet() {
            return;
        }
        if self.since.is_some() {
            self.armed = true;
        } else if http1 {
            self.since = Some(now);
            self.armed = true;
        }
    }

    pub(crate) fn overdue(&mut self, now: u64) {
        let between = self
            .stream
            .as_ref()
            .is_none_or(|s| matches!(s.phase, Phase::Done));
        if !self.over && self.armed && between && !self.has_pending() {
            if let Some(since) = self.since {
                if now >= since.saturating_add(HEAD_TIMEOUT_NS) {
                    self.over = true;
                    self.armed = false;
                }
            }
        }
    }

    pub(crate) fn idle(&mut self) {
        if !self.quiet() || self.has_pending() || self.over {
            return;
        }
        self.armed = false;
        wipe_free(&mut self.buf);
        wipe_free(&mut self.held);
        wipe_free(&mut self.pending);
        self.ends.shrink_to_fit();
        self.lines.shrink();
        self.req_lines = Vec::new();
        #[cfg(feature = "answer-slab")]
        {
            self.names = Vec::new();
        }
        self.events.shrink_to_fit();
    }

    pub(crate) fn hand_over(&mut self) {
        self.since = None;
        self.armed = false;
        self.eof = false;
    }

    pub(crate) fn take_over(&mut self, highest: u64, since: Option<u64>) {
        self.highest = self.highest.max(highest);
        self.since = since;
        self.armed = false;
        self.mio_dirty = false;
    }

    fn this(&mut self, stream: u64) -> Option<&mut Stream> {
        pick(&mut self.stream, &mut self.finishing, stream)
    }

    #[cfg(feature = "answer-slab")]
    pub(crate) fn can_take_slab(&self) -> bool {
        !self.over
            && !self.in_message()
            && !self.has_pending()
            && !self.mio_dirty
            && self.ends.is_empty()
            && self.events.is_empty()
    }

    // Emit an already-parsed inbound request as a single `TRANSPORT_INGEST` AnswerSlab
    // (TAKEN + HEAD + BODY + END) without mutating session state unless `out.write_slab` succeeds.
    #[cfg(feature = "answer-slab")]
    pub(crate) fn try_emit_request_slab(
        &mut self,
        bytes: &[u8],
        req: &h1::Request<'_>,
        taken: usize,
        tls: bool,
        out: &mut impl Put,
    ) -> bool {
        let Ok(taken_u32) = u32::try_from(taken) else {
            return false;
        };
        if req.maybe_dup() {
            // Different names can share a fingerprint bit; only a real repeat needs grouping.
            let (_, groups, _, _) = self.lines.split();
            let lines = &self.req_lines;
            groups.build(lines.len(), |i| lines[i].name_bytes(bytes));
            if !groups.unique() {
                return false;
            }
        }
        lower_names(
            &mut self.names,
            self.req_lines.iter().map(|line| line.name_bytes(bytes)),
        );
        let mut lowered = &self.names[..];
        use busbar_plugin_sdk::slab::{flags, known_header, method, op, SlabBuilder};
        use busbar_plugin_sdk::vocab::head1::tag as generic;
        let method_id = method::from_str(req.method());
        if method_id == method::CUSTOM || method_id == method::NONE {
            return false;
        }
        let id = self.highest + 1;
        let body = req.body(bytes);
        let whole = body.is_empty();
        let mut slab = SlabBuilder::new(op::TRANSPORT_INGEST);
        slab.taken(taken_u32)
            .stream(id)
            .flag(flags::T_HEAD)
            .method(method_id)
            .path(req.path());
        if let Some(host) = req.host_bytes(bytes) {
            let Ok(host_str) = std::str::from_utf8(host) else {
                return false;
            };
            slab.fact_text(u32::from(generic::H_AUTHORITY), host_str);
        }
        slab.fact_text(
            u32::from(generic::H_SCHEME),
            if tls { "https" } else { "http" },
        );
        let host_idx = req.host_idx();
        for (i, line) in self.req_lines.iter().enumerate() {
            if i == host_idx {
                continue;
            }
            let val = line.value_bytes(bytes);
            if let Some(k) = line.known() {
                let kid = known_header::from_str(k);
                if kid != 0 {
                    slab.pair_known(kid, val, 0);
                } else {
                    slab.pair(k, val, 0);
                }
            } else {
                let Some(name) = slab_name(line.name_bytes(bytes), &mut lowered) else {
                    return false;
                };
                slab.pair(name, val, 0);
            }
        }
        if whole {
            slab.flag(flags::T_END_STREAM);
        } else {
            slab.body_secret(body).flag(flags::T_STREAM_END);
        }
        let written = out.write_slab(&slab).is_ok();
        drop(slab);
        if !written {
            return false;
        }
        #[cfg(test)]
        crate::hub::cost::walked_in(1);
        self.settle();
        self.highest = id;
        self.armed = false;
        self.wire_pending = false;
        self.stream = Some(Stream {
            id,
            head_method: req.head_method,
            te_trailers: req.te_trailers,
            phase: Phase::Unanswered,
            wire: Wire {
                told: true,
                ..Wire::default()
            },
            queue: false,
            ended: false,
            trailers: None,
            last: false,
            full: false,
        });
        true
    }

    pub(crate) fn take(
        &mut self,
        bytes: &[u8],
        req: &h1::Request<'_>,
        tls: bool,
        later: bool,
        wire_pending: bool,
        out: &mut impl Put,
    ) -> Result<(), Fail> {
        #[cfg(test)]
        crate::hub::cost::walked_in(1);
        self.settle();
        let id = self.highest + 1;
        self.highest = id;
        self.armed = false;
        self.stream = Some(Stream {
            id,
            head_method: req.head_method,
            te_trailers: req.te_trailers,
            phase: Phase::Unanswered,
            wire: Wire::default(),
            queue: false,
            ended: false,
            trailers: None,
            last: false,
            full: false,
        });
        let body = req.body(bytes);
        let whole = body.is_empty();
        self.wire_pending = false;
        let later = later || !self.events.is_empty();
        let (_, groups, _, _) = self.lines.split();
        let req_lines = &self.req_lines;
        let control = wire_pending || !self.ends.is_empty();
        // When no control record is owed on a request with a body, check the full
        // HEAD + BODY + END batch once so the hot path avoids separate per-record probes.
        let batch_fits = !later
            && !control
            && !whole
            && req
                .head_record_size(bytes, req_lines)
                .and_then(|head_need| {
                    let body_need = 16usize.checked_add(body.len()).and_then(HeadBuf::room)?;
                    head_need.checked_add(body_need)?.checked_add(16)
                })
                .is_some_and(|total| out.has_room(total));
        if batch_fits
            && out
                .head_with(id, false, |n| req.write(bytes, req_lines, tls, groups, n))
                .is_ok()
        {
            if let Some(s) = self.stream.as_mut() {
                s.wire.told = true;
            }
            if out.body(id, 0, body).is_err() {
                self.events.push_back(Event::Body {
                    stream: id,
                    bytes: bytes::Bytes::from_owner(zeroize::Zeroizing::new(body.to_vec())),
                });
                self.events.push_back(Event::End(id));
            } else if out.stream_end(id).is_err() {
                self.events.push_back(Event::End(id));
            }
            return Ok(());
        }
        if !later
            && ((!control && whole)
                || req
                    .head_record_size(bytes, req_lines)
                    .is_some_and(|need| out.fits_before_control(need)))
            && out
                .head_with(id, whole, |n| req.write(bytes, req_lines, tls, groups, n))
                .is_ok()
        {
            if let Some(s) = self.stream.as_mut() {
                s.wire.told = true;
            }
        } else {
            let mut head = HeadBuf::new();
            req.write(bytes, req_lines, tls, groups, &mut head)?;
            self.events.push_back(Event::Head {
                stream: id,
                end: whole,
                head,
            });
        }
        if !whole {
            if !self.events.is_empty()
                || !out.fits_before_control(24 + body.len())
                || out.body(id, 0, body).is_err()
            {
                self.events.push_back(Event::Body {
                    stream: id,
                    bytes: bytes::Bytes::from_owner(zeroize::Zeroizing::new(body.to_vec())),
                });
            }
            if !self.events.is_empty()
                || (control && !out.fits_before_control(16))
                || out.stream_end(id).is_err()
            {
                self.events.push_back(Event::End(id));
            }
        }
        Ok(())
    }

    pub(crate) fn head(&mut self, stream: u64, whole: bool, bytes: &[u8]) -> Result<bool, Fail> {
        known(self.highest, stream)?;
        self.lines_stale = true;
        let status = self.lines.read(bytes)?;
        #[cfg(test)]
        crate::hub::cost::walked_out(1);
        if status == 101 {
            if stream != FIRST_STREAM {
                return Err(invalid(
                    "an upgrade is taken only on a conn's first request",
                ));
            }
            return Err(invalid(
                "a 101 answers only a request that asked to upgrade",
            ));
        }
        let status = StatusCode::from_u16(status)
            .ok()
            .filter(|_| (200..=599).contains(&status))
            .ok_or_else(|| {
                invalid(
                    "a response head's status is outside 200..=599 (101 only answers an upgrade)",
                )
            })?;
        let empty = self.lines.first_cl_zero();
        let Some(s) = pick(&mut self.stream, &mut self.finishing, stream) else {
            return Ok(false);
        };
        if !matches!(s.phase, Phase::Unanswered) {
            return Err(Fail::refused_because(
                refused::R_CONFLICT,
                "this stream's head was already sent",
            ));
        }
        let complete_alone = bodiless(status) || s.head_method || empty;
        s.queue = true;
        if whole {
            s.ended = true;
            s.phase = Phase::Given {
                status,
                held: false,
            };
            s.wire.handed = true;
        } else if complete_alone {
            // Hold bodiless response until END so body pieces are counted before flushing.
            s.ended = true;
            s.phase = Phase::Held(status);
            // Spare capacity is never written without passing through `grow_wiped`.
            self.held.as_mut_slice().zeroize();
            self.held.clear();
            append_protected(&mut self.held, bytes);
            self.lines_stale = false;
        } else {
            s.phase = Phase::Given {
                status,
                held: false,
            };
            s.wire.handed = true;
        }
        Ok(true)
    }

    pub(crate) fn queue(&mut self, stream: u64, bytes: &[u8]) -> Result<(bool, bool), Fail> {
        known(self.highest, stream)?;
        let Some(s) = self.this(stream) else {
            return Ok((false, false));
        };
        s.wire.body_given = s.wire.body_given.saturating_add(bytes.len() as u64);
        if matches!(s.phase, Phase::Held(_)) || !s.queue || s.ended {
            return Ok((false, false));
        }
        if bytes.len() >= HIGH_WATER {
            s.full = true;
        }
        Ok((s.full, !bytes.is_empty()))
    }

    pub(crate) fn trailers(&mut self, stream: u64, trailers: HeaderMap) -> Result<(), Fail> {
        known(self.highest, stream)?;
        if let Some(s) = self.this(stream).filter(|s| s.queue && !s.ended) {
            s.trailers = Some(trailers);
        }
        Ok(())
    }

    pub(crate) fn end(&mut self, stream: u64) -> Result<(), Fail> {
        known(self.highest, stream)?;
        let Some(s) = pick(&mut self.stream, &mut self.finishing, stream) else {
            return Ok(());
        };
        if s.queue {
            s.ended = true;
        }
        s.wire.engine_ended = true;
        if let Phase::Held(status) = s.phase {
            s.phase = Phase::Given { status, held: true };
            s.wire.handed = true;
            if self.lines_stale {
                let _ = self.lines.read(&self.held);
                self.lines_stale = false;
            }
        }
        if let Some(how) = s.wire.serializer.take() {
            if !s.wire.ended {
                let (how, arg) = s.wire.verdict(how);
                s.wire.ended = true;
                self.ends.push(WireEnd { stream, how, arg });
            }
        }
        self.settle();
        Ok(())
    }

    pub(crate) fn abort(&mut self, stream: u64) -> Result<(), Fail> {
        known(self.highest, stream)?;
        self.events.retain(|event| event.stream() != stream);
        let Some(s) = pick(&mut self.stream, &mut self.finishing, stream) else {
            return Ok(());
        };
        s.wire.cancelled = true;
        match s.phase {
            Phase::Unanswered | Phase::Held(_) | Phase::Given { .. } | Phase::Refused(_) => {
                if !s.wire.ended {
                    s.wire.ended = true;
                    s.wire.serializer = None;
                    self.ends.push(WireEnd {
                        stream,
                        how: END_FAILED,
                        arg: 0,
                    });
                }
                self.over = true;
            }
            Phase::Writing(_) => {
                end_dirty(&self.labels, &mut self.mio_dirty, stream, Ended::Failed(0));
                self.over = true;
            }
            Phase::Done => {
                if !s.wire.ended && s.wire.serializer.is_some() {
                    s.wire.ended = true;
                    s.wire.serializer = None;
                    self.ends.push(WireEnd {
                        stream,
                        how: END_FAILED,
                        arg: 0,
                    });
                }
            }
        }
        s.phase = Phase::Done;
        s.queue = false;
        self.settle();
        Ok(())
    }

    pub(crate) fn refuse(&mut self, stream: u64, arg: u32, status: StatusCode) -> Result<(), Fail> {
        known(self.highest, stream)?;
        let unanswered = arg & piece::REFUSE_HEAD_SENT == 0
            && self
                .stream
                .as_ref()
                .is_some_and(|s| s.id == stream && matches!(s.phase, Phase::Unanswered));
        if !unanswered {
            return self.abort(stream);
        }
        if let Some(s) = self.stream.as_mut() {
            s.phase = Phase::Refused(status);
            s.queue = true;
            s.ended = true;
            s.wire.handed = true;
            s.wire.engine_ended = true;
            s.wire.refusal = true;
        }
        Ok(())
    }

    fn message_done(&mut self, now: u64) {
        let Some(s) = self.stream.as_mut() else {
            return;
        };
        s.phase = Phase::Done;
        s.queue = false;
        let last = s.last;
        self.settle();
        if last || self.closing || (self.eof && !self.has_pending()) {
            self.over = true;
        } else {
            self.since = Some(now);
            self.armed = true;
        }
    }

    pub(crate) fn ready_for_next(&self) -> bool {
        !self.over && !self.in_message() && self.has_pending()
    }

    pub(crate) fn drive<'a>(
        &mut self,
        now: u64,
        stream: u64,
        (head, body, text): (&'a [u8], Option<&'a [u8]>, &'a [u8]),
        can_slab: bool,
        out: &mut impl Put,
    ) -> bool {
        #[cfg(not(feature = "answer-slab"))]
        let _ = can_slab;
        let Some(s) = self.stream.as_mut().filter(|s| s.id == stream) else {
            return false;
        };
        let id = s.id;
        let mut body = body;
        let encoded = match s.phase {
            Phase::Given { status, held } => {
                let len = if s.ended && body.is_none() && s.trailers.is_none() {
                    BodyLen::None
                } else {
                    BodyLen::Unknown
                };
                let src = if held { &self.held[..] } else { head };
                let need = src.len() + HEAD_ROOM;
                let old_len = self.buf.len();
                if self.buf.capacity() < need {
                    self.buf.as_mut_slice().zeroize();
                    self.buf.clear();
                    grow_wiped(&mut self.buf, need);
                }
                if self.buf.len() < need {
                    self.buf.resize(need, 0);
                }
                let (spans, groups, maybe_dup, all_lower) = self.lines.split();
                let hl = HeadLines {
                    head: src,
                    spans,
                    maybe_dup,
                    all_lower,
                };
                let (encoded, written, overflowed) = {
                    let mut target = SliceTarget::new(&mut self.buf);
                    let res = h1::encode_head_to(
                        &mut target,
                        status,
                        &hl,
                        groups,
                        len,
                        s.head_method,
                        self.wall,
                    );
                    (res, target.written(), target.overflowed())
                };
                let encoded = if overflowed {
                    self.buf.as_mut_slice().zeroize();
                    self.buf.clear();
                    h1::encode_head(
                        &mut self.buf,
                        status,
                        &hl,
                        groups,
                        len,
                        s.head_method,
                        self.wall,
                    )
                } else {
                    if encoded.is_ok() {
                        if written < old_len {
                            self.buf[written..old_len].zeroize();
                        }
                        self.buf.truncate(written);
                    } else {
                        let wipe_end = old_len.max(written).min(self.buf.len());
                        self.buf[..wipe_end].zeroize();
                        self.buf.clear();
                    }
                    encoded
                };
                Some((encoded, len))
            }
            Phase::Refused(status) => {
                let len = if text.is_empty() {
                    BodyLen::None
                } else {
                    BodyLen::Known(text.len() as u64)
                };
                body = (!text.is_empty()).then_some(text);
                let old_len = self.buf.len();
                if self.buf.capacity() < HEAD_ROOM {
                    self.buf.as_mut_slice().zeroize();
                    self.buf.clear();
                    grow_wiped(&mut self.buf, HEAD_ROOM);
                }
                if self.buf.len() < HEAD_ROOM {
                    self.buf.resize(HEAD_ROOM, 0);
                }
                let (_, groups, _, _) = self.lines.split();
                let (encoded, written, overflowed) = {
                    let mut target = SliceTarget::new(&mut self.buf);
                    let res = h1::encode_head_to(
                        &mut target,
                        status,
                        &RefusalLines,
                        groups,
                        len,
                        s.head_method,
                        self.wall,
                    );
                    (res, target.written(), target.overflowed())
                };
                let encoded = if overflowed {
                    self.buf.as_mut_slice().zeroize();
                    self.buf.clear();
                    h1::encode_head(
                        &mut self.buf,
                        status,
                        &RefusalLines,
                        groups,
                        len,
                        s.head_method,
                        self.wall,
                    )
                } else {
                    if encoded.is_ok() {
                        if written < old_len {
                            self.buf[written..old_len].zeroize();
                        }
                        self.buf.truncate(written);
                    } else {
                        let wipe_end = old_len.max(written).min(self.buf.len());
                        self.buf[..wipe_end].zeroize();
                        self.buf.clear();
                    }
                    encoded
                };
                Some((encoded, len))
            }
            _ => None,
        };
        let mut write_head = false;
        if let Some((encoded, len)) = encoded {
            match encoded {
                Ok(h) => {
                    s.last = h.last;
                    if h.enc == Enc::Length(0) {
                        #[cfg(feature = "answer-slab")]
                        if can_slab
                            && !self.mio_dirty
                            && self.ends.is_empty()
                            && self.events.is_empty()
                            && self.pending.is_empty()
                            && !self.piped
                            && s.wire.open()
                            && !self.buf.is_empty()
                        {
                            use busbar_plugin_sdk::slab::{op, SlabBuilder};
                            let (as_stream, _) = s.wire.label(id, WIRE_CONTROL);
                            let end_mark = s.wire.preview_end(0);
                            let will_over = s.last || self.closing || self.eof;
                            let wake = if will_over {
                                now
                            } else {
                                now.saturating_add(HEAD_TIMEOUT_NS)
                            };
                            let mut slab = SlabBuilder::new(op::TRANSPORT_EMIT);
                            for piece in self.buf.chunks(PART_MAX) {
                                slab.wire_control(as_stream, piece);
                            }
                            if let Some((how, arg)) = end_mark {
                                slab.wire_end(id, how, arg);
                            }
                            slab.wake_at(wake);
                            if out.write_slab(&slab).is_ok() {
                                s.wire.wrote(WIRE_CONTROL, self.buf.len());
                                let _ = s.wire.end(Ended::Flush);
                                self.wire_pending = false;
                                self.message_done(now);
                                return true;
                            }
                        }
                        let direct = !self.mio_dirty
                            && self.ends.is_empty()
                            && self.events.is_empty()
                            && s.wire.open()
                            && parts_wire_size(self.buf.len())
                                .and_then(|p| {
                                    p.checked_add(if s.wire.engine_ended {
                                        WIRE_END_SIZE
                                    } else {
                                        0
                                    })
                                })
                                .is_some_and(|need| out.fits_before_control(need));
                        if direct {
                            let (as_stream, as_class) = s.wire.label(id, WIRE_CONTROL);
                            for piece in self.buf.chunks(PART_MAX) {
                                let _ = out.part(as_stream, as_class, piece);
                                s.wire.wrote(WIRE_CONTROL, piece.len());
                            }
                            if let Some((how, arg)) = s.wire.end(Ended::Flush) {
                                let _ = out.end(id, how, arg);
                            }
                            self.wire_pending = false;
                        } else {
                            put_dirty(
                                &mut self.io,
                                &self.labels,
                                &mut self.mio_dirty,
                                id,
                                false,
                                &self.buf,
                            );
                            end_dirty(&self.labels, &mut self.mio_dirty, id, Ended::Flush);
                        }
                        self.message_done(now);
                        return false;
                    }
                    s.phase = Phase::Writing(h.enc);
                    write_head = true;
                }
                Err(h1::Refused) => {
                    end_dirty(&self.labels, &mut self.mio_dirty, id, Ended::Failed(0));
                    if len != BodyLen::None {
                        self.events.push_back(Event::Reset {
                            stream: id,
                            code: RESET_CANCEL,
                            flags: 0,
                        });
                    }
                    s.phase = Phase::Done;
                    s.queue = false;
                    self.over = true;
                    return false;
                }
            }
        }
        let Phase::Writing(enc) = &mut s.phase else {
            return false;
        };
        if let Some(chunk) = body.filter(|b| !b.is_empty()) {
            if s.full {
                s.full = false;
                self.events.push_back(Event::Writable(id));
            }
            if s.ended
                && s.trailers.is_none()
                && matches!(enc, Enc::Length(rest) if (chunk.len() as u64) < *rest)
            {
                // The final write fails before flushing this call's head or body. A span for
                // either would wait forever for discarded bytes and block the failure mark.
                end_dirty(&self.labels, &mut self.mio_dirty, id, Ended::Failed(0));
                s.phase = Phase::Done;
                s.queue = false;
                self.over = true;
                return false;
            }
        }
        let can_direct =
            !self.mio_dirty && self.ends.is_empty() && self.events.is_empty() && s.wire.open();
        // Direct H1 fast path: emit WIRE_PART + WIRE_END atomically into `out`, bypassing
        // MemIo SecureVec copies and mutex locks, falling back to MemIo on Full.
        if can_direct {
            match enc {
                Enc::Length(rest) => {
                    if let Some(chunk) = body.filter(|b| !b.is_empty()) {
                        let owed = *rest;
                        let n = usize::try_from(owed).map_or(chunk.len(), |o| o.min(chunk.len()));
                        let completes = (chunk.len() as u64) >= owed;
                        #[cfg(feature = "answer-slab")]
                        if can_slab && completes && self.pending.is_empty() && !self.piped {
                            use busbar_plugin_sdk::slab::{op, SlabBuilder};
                            let (ctrl_s, _) = s.wire.label(id, WIRE_CONTROL);
                            let (pay_s, pay_c) = s.wire.label(id, WIRE_PAYLOAD);
                            let end_mark = s.wire.preview_end(n as u64);
                            let will_over = s.last || self.closing || self.eof;
                            let wake = if will_over {
                                now
                            } else {
                                now.saturating_add(HEAD_TIMEOUT_NS)
                            };
                            let mut slab = SlabBuilder::new(op::TRANSPORT_EMIT);
                            if write_head {
                                for piece in self.buf.chunks(PART_MAX) {
                                    slab.wire_control(ctrl_s, piece);
                                }
                            }
                            for piece in chunk[..n].chunks(PART_MAX) {
                                if pay_c == WIRE_PAYLOAD {
                                    slab.wire_payload(pay_s, piece);
                                } else {
                                    slab.wire_control(pay_s, piece);
                                }
                            }
                            if let Some((how, arg)) = end_mark {
                                slab.wire_end(id, how, arg);
                            }
                            slab.wake_at(wake);
                            if out.write_slab(&slab).is_ok() {
                                if write_head {
                                    s.wire.wrote(WIRE_CONTROL, self.buf.len());
                                }
                                s.wire.wrote(WIRE_PAYLOAD, n);
                                *rest = owed.saturating_sub(n as u64);
                                self.wire_pending = false;
                                let _ = s.wire.end(Ended::Flush);
                                self.message_done(now);
                                return true;
                            }
                        }
                        let head_need = if write_head {
                            parts_wire_size(self.buf.len())
                        } else {
                            Some(0)
                        };
                        let total = head_need
                            .and_then(|h| h.checked_add(parts_wire_size(n)?))
                            .and_then(|t| {
                                t.checked_add(if completes && s.wire.engine_ended {
                                    WIRE_END_SIZE
                                } else {
                                    0
                                })
                            });
                        if total.is_some_and(|need| out.fits_before_control(need)) {
                            if write_head {
                                let (as_stream, as_class) = s.wire.label(id, WIRE_CONTROL);
                                if self.buf.len() <= PART_MAX {
                                    let _ = out.part(as_stream, as_class, &self.buf);
                                    s.wire.wrote(WIRE_CONTROL, self.buf.len());
                                } else {
                                    for piece in self.buf.chunks(PART_MAX) {
                                        let _ = out.part(as_stream, as_class, piece);
                                        s.wire.wrote(WIRE_CONTROL, piece.len());
                                    }
                                }
                            }
                            let (as_stream, as_class) = s.wire.label(id, WIRE_PAYLOAD);
                            if n <= PART_MAX {
                                let _ = out.part(as_stream, as_class, &chunk[..n]);
                                s.wire.wrote(WIRE_PAYLOAD, n);
                            } else {
                                for piece in chunk[..n].chunks(PART_MAX) {
                                    let _ = out.part(as_stream, as_class, piece);
                                    s.wire.wrote(WIRE_PAYLOAD, piece.len());
                                }
                            }
                            *rest = owed.saturating_sub(n as u64);
                            self.wire_pending = false;
                            if completes {
                                if let Some((how, arg)) = s.wire.end(Ended::Flush) {
                                    let _ = out.end(id, how, arg);
                                }
                                self.message_done(now);
                                return false;
                            }
                            if !s.ended {
                                return false;
                            }
                            // Incomplete length with END already received falls through to failure.
                            write_head = false;
                            body = None;
                        }
                    } else if write_head
                        && !s.ended
                        && parts_wire_size(self.buf.len())
                            .is_some_and(|need| out.fits_before_control(need))
                    {
                        let (as_stream, as_class) = s.wire.label(id, WIRE_CONTROL);
                        for piece in self.buf.chunks(PART_MAX) {
                            let _ = out.part(as_stream, as_class, piece);
                            s.wire.wrote(WIRE_CONTROL, piece.len());
                        }
                        self.wire_pending = false;
                        return false;
                    }
                }
                Enc::Chunked(_) => {
                    if let Some(chunk) =
                        body.filter(|b| !b.is_empty() && (!s.ended || s.trailers.is_none()))
                    {
                        let eos = s.ended;
                        let mut sz_buf = [0u8; 18];
                        let sz = h1::format_chunk_size(chunk.len(), &mut sz_buf);
                        let tail: &[u8] = if eos { b"\r\n0\r\n\r\n" } else { b"\r\n" };
                        let prefix_len = if write_head {
                            self.buf.len().saturating_add(sz.len())
                        } else {
                            sz.len()
                        };
                        if prefix_len <= PART_MAX {
                            let total = wire_part_size(prefix_len)
                                .and_then(|p| p.checked_add(parts_wire_size(chunk.len())?))
                                .and_then(|p| p.checked_add(wire_part_size(tail.len())?))
                                .and_then(|p| {
                                    p.checked_add(if eos && s.wire.engine_ended {
                                        WIRE_END_SIZE
                                    } else {
                                        0
                                    })
                                });
                            if total.is_some_and(|need| out.fits_before_control(need)) {
                                let (ctrl_s, ctrl_c) = s.wire.label(id, WIRE_CONTROL);
                                if write_head {
                                    let _ = out.parts(ctrl_s, ctrl_c, &[&self.buf, sz]);
                                    s.wire.wrote(WIRE_CONTROL, prefix_len);
                                } else {
                                    let _ = out.part(ctrl_s, ctrl_c, sz);
                                    s.wire.wrote(WIRE_CONTROL, sz.len());
                                }
                                let (pay_s, pay_c) = s.wire.label(id, WIRE_PAYLOAD);
                                for piece in chunk.chunks(PART_MAX) {
                                    let _ = out.part(pay_s, pay_c, piece);
                                    s.wire.wrote(WIRE_PAYLOAD, piece.len());
                                }
                                let _ = out.part(ctrl_s, ctrl_c, tail);
                                s.wire.wrote(WIRE_CONTROL, tail.len());
                                self.wire_pending = false;
                                if eos {
                                    if let Some((how, arg)) = s.wire.end(Ended::Flush) {
                                        let _ = out.end(id, how, arg);
                                    }
                                    self.message_done(now);
                                    return false;
                                }
                                if !s.ended {
                                    return false;
                                }
                                write_head = false;
                                body = None;
                            }
                        }
                    } else if write_head
                        && !s.ended
                        && parts_wire_size(self.buf.len())
                            .is_some_and(|need| out.fits_before_control(need))
                    {
                        let (as_stream, as_class) = s.wire.label(id, WIRE_CONTROL);
                        for piece in self.buf.chunks(PART_MAX) {
                            let _ = out.part(as_stream, as_class, piece);
                            s.wire.wrote(WIRE_CONTROL, piece.len());
                        }
                        self.wire_pending = false;
                        return false;
                    }
                }
            }
        }
        if write_head {
            put_dirty(
                &mut self.io,
                &self.labels,
                &mut self.mio_dirty,
                id,
                false,
                &self.buf,
            );
        }
        if let Some(chunk) = body.filter(|b| !b.is_empty()) {
            let eos = s.ended && s.trailers.is_none();
            match enc {
                Enc::Length(rest) => {
                    let owed = *rest;
                    let n = usize::try_from(owed).map_or(chunk.len(), |o| o.min(chunk.len()));
                    put_dirty(
                        &mut self.io,
                        &self.labels,
                        &mut self.mio_dirty,
                        id,
                        true,
                        &chunk[..n],
                    );
                    *rest = owed.saturating_sub(n as u64);
                    if (chunk.len() as u64) >= owed {
                        end_dirty(&self.labels, &mut self.mio_dirty, id, Ended::Flush);
                        self.message_done(now);
                        return false;
                    }
                }
                Enc::Chunked(_) => {
                    self.buf.clear();
                    grow_wiped(&mut self.buf, 24);
                    h1::chunk_size(&mut self.buf, chunk.len());
                    put_dirty(
                        &mut self.io,
                        &self.labels,
                        &mut self.mio_dirty,
                        id,
                        false,
                        &self.buf,
                    );
                    put_dirty(
                        &mut self.io,
                        &self.labels,
                        &mut self.mio_dirty,
                        id,
                        true,
                        chunk,
                    );
                    if eos {
                        put_dirty(
                            &mut self.io,
                            &self.labels,
                            &mut self.mio_dirty,
                            id,
                            false,
                            b"\r\n0\r\n\r\n",
                        );
                        end_dirty(&self.labels, &mut self.mio_dirty, id, Ended::Flush);
                        self.message_done(now);
                        return false;
                    }
                    put_dirty(
                        &mut self.io,
                        &self.labels,
                        &mut self.mio_dirty,
                        id,
                        false,
                        b"\r\n",
                    );
                }
            }
        }
        if !s.ended {
            return false;
        }
        if let Some(trailers) = s.trailers.take() {
            if let (true, Enc::Chunked(Some(allowed))) = (s.te_trailers, &*enc) {
                let need = trailers
                    .iter()
                    .map(|(name, value)| name.as_str().len() + value.len() + 4)
                    .sum::<usize>()
                    + 8;
                self.buf.clear();
                grow_wiped(&mut self.buf, need);
                if h1::encode_trailers(&mut self.buf, allowed, &trailers) {
                    put_dirty(
                        &mut self.io,
                        &self.labels,
                        &mut self.mio_dirty,
                        id,
                        false,
                        &self.buf,
                    );
                    end_dirty(&self.labels, &mut self.mio_dirty, id, Ended::Flush);
                    self.message_done(now);
                    return false;
                }
            }
        }
        match enc {
            Enc::Chunked(_) => {
                put_dirty(
                    &mut self.io,
                    &self.labels,
                    &mut self.mio_dirty,
                    id,
                    false,
                    b"0\r\n\r\n",
                );
                end_dirty(&self.labels, &mut self.mio_dirty, id, Ended::Flush);
                self.message_done(now);
            }
            Enc::Length(_) => {
                end_dirty(&self.labels, &mut self.mio_dirty, id, Ended::Failed(0));
                s.phase = Phase::Done;
                s.queue = false;
                self.over = true;
            }
        }
        false
    }

    #[inline]
    fn settle(&mut self) {
        let gone = |s: &Stream| s.wire.ended && !s.queue && matches!(s.phase, Phase::Done);
        if self
            .stream
            .as_ref()
            .is_some_and(|s| matches!(s.phase, Phase::Done))
        {
            if let Some(s) = self.stream.take().filter(|s| !gone(s)) {
                self.finishing.push(s);
            }
        }
        if !self.finishing.is_empty() {
            self.finishing.retain(|s| !gone(s));
        }
    }

    fn goodbye(&mut self, revoked: bool) {
        self.events.clear();
        if self.stream.as_ref().is_some_and(|s| !s.wire.told) {
            self.stream = None;
        }
        self.finishing.retain(|s| s.wire.told);
        if revoked || !self.in_message() {
            self.over = true;
        } else {
            self.closing = true;
        }
        self.armed = false;
        for s in self.stream.iter_mut().chain(self.finishing.iter_mut()) {
            if s.wire.open() {
                s.wire.ended = true;
                self.ends.push(WireEnd {
                    stream: s.id,
                    how: END_FAILED,
                    arg: 0,
                });
            }
        }
    }

    // Flush pending fast-path wire output before handing the connection over to hyper.
    pub(crate) fn drained(
        &mut self,
        mio: &mut MemIo,
        out: &mut impl Put,
        events: bool,
    ) -> Result<bool, Fail> {
        // Let finish drain a prefix exactly once, with the pending input still owned here.
        if events && !self.events.is_empty() {
            return Ok(false);
        }
        let mut wire = WireOutput::new(out);
        let (left_full, left_held, left_fault) = if self.mio_dirty {
            let mut leaving = Leaving {
                stream: &mut self.stream,
                finishing: &mut self.finishing,
            };
            let left = mio.flush(&mut wire, &mut leaving);
            if !left.full && left.held == 0 && !left.fault {
                self.mio_dirty = false;
            }
            (left.full, left.held, left.fault)
        } else {
            (false, 0, false)
        };
        self.settle();
        if left_fault {
            return Err(Fail::failed_because(
                F_PROTOCOL,
                "the serializer wrote a byte it stated no label for",
            ));
        }
        while let Some(end) = self.ends.pop() {
            if end.put(&mut wire).is_err() {
                self.ends.push(end);
                break;
            }
        }
        // A partial flush here and finish_output below share one answer.
        if wire.wrote {
            self.wire_pending = false;
        }
        Ok(self.ends.is_empty() && !left_full && left_held == 0 && self.stream.is_none())
    }

    pub(crate) fn owed(&mut self) -> (VecDeque<Event>, Vec<(u64, Wire)>) {
        let wires = self.finishing.drain(..).map(|s| (s.id, s.wire)).collect();
        (std::mem::take(&mut self.events), wires)
    }

    fn drain_events(&mut self, out: &mut impl Put, control: bool) -> Result<(), Fail> {
        let mut progressed = false;
        while let Some(event) = self.events.pop_front() {
            let more = !self.events.is_empty() || event.has_suffix();
            if ((control || more) && !event.fits_before_control(out))
                || event.write_one(out).is_err()
            {
                self.events.push_front(event);
                if !progressed {
                    return Err(Fail::failed_because(
                        F_LIMIT,
                        "the answer cannot fit the first deferred request record",
                    ));
                }
                break;
            }
            if let Event::Head { stream, .. } = &event {
                if let Some(s) = self.this(*stream) {
                    s.wire.told = true;
                }
            }
            event.advance(&mut self.events);
            progressed = true;
        }
        Ok(())
    }

    fn next_wake(&self) -> Option<u64> {
        let between = self
            .stream
            .as_ref()
            .is_none_or(|s| matches!(s.phase, Phase::Done));
        if self.over || !self.armed || !between || self.has_pending() {
            return None;
        }
        self.since.map(|t| t.saturating_add(HEAD_TIMEOUT_NS))
    }

    pub(crate) fn finish(
        &mut self,
        mio: &mut MemIo,
        out: &mut impl Put,
        now: u64,
        call: Call,
    ) -> Result<(), Fail> {
        if call == Call::Ingest && !self.events.is_empty() {
            let control = self.over
                || self.has_pending()
                || self.next_wake().is_some()
                || !self.ends.is_empty()
                || self.mio_dirty;
            self.drain_events(out, control)?;
            self.wire_pending = false;
        }
        self.finish_output(mio, out, now, call, false)
    }

    pub(crate) fn close(
        &mut self,
        mio: &mut MemIo,
        out: &mut impl Put,
        now: u64,
        revoked: bool,
    ) -> Result<(), Fail> {
        self.finish_output(mio, out, now, Call::Goodbye, revoked)
    }

    pub(crate) fn finish_output(
        &mut self,
        mio: &mut MemIo,
        out: &mut impl Put,
        now: u64,
        call: Call,
        revoked: bool,
    ) -> Result<(), Fail> {
        let mut wire = WireOutput::new(out);
        let (left_full, left_held, left_fault) = if self.mio_dirty {
            let mut leaving = Leaving {
                stream: &mut self.stream,
                finishing: &mut self.finishing,
            };
            let left = mio.flush(&mut wire, &mut leaving);
            if !left.full && left.held == 0 && !left.fault {
                self.mio_dirty = false;
            }
            (left.full, left.held, left.fault)
        } else {
            (false, 0, false)
        };
        self.settle();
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
            self.goodbye(revoked);
        }
        let mut ends_left = false;
        while let Some(end) = self.ends.pop() {
            if end.put(&mut wire).is_err() {
                self.ends.push(end);
                ends_left = true;
                break;
            }
        }
        self.settle();
        let waiting =
            !self.events.is_empty() || (self.stream.is_none() && self.has_pending() && !self.over);
        wire.check_retry(
            &mut self.wire_pending,
            left_full || ends_left,
            call == Call::Ingest,
        )?;
        let unfinished = waiting || left_full || ends_left;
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
                    self.next_wake()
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

// Wipe buffered peer bytes and encoded heads before freeing backing allocations.
impl Drop for Fast {
    fn drop(&mut self) {
        self.pending.zeroize();
        self.buf.zeroize();
        self.held.zeroize();
    }
}

#[cfg(test)]
impl Fast {
    /// Bytes of storage kept between messages.
    pub(crate) fn kept(&self) -> usize {
        self.buf.capacity() + self.held.capacity() + self.pending.capacity()
    }

    pub(crate) fn held_at(&self) -> *const u8 {
        self.pending.as_ptr()
    }
}

#[cfg(test)]
#[path = "tests/fast_queue_tests.rs"]
mod tests;
