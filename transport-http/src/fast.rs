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
use busbar_plugin_sdk::memio::records::{WireEnd, END_FAILED, WIRE_CONTROL};
use busbar_plugin_sdk::memio::{Ended, MemIo, MemLabels, MemStream, Shape};
use busbar_plugin_sdk::typed::transport::{close, piece, HeadBuf};
use http::{HeaderMap, StatusCode};
use hyper::rt::Write as _;
use zeroize::Zeroize;

use crate::h1::{self, BodyLen, Enc, HeadLines, LineSet, Lines, RefusalLines};
use crate::hub::{Call, Event, Wire, FIRST_STREAM, HIGH_WATER, RESET_CANCEL};
use crate::{invalid, Put, WireOutput};

const HEAD_TIMEOUT_NS: u64 = 30_000_000_000;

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

// Grow `v` by copying into a fresh buffer and zeroizing the old backing allocation before free.
pub(crate) fn grow_wiped(v: &mut Vec<u8>, more: usize) {
    if v.capacity() - v.len() >= more {
        return;
    }
    let mut grown = Vec::with_capacity(v.len().saturating_add(more).max(v.capacity() * 2));
    grown.extend_from_slice(v);
    v.zeroize();
    *v = grown;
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
            ends: Vec::new(),
            pending: Vec::new(),
            piped: false,
            eof: false,
            over: false,
            since: None,
            armed: false,
            buf: Vec::new(),
            lines: Lines::default(),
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

    // Buffer pipelined bytes up to `HOLD_MAX`; overflow spills into `MemIo` for hyper handover.
    pub(crate) fn hold(&mut self, mio: &mut MemIo, bytes: &[u8]) {
        if !self.piped && self.pending.len().saturating_add(bytes.len()) <= HOLD_MAX {
            grow_wiped(&mut self.pending, bytes.len());
            self.pending.extend_from_slice(bytes);
            return;
        }
        if !self.piped {
            self.piped = true;
            if !self.pending.is_empty() {
                mio.feed(&self.pending);
            }
            wipe_free(&mut self.pending);
        }
        // Empty `mio.feed` signals EOF; only feed non-empty slices here.
        if !bytes.is_empty() {
            mio.feed(bytes);
        }
    }

    pub(crate) fn hold_eof(&mut self, mio: &mut MemIo) {
        if self.piped && !self.eof {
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
    }

    fn this(&mut self, stream: u64) -> Option<&mut Stream> {
        pick(&mut self.stream, &mut self.finishing, stream)
    }

    pub(crate) fn take(
        &mut self,
        bytes: &[u8],
        req: &h1::Request,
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
        let (_, groups) = self.lines.split();
        let control = wire_pending || !self.ends.is_empty();
        if !later
            && ((!control && whole)
                || req
                    .head_record_size(bytes)
                    .is_some_and(|need| out.fits_before_control(need)))
            && out
                .head_with(id, whole, |n| req.write(bytes, tls, groups, n))
                .is_ok()
        {
            if let Some(s) = self.stream.as_mut() {
                s.wire.told = true;
            }
        } else {
            let mut head = HeadBuf::new();
            req.write(bytes, tls, groups, &mut head)?;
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
        let empty = {
            let (spans, _) = self.lines.split();
            let lines = HeadLines { head: bytes, spans };
            (0..lines.count())
                .find(|&i| lines.name(i).eq_ignore_ascii_case(b"content-length"))
                .is_some_and(|i| {
                    let value = lines.value(i);
                    !value.is_empty() && value.iter().all(|byte| *byte == b'0')
                })
        };
        let Some(s) = pick(&mut self.stream, &mut self.finishing, stream) else {
            return Ok(false);
        };
        if !matches!(s.phase, Phase::Unanswered) {
            return Err(Fail::refused_because(
                refused::R_CONFLICT,
                "this stream's head was already sent",
            ));
        }
        let bodiless = matches!(
            status,
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
        );
        let complete_alone = bodiless || s.head_method || empty;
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
            grow_wiped(&mut self.held, bytes.len());
            self.held.extend_from_slice(bytes);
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
                self.labels.end(stream, Ended::Failed(0));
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
        head: &'a [u8],
        body: Option<&'a [u8]>,
        text: &'a [u8],
    ) {
        let Some(s) = self.stream.as_mut().filter(|s| s.id == stream) else {
            return;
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
                let more = (src.len() + HEAD_ROOM).saturating_sub(self.buf.len());
                grow_wiped(&mut self.buf, more);
                let (spans, groups) = self.lines.split();
                Some((
                    h1::encode_head(
                        &mut self.buf,
                        status,
                        &HeadLines { head: src, spans },
                        groups,
                        len,
                        s.head_method,
                        self.wall,
                    ),
                    len,
                ))
            }
            Phase::Refused(status) => {
                let len = if text.is_empty() {
                    BodyLen::None
                } else {
                    BodyLen::Known(text.len() as u64)
                };
                body = (!text.is_empty()).then_some(text);
                let more = HEAD_ROOM.saturating_sub(self.buf.len());
                grow_wiped(&mut self.buf, more);
                let (_, groups) = self.lines.split();
                Some((
                    h1::encode_head(
                        &mut self.buf,
                        status,
                        &RefusalLines,
                        groups,
                        len,
                        s.head_method,
                        self.wall,
                    ),
                    len,
                ))
            }
            _ => None,
        };
        let mut write_head = false;
        if let Some((encoded, len)) = encoded {
            match encoded {
                Ok(h) => {
                    s.last = h.last;
                    if h.enc == Enc::Length(0) {
                        put(&mut self.io, &self.labels, id, false, &self.buf);
                        self.labels.end(id, Ended::Flush);
                        self.message_done(now);
                        return;
                    }
                    s.phase = Phase::Writing(h.enc);
                    write_head = true;
                }
                Err(h1::Refused) => {
                    self.labels.end(id, Ended::Failed(0));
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
                    return;
                }
            }
        }
        let Phase::Writing(enc) = &mut s.phase else {
            return;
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
                self.labels.end(id, Ended::Failed(0));
                s.phase = Phase::Done;
                s.queue = false;
                self.over = true;
                return;
            }
        }
        if write_head {
            put(&mut self.io, &self.labels, id, false, &self.buf);
        }
        if let Some(chunk) = body.filter(|b| !b.is_empty()) {
            let eos = s.ended && s.trailers.is_none();
            match enc {
                Enc::Length(rest) => {
                    let owed = *rest;
                    let n = usize::try_from(owed).map_or(chunk.len(), |o| o.min(chunk.len()));
                    put(&mut self.io, &self.labels, id, true, &chunk[..n]);
                    *rest = owed.saturating_sub(n as u64);
                    if (chunk.len() as u64) >= owed {
                        self.labels.end(id, Ended::Flush);
                        self.message_done(now);
                        return;
                    }
                }
                Enc::Chunked(_) => {
                    self.buf.clear();
                    grow_wiped(&mut self.buf, 24);
                    h1::chunk_size(&mut self.buf, chunk.len());
                    put(&mut self.io, &self.labels, id, false, &self.buf);
                    put(&mut self.io, &self.labels, id, true, chunk);
                    if eos {
                        put(&mut self.io, &self.labels, id, false, b"\r\n0\r\n\r\n");
                        self.labels.end(id, Ended::Flush);
                        self.message_done(now);
                        return;
                    }
                    put(&mut self.io, &self.labels, id, false, b"\r\n");
                }
            }
        }
        if !s.ended {
            return;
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
                if h1::encode_trailers(&mut self.buf, allowed, trailers) {
                    put(&mut self.io, &self.labels, id, false, &self.buf);
                    self.labels.end(id, Ended::Flush);
                    self.message_done(now);
                    return;
                }
            }
        }
        match enc {
            Enc::Chunked(_) => {
                put(&mut self.io, &self.labels, id, false, b"0\r\n\r\n");
                self.labels.end(id, Ended::Flush);
                self.message_done(now);
            }
            Enc::Length(_) => {
                self.labels.end(id, Ended::Failed(0));
                s.phase = Phase::Done;
                s.queue = false;
                self.over = true;
            }
        }
    }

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
        self.finishing.retain(|s| !gone(s));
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
        let left = {
            let mut leaving = Leaving {
                stream: &mut self.stream,
                finishing: &mut self.finishing,
            };
            mio.flush(&mut wire, &mut leaving)
        };
        self.settle();
        if left.fault {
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
        Ok(self.ends.is_empty() && !left.full && left.held == 0 && self.stream.is_none())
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
                || !mio.is_settled();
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
        let left = {
            let mut leaving = Leaving {
                stream: &mut self.stream,
                finishing: &mut self.finishing,
            };
            mio.flush(&mut wire, &mut leaving)
        };
        self.settle();
        if left.fault {
            return Err(Fail::failed_because(
                F_PROTOCOL,
                "the serializer wrote a byte it stated no label for",
            ));
        }
        if call == Call::Goodbye {
            if left.full {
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
            left.full || ends_left,
            call == Call::Ingest,
        )?;
        let unfinished = waiting || left.full || ends_left;
        let closed = self.over && !unfinished && left.held == 0;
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
#[path = "tests/fast_queue_tests.rs"]
mod tests;
