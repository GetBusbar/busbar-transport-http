// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ACCEPTED SIDE'S HTTP/1.1 KEEP-ALIVE FAST PATH (SR6). A request the conn reads whole in one `ingest`
//! is served here, in the trait call itself: no hyper connection, no task on the conn's executor, no hub
//! lock, and one walk of each head ([`crate::h1`]). What this session writes and when is hyper's, call for
//! call: the same wire bytes under the same labels, the same end marks and verdicts (rules L2 to L8, by
//! the hub's own [`Wire`]), the same events, WAKE_AT and CLOSE. Only the conn's byte pipe and label queue
//! (the SDK's `MemIo`, its executor unused) carry the output, so it leaves exactly as hyper's does.
//!
//! ONE MESSAGE AT A TIME, AS HYPER'S DISPATCHER READS THEM. A request is taken only when no message is
//! being answered or written. Bytes that arrive while one is are held, unread, and read the moment its
//! last byte is written (a body at its stated length, a chunked body's end), whether or not the engine's
//! END has come: as a request the fast path takes, or by hyper (made then, as the idle notice's next byte
//! makes it), which then serves the conn until it is between messages again. A stream whose message is
//! whole waits for the engine's END in `finishing`, where its end mark is stated.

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

/// hyper's bound on the next head's arrival (`server::HEADER_READ_TIMEOUT`), in nanoseconds.
const HEAD_TIMEOUT_NS: u64 = 30_000_000_000;

/// hyper's read buffer bound (`DEFAULT_MAX_BUFFER_SIZE`): the most bytes the fast path holds while a stream
/// is open. hyper's connection never reads more than this of a head it is waiting for.
pub(crate) const HOLD_MAX: usize = 8192 + 4096 * 100;

/// Where a stream's answer stands, as hyper's dispatcher would hold it.
enum Phase {
    /// The request is told; the engine has not answered.
    Unanswered,
    /// A head complete by itself (204, 304, an answer to HEAD, a stated length of 0), kept until the
    /// engine's END (rule L8). Its records are in `Fast::held`.
    Held(StatusCode),
    /// The answer was given in this call: it is encoded when the call's pieces are all in ([`Fast::drive`]).
    /// `held`: its records are in `Fast::held`, else in this call's HEAD piece.
    Given { status: StatusCode, held: bool },
    /// A refusal was given in this call, with its text.
    Refused(StatusCode),
    /// The head is out; the body is framed by `Enc`.
    Writing(Enc),
    /// Nothing more is written for the message (it is whole, or it was given up).
    Done,
}

/// A stream the fast path holds: the message being answered, or one whose end mark has not left.
pub(crate) struct Stream {
    id: u64,
    head_method: bool,
    te_trailers: bool,
    phase: Phase,
    /// Its output on the wire: the hub's own state machine and verdict (rules L5, L6).
    wire: Wire,
    /// The body queue hyper polls exists (the head was given) and hyper still polls it.
    queue: bool,
    /// The engine's END reached the queue.
    ended: bool,
    trailers: Option<HeaderMap>,
    /// The answer says `connection: close`: the conn ends after it.
    last: bool,
    /// STREAM_FULL was said: STREAM_WRITABLE is owed once the queue drains.
    full: bool,
}

/// The fast path's state of one accepted conn.
pub(crate) struct Fast {
    io: MemStream,
    labels: MemLabels,
    /// The highest stream number given (hyper's numbering continues after it).
    pub(crate) highest: u64,
    /// The message being answered or written. Once it is `Done` it moves to `finishing`, or goes
    /// ([`Fast::settle`]).
    stream: Option<Stream>,
    /// Streams whose message is whole (or given up) and whose end mark has not left: it waits for the
    /// engine's END, or for the pipe. Oldest first.
    finishing: Vec<Stream>,
    /// The engine asked for a graceful goodbye while a message was in flight: the conn ends once it is whole.
    closing: bool,
    /// Records the engine is owed that no answer had room for, or that an `emit` answer may not carry.
    events: VecDeque<Event>,
    /// The previous answer deferred wire output for lack of space.
    wire_pending: bool,
    /// End marks this session states itself, written after the parts.
    ends: Vec<WireEnd>,
    /// Bytes that arrived while a stream was open: read once it is over. Wiped when read.
    pending: Vec<u8>,
    /// The waiting bytes went past [`HOLD_MAX`]: they (and every byte after them) are in the conn's byte pipe.
    piped: bool,
    /// The far end shut its side.
    pub(crate) eof: bool,
    /// Nothing reads or writes this conn again: the next answer that may say CLOSE says it.
    pub(crate) over: bool,
    /// When the conn began waiting for its next head (hyper's header timer's start).
    pub(crate) since: Option<u64>,
    /// That timer runs: a hyper connection would hold it now.
    pub(crate) armed: bool,
    /// The encoded head, a refusal's or trailers' bytes: one block, kept while the conn is active.
    buf: Vec<u8>,
    /// The lines of the last head read.
    lines: Lines,
    /// A held head's records.
    held: Vec<u8>,
    /// `lines` were read over since the held head was read (a later HEAD piece): END reads them again.
    lines_stale: bool,
    /// The host's wall clock (Unix seconds) at this call: the `date` of a fast-path head that states none.
    pub(crate) wall: u64,
}

/// `id`'s stream among the one being answered and the finishing ones.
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

/// `stream` is one the conn has numbered, `highest` being the last (R_NOT_FOUND otherwise).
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

/// The image's say on each labelled record as it leaves: the hub's `Leaving`, for the fast streams.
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

/// Writes `bytes` for `stream` under one label, stated first (every byte in the pipe is under a label).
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
    // The pipe takes every byte at once; a shut or failed pipe is the flush's to report.
    let _ = Pin::new(io).poll_write(&mut cx, bytes);
}

/// Room for `more` bytes past `v`'s length. A block that must grow is copied into a new one and wiped
/// before it is freed (hyper's wiping reserve): no freed block keeps a byte of what it held.
pub(crate) fn grow_wiped(v: &mut Vec<u8>, more: usize) {
    if v.capacity() - v.len() >= more {
        return;
    }
    let mut grown = Vec::with_capacity(v.len().saturating_add(more).max(v.capacity() * 2));
    grown.extend_from_slice(v);
    v.zeroize();
    *v = grown;
}

/// Wipes `v` and gives its block back.
pub(crate) fn wipe_free(v: &mut Vec<u8>) {
    v.zeroize();
    *v = Vec::new();
}

/// The most bytes an encoded head adds to its lines (status line, framing lines, `date:`, the end).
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

    /// A message is being answered or written: hyper's dispatcher reads no next head until it is whole.
    pub(crate) fn in_message(&self) -> bool {
        self.stream
            .as_ref()
            .is_some_and(|s| !matches!(s.phase, Phase::Done))
    }

    /// No stream is held at all: none is being answered, and every end mark has left.
    fn quiet(&self) -> bool {
        self.stream.is_none()
            && self.finishing.is_empty()
            && self.ends.is_empty()
            && self.events.is_empty()
    }

    /// The streams this session holds (test probe).
    #[cfg(test)]
    pub(crate) fn open_count(&self) -> usize {
        usize::from(self.stream.is_some()) + self.finishing.len()
    }

    /// The bytes held while a stream is open (test probe).
    #[cfg(test)]
    pub(crate) fn held_len(&self) -> usize {
        self.pending.len()
    }

    /// Bytes wait to be read (held here, or kept in the conn's byte pipe past hyper's bound).
    pub(crate) fn has_pending(&self) -> bool {
        !self.pending.is_empty() || self.piped
    }

    /// Holds `bytes` (read later, [`Fast::take_pending`]). Past hyper's read bound ([`HOLD_MAX`]) nothing
    /// more is held here: what was held and everything after it goes to the conn's byte pipe, in order,
    /// where hyper's connection (made once the stream is over) reads it, as it would have on hyper's path.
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
        // An empty feed is the end of the conn: only bytes are fed here.
        if !bytes.is_empty() {
            mio.feed(bytes);
        }
    }

    /// The far end shut its side while bytes wait: once they are in the pipe, the end follows them there.
    pub(crate) fn hold_eof(&mut self, mio: &mut MemIo) {
        if self.piped && !self.eof {
            mio.feed(&[]);
        }
        self.eof = true;
    }

    /// The waiting bytes are in the conn's byte pipe (and the end, if it came): `true` once, for the
    /// hand-over to hyper.
    pub(crate) fn take_piped(&mut self) -> bool {
        std::mem::take(&mut self.piped)
    }

    /// The hand-over could not happen in this answer: the bytes stay in the pipe.
    pub(crate) fn keep_piped(&mut self) {
        self.piped = true;
    }

    /// The held bytes, for the caller to read; give them back with [`Fast::wipe_pending`].
    pub(crate) fn take_pending(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending)
    }

    /// Wipes read bytes and keeps their block.
    pub(crate) fn wipe_pending(&mut self, mut read: Vec<u8>) {
        // Spare capacity is never written without passing through `grow_wiped`.
        read.as_mut_slice().zeroize();
        read.clear();
        if self.pending.is_empty() {
            self.pending = read;
        }
    }

    /// hyper's header timer, as hyper's connection made again by an `ingest` or `timer` call starts it:
    /// from when it began waiting, or (a conn that speaks HTTP/1.1 and has waited for nothing) from now.
    pub(crate) fn arm(&mut self, now: u64, http1: bool) {
        // hyper is only made again with no stream open; a stream whose message is whole keeps the timer.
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

    /// The next head is overdue: hyper's header timeout ends the conn.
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

    /// The idle notice. A conn between messages holds no timer (hyper's connection is let go) and gives back
    /// the storage its tables grew to.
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

    /// The fast path hands the conn to hyper: nothing of its own is left open.
    pub(crate) fn hand_over(&mut self) {
        self.since = None;
        self.armed = false;
        self.eof = false;
    }

    /// hyper's connection was let go between messages: the fast path serves the conn from here.
    pub(crate) fn take_over(&mut self, highest: u64, since: Option<u64>) {
        self.highest = self.highest.max(highest);
        self.since = since;
        self.armed = false;
    }

    fn this(&mut self, stream: u64) -> Option<&mut Stream> {
        pick(&mut self.stream, &mut self.finishing, stream)
    }

    /// Takes the request `req` in `bytes` as the conn's next stream and tells it: STREAM_HEAD, then for a
    /// body STREAM_BODY and STREAM_END (the records hyper's service and body task tell, in their order).
    /// `later`: the call's answer may carry no event (an `emit`), so they wait in `events`.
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
        // The message before it, whole, waits in `finishing` for its end mark.
        self.settle();
        let id = self.highest + 1;
        self.highest = id;
        // A head was read: hyper's header timer is cancelled.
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
        // A fresh request gets the first use of this answer.
        self.wire_pending = false;
        // Older events go first: once one record waits, every later one waits behind it.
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

    /// The HEAD piece (`ServerSession::head`'s checks, in its order): the answer is given, or held.
    pub(crate) fn head(&mut self, stream: u64, whole: bool, bytes: &[u8]) -> Result<bool, Fail> {
        known(self.highest, stream)?;
        // The lines read here replace those of a head held until END.
        self.lines_stale = true;
        let status = self.lines.read(bytes)?;
        #[cfg(test)]
        crate::hub::cost::walked_out(1);
        if status == 101 {
            // No stream the fast path takes asked to upgrade.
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
        // The first `content-length` line, as a header map gives it: empty when its digits are all zeros, as
        // `ServerSession::head` reads it.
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
        let bodiless = status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED;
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
            // Kept until END; the body pieces of such a message are counted and dropped.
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

    /// The BODY piece (`Hub::queue`): `(full, taken)`. A body taken is framed by [`Fast::drive`] in this
    /// same call.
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

    /// The TRAILERS piece (`Hub::trailers`).
    pub(crate) fn trailers(&mut self, stream: u64, trailers: HeaderMap) -> Result<(), Fail> {
        known(self.highest, stream)?;
        if let Some(s) = self.this(stream).filter(|s| s.queue) {
            s.trailers = Some(trailers);
        }
        Ok(())
    }

    /// The END piece (`Hub::end`): the body queue ends, a held head is given, and an end mark the
    /// serializer reached first is stated.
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
            // Its lines again when a later HEAD piece refused as a conflict was read over them.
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

    /// RESET, and a refusal that cannot be a response (`Hub::abort`): an answer not yet given fails the
    /// conn (hyper's service future errs), a body being written is given up where it stands (the conn
    /// fails), a message already whole on the wire only ends failed.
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

    /// REFUSE (`ServerSession::refuse`): a status response with the text, when no head has gone out.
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

    /// The message is whole on the wire: hyper's dispatcher is between messages from here, whether or not
    /// the engine's END has come. The stream waits in `finishing` for its end mark, and the conn reads the
    /// next head (the caller reads what waits, [`Fast::ready_for_next`]) unless it ends here.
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

    /// No message is in flight and bytes wait: they are read now, as hyper's dispatcher reads its buffer
    /// the moment the last message is whole.
    pub(crate) fn ready_for_next(&self) -> bool {
        !self.over && !self.in_message() && self.has_pending()
    }

    /// What hyper's run does at the end of an `emit`: a head given in it is encoded (with what the call's
    /// pieces made of its body), then the body piece it took, then the end or the trailers once END is in.
    /// `stream`: the call's; `head`: its HEAD piece; `body`: the BODY piece the queue took; `text`: a
    /// refusal's.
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
        // The head.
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
                        // The head is the whole message.
                        self.labels.end(id, Ended::Flush);
                        self.message_done(now);
                        return;
                    }
                    s.phase = Phase::Writing(h.enc);
                    write_head = true;
                }
                Err(h1::Refused) => {
                    // hyper refused the head: nothing is written, the message is given up, and a body
                    // it never drained is the far end's cancel.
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
        // The body piece.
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
        // The trailers, when the request takes them and the head announced them.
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
        // The end.
        match enc {
            Enc::Chunked(_) => {
                put(&mut self.io, &self.labels, id, false, b"0\r\n\r\n");
                self.labels.end(id, Ended::Flush);
                self.message_done(now);
            }
            Enc::Length(_) => {
                // Short of its stated length.
                self.labels.end(id, Ended::Failed(0));
                s.phase = Phase::Done;
                s.queue = false;
                self.over = true;
            }
        }
    }

    /// Moves a message that is whole (or given up) to `finishing`, and forgets every stream once nothing is
    /// owed for it and its output has ended.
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

    /// The session ends by the engine's decision (`emit(CLOSE)`): every stream whose end mark has not left
    /// ends failed. A revoke (`revoked`) ends the conn at once. Any other reason is hyper's graceful
    /// shutdown: a conn between messages ends at once, and a message in flight is finished first.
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

    /// Before the conn goes to hyper: what the fast path still owes the engine leaves in this answer (its
    /// events only when the answer may carry them, `events`; its parts and end marks). `false`: the answer
    /// has no room for all of it, and the conn stays here. Finishing streams go to the hub ([`Fast::owed`]).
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

    /// What hyper's connection takes over from the fast path once [`Fast::drained`]: the records no answer
    /// carried yet, and the output state of every finishing stream (its end mark then leaves from the hub).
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

    /// When the conn next needs a `timer` call: the next head's deadline while hyper's timer would run.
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

    /// `hub::finish` for the fast path, in its order: the events (when the call may carry them), the bytes
    /// as labelled parts with the end marks reached, the end marks this session states itself, one WAKE_AT,
    /// CLOSE once the conn is over.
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

    /// The engine's CLOSE piece, answered as [`Fast::finish`] answers a goodbye. `revoked`: its reason is
    /// CR_REVOKED (the conn's credential or grant is gone).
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
            // `hub::finish`'s rule: a goodbye answer carries all pending output, or the call fails.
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
                // Nothing is called on the session after its goodbye: the answer ends the conn.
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

/// The far end's bytes (held, or in a head read from them) and the heads this session encoded are wiped
/// before their blocks are freed, as hyper wipes its buffers.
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
