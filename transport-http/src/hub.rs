// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared connection state between hyper tasks and synchronous transport trait calls:
//! event queues, per-stream outbound body queues, wire-label tracking, and answer serialization.

mod flow;
mod reset;
pub(crate) use flow::{Frames, INITIAL_STREAMS};
pub(crate) use reset::DialIo;

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll, Waker};

use busbar_plugin_sdk::fail::{
    failed::{F_LIMIT, F_PROTOCOL},
    refused::R_NOT_FOUND,
    Fail,
};
use busbar_plugin_sdk::memio::records::{
    self, SessionRec, WireEnd, END_FAILED, END_FLUSH, END_NO_BODY, END_SHUTDOWN, S_MULTIPLEX,
    WIRE_CONTROL, WIRE_PAYLOAD,
};
use busbar_plugin_sdk::memio::{Ended, MemExec, MemIo, MemLabels, Ran, Shape};
use busbar_plugin_sdk::typed::transport::{close, piece, Backlog, HeadBuf};
use busbar_plugin_sdk::typed::Full;
use bytes::{Buf, Bytes};
use http::HeaderMap;
use http_body::{Body, Frame, SizeHint};
use hyper::client::conn::{http1, http2};

use crate::wire;
use crate::{Put, WireOutput};

// Keep hyper's HTTP/2 receive windows aligned with the limits advertised to the engine.
pub(crate) const H2_SESSION: SessionRec = SessionRec {
    flags: S_MULTIPLEX,
    stream_window: 1 << 20,
    conn_window: 4 << 20,
};

fn register_waker(slot: &mut Option<Waker>, waker: &Waker) {
    if let Some(current) = slot {
        current.clone_from(waker);
    } else {
        *slot = Some(waker.clone());
    }
}

pub(crate) const HIGH_WATER: usize = 256 * 1024;
const LOW_WATER: usize = 64 * 1024;
const PIECE: usize = 16 * 1024;
// Coalesce consecutive short body chunks for the same stream up to `PIECE` to avoid per-frame overhead.
pub(crate) const JOIN_BELOW: usize = 1024;
pub(crate) const RUN_BUDGET: u32 = 256;

pub(crate) const FIRST_STREAM: u64 = 1;
// HTTP/2 wire error codes (RFC 9113 §7) plus transport-local timeout code.
pub(crate) const RESET_PROTOCOL: u32 = 1;
pub(crate) const RESET_REFUSED: u32 = 7;
pub(crate) const RESET_CANCEL: u32 = 8;
pub(crate) const RESET_TIMEOUT: u32 = 0xFFFF_0002;

// Whether an emit states a whole message with no body: HEAD with END, or HEAD alone flagged END_STREAM.
// `arg` holds HEAD flags only when HEAD arrives without BODY.
pub(crate) fn is_whole(pieces: u32, arg: u32) -> bool {
    pieces == (piece::HEAD | piece::END) || (pieces == piece::HEAD && arg & piece::END_STREAM != 0)
}

pub(crate) enum Event {
    /// Pre-encoded response head records in a zeroizing buffer.
    Head {
        stream: u64,
        end: bool,
        head: HeadBuf,
    },
    /// Boxed to keep `Event` small; encoded directly into the answer sink.
    Request {
        stream: u64,
        end: bool,
        parts: Box<http::request::Parts>,
        tls: bool,
    },
    /// Single body chunk (at most `PIECE` bytes).
    Body { stream: u64, bytes: Bytes },
    /// Coalesced short body chunks (at most `PIECE` bytes) for one stream.
    Joined { stream: u64, buf: Vec<u8> },
    /// Encoded trailer pairs in a zeroizing buffer.
    Trailers { stream: u64, pairs: HeadBuf },
    /// Clean end of peer stream input.
    End(u64),
    /// Stream reset; `flags` carries `RESET_NOT_PROCESSED` when the peer never acted.
    Reset { stream: u64, code: u32, flags: u32 },
    /// Outbound queue drained below `LOW_WATER`; stream accepts writes again.
    Writable(u64),
    /// Pre-encoded records handed off from the dial fast path before hyper takes over.
    Raw { stream: u64, records: Backlog },
}

impl Event {
    pub(crate) fn stream(&self) -> u64 {
        match self {
            Event::Head { stream, .. }
            | Event::Request { stream, .. }
            | Event::Body { stream, .. }
            | Event::Joined { stream, .. }
            | Event::Trailers { stream, .. }
            | Event::Reset { stream, .. }
            | Event::Raw { stream, .. }
            | Event::End(stream)
            | Event::Writable(stream) => *stream,
        }
    }

    pub(crate) fn has_suffix(&self) -> bool {
        matches!(self, Event::Body { bytes, .. } if bytes.len() > PIECE)
    }

    pub(crate) fn advance(self, events: &mut VecDeque<Event>) {
        if let Event::Body { stream, mut bytes } = self {
            if bytes.len() > PIECE {
                bytes.advance(PIECE);
                events.push_front(Event::Body { stream, bytes });
            }
        }
    }

    pub(crate) fn fits_before_control(&self, out: &mut impl Put) -> bool {
        let need = match self {
            Event::Head { head, .. } => 16usize.checked_add(head.len()).and_then(HeadBuf::room),
            Event::Request { parts, tls, .. } => wire::request_head_record_size(parts, *tls),
            Event::Body { bytes, .. } => 16usize
                .checked_add(bytes.len().min(PIECE))
                .and_then(HeadBuf::room),
            Event::Joined { buf, .. } => 16usize.checked_add(buf.len()).and_then(HeadBuf::room),
            Event::Trailers { pairs, .. } => {
                8usize.checked_add(pairs.len()).and_then(HeadBuf::room)
            }
            Event::End(_) | Event::Writable(_) => HeadBuf::room(8),
            Event::Reset { .. } => HeadBuf::room(16),
            Event::Raw { records, .. } => Some(records.len()),
        };
        need.is_some_and(|bytes| out.fits_before_control(bytes))
    }

    pub(crate) fn write_one(&self, w: &mut impl Put) -> Result<(), Full> {
        match self {
            Event::Head { stream, end, head } => w.head(*stream, *end, head),
            Event::Request {
                stream,
                end,
                parts,
                tls,
            } => w.head_with(*stream, *end, |nested| {
                wire::write_request_head(nested, parts, *tls)
            }),
            Event::Body { stream, bytes } => w.body(*stream, 0, &bytes[..bytes.len().min(PIECE)]),
            Event::Joined { stream, buf } => w.body(*stream, 0, &buf[..]),
            Event::Trailers { stream, pairs } => w.trailers(*stream, pairs),
            Event::End(stream) => w.stream_end(*stream),
            Event::Reset {
                stream,
                code,
                flags,
            } => w.reset(*stream, *code, *flags),
            Event::Writable(stream) => w.writable(*stream),
            Event::Raw { records, .. } => w.append(records),
        }
    }
}

pub(crate) struct OutQueue {
    // Inline first chunk avoids allocating `chunks` for single-chunk bodies.
    first: Option<Bytes>,
    chunks: VecDeque<Bytes>,
    queued: usize,
    ended: bool,
    trailers: Option<HeaderMap>,
    reset: Option<h2::Reason>,
    waker: Option<Waker>,
    full: bool,
    exact: Option<u64>,
    taken: u64,
    total: u64,
    // Open-ended body: size limit applies per chunk rather than cumulatively.
    streaming: bool,
    sender: Option<Waker>,
}

impl OutQueue {
    pub(crate) fn streaming() -> Self {
        let mut q = OutQueue::new(None);
        q.streaming = true;
        q
    }

    pub(crate) fn new(exact: Option<u64>) -> Self {
        OutQueue {
            first: None,
            chunks: VecDeque::new(),
            queued: 0,
            ended: false,
            trailers: None,
            reset: None,
            waker: None,
            full: false,
            exact,
            taken: 0,
            total: 0,
            streaming: false,
            sender: None,
        }
    }

    pub(crate) fn whole(bytes: Bytes) -> Self {
        let mut q = OutQueue::new(Some(bytes.len() as u64));
        q.queued = bytes.len();
        q.total = bytes.len() as u64;
        if !bytes.is_empty() {
            q.push(bytes);
        }
        q.ended = true;
        q
    }

    pub(crate) fn empty() -> Self {
        let mut q = OutQueue::new(Some(0));
        q.ended = true;
        q
    }

    fn push(&mut self, chunk: Bytes) {
        if self.first.is_none() && self.chunks.is_empty() {
            self.first = Some(chunk);
        } else {
            self.chunks.push_back(chunk);
        }
    }

    fn pop(&mut self) -> Option<Bytes> {
        self.first.take().or_else(|| self.chunks.pop_front())
    }

    // Hold the final length-completing HTTP/2 DATA chunk until END arrives so END_STREAM rides on it.
    fn holds_last(&self) -> bool {
        let Some(n) = self.exact else {
            return false;
        };
        let front = self.first.as_ref().or_else(|| self.chunks.front());
        !self.ended
            && self.reset.is_none()
            && front.is_some_and(|chunk| self.taken.saturating_add(chunk.len() as u64) >= n)
    }

    fn is_empty(&self) -> bool {
        self.first.is_none() && self.chunks.is_empty()
    }

    fn drained(&self) -> bool {
        self.ended && self.is_empty() && self.trailers.is_none()
    }
}

pub(crate) struct Served {
    pub(crate) upgrade: Vec<String>,
    pub(crate) head_method: bool,
}

// Per-stream wire-output state: ensures a stream emits WIRE_END at most once, never before
// STREAM_HEAD/STREAM_OPENED or (for non-failures) engine END, and never attributes later bytes to it.
#[derive(Default)]
pub(crate) struct Wire {
    pub(crate) told: bool,
    pub(crate) handed: bool,
    pub(crate) engine_ended: bool,
    pub(crate) refusal: bool,
    pub(crate) body_given: u64,
    pub(crate) payload_out: u64,
    pub(crate) serializer: Option<Ended>,
    pub(crate) ended: bool,
    pub(crate) finished: bool,
    pub(crate) cancelled: bool,
}

impl Wire {
    pub(crate) fn open(&self) -> bool {
        self.told && !self.ended
    }

    // Refusal bodies are transport-generated control bytes, not engine payload.
    pub(crate) fn label(&self, id: u64, class: u32) -> (u64, u32) {
        if class == WIRE_PAYLOAD && !self.refusal {
            (id, WIRE_PAYLOAD)
        } else {
            (id, WIRE_CONTROL)
        }
    }

    pub(crate) fn wrote(&mut self, class: u32, len: usize) {
        if class == WIRE_PAYLOAD && self.open() && !self.refusal {
            self.payload_out = self.payload_out.saturating_add(len as u64);
        }
    }

    pub(crate) fn end(&mut self, how: Ended) -> Option<(u32, u32)> {
        if self.ended {
            return None;
        }
        let how = if self.cancelled && !matches!(how, Ended::Failed(_)) {
            Ended::Failed(0)
        } else {
            how
        };
        if !self.told || (!matches!(how, Ended::Failed(_)) && !self.engine_ended) {
            self.serializer = Some(how);
            return None;
        }
        let mark = self.verdict(how);
        self.ended = true;
        Some(mark)
    }

    pub(crate) fn verdict(&self, how: Ended) -> (u32, u32) {
        let ok = match how {
            Ended::Failed(code) => return (END_FAILED, code),
            Ended::Shutdown => END_SHUTDOWN,
            Ended::Flush => END_FLUSH,
        };
        if self.refusal || self.payload_out == self.body_given {
            (ok, 0)
        } else if self.payload_out == 0 {
            // Protocol omitted the body (HEAD, 204, 304, or content-length: 0).
            (ok, END_NO_BODY)
        } else {
            // Partial body written on wire does not match engine-supplied byte count.
            (END_FAILED, 0)
        }
    }

    // Preview `end(Ended::Flush)` without mutating state so `AnswerSlab` writes stay atomic on `Full`.
    #[cfg(feature = "answer-slab")]
    pub(crate) fn preview_end(&self, pay_added: u64) -> Option<(u32, u32)> {
        if self.ended || !self.told || !self.engine_ended {
            return None;
        }
        if self.cancelled {
            return Some((END_FAILED, 0));
        }
        let payload_out = if self.refusal {
            self.payload_out
        } else {
            self.payload_out.saturating_add(pay_added)
        };
        if self.refusal || payload_out == self.body_given {
            Some((END_FLUSH, 0))
        } else if payload_out == 0 {
            Some((END_FLUSH, END_NO_BODY))
        } else {
            Some((END_FAILED, 0))
        }
    }
}

struct Stream {
    out: Option<OutQueue>,
    served: Option<Served>,
    held: Option<http::Response<OutBody>>,
    answer: Option<http::Response<OutBody>>,
    asker: Option<Waker>,
    abort_reason: Option<h2::Reason>,
    abandoned: bool,
    exchanged: bool,
    admitted: bool,
    reset_reported: bool,
    quiet: bool,
    live: u32,
    wire_id: Option<u32>,
    send_window: i64,
    wire: Wire,
    credit: u64,
    reader: Option<Waker>,
}

pub(crate) enum Sender {
    H1(http1::SendRequest<OutBody>),
    H2(http2::SendRequest<OutBody>),
}

impl Sender {
    fn is_closed(&self) -> bool {
        match self {
            Sender::H1(s) => s.is_closed(),
            Sender::H2(s) => s.is_closed(),
        }
    }
}

/// MemIo owns the connection task. A synchronous dispatch may finish it
/// first, so subsequent polls must remain ready without polling hyper again.
pub(crate) trait H2Driver: Send {
    fn poll(&mut self, cx: &mut Context<'_>, hub: &Hub) -> Poll<()>;
}

#[derive(Clone)]
struct H2Handle {
    driver: Weak<Mutex<dyn H2Driver>>,
    waker: Waker,
}

// Sorted VecDeque indexed by monotonically increasing stream ID: O(log n) lookup with no hashing
// or per-request allocations on keep-alive connections; released on idle via `State::shrink`.
#[derive(Default)]
struct Streams(VecDeque<(u64, Stream)>);

impl Streams {
    fn at(&self, id: u64) -> Result<usize, usize> {
        self.0.binary_search_by_key(&id, |(k, _)| *k)
    }
    fn get(&self, id: &u64) -> Option<&Stream> {
        self.at(*id).ok().map(|i| &self.0[i].1)
    }
    fn get_mut(&mut self, id: &u64) -> Option<&mut Stream> {
        match self.at(*id) {
            Ok(i) => Some(&mut self.0[i].1),
            Err(_) => None,
        }
    }
    fn insert(&mut self, id: u64, stream: Stream) {
        match self.at(id) {
            Ok(i) => self.0[i].1 = stream,
            Err(i) => {
                let open = self.0.len();
                if open == self.0.capacity() {
                    self.0.reserve_exact(open.max(1));
                }
                self.0.insert(i, (id, stream));
            }
        }
    }
    fn remove(&mut self, id: &u64) -> Option<Stream> {
        let i = self.at(*id).ok()?;
        self.0.remove(i).map(|(_, s)| s)
    }
    fn iter_mut(&mut self) -> impl Iterator<Item = (&u64, &mut Stream)> {
        self.0.iter_mut().map(|(id, s)| (&*id, s))
    }
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    fn ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.0.iter().map(|(id, _)| *id)
    }
    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.len()
    }
    fn shrink_to_fit(&mut self) {
        self.0.shrink_to_fit();
    }
}

/// A notice deferred for room still precedes CLOSE, even if the exchange
/// finished between the first attempt and the retry.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum CloseNotice {
    #[default]
    Unsent,
    Pending,
    Sent,
}

impl CloseNotice {
    pub(crate) fn pending(self) -> bool {
        self == Self::Pending
    }

    pub(crate) fn needs(self, announce: bool) -> bool {
        self.pending() || (self == Self::Unsent && announce)
    }

    pub(crate) fn write(
        &mut self,
        wire: &mut WireOutput<'_, impl Put>,
        call: Call,
        announce: bool,
        control: bool,
        fresh_room: bool,
    ) -> Result<bool, Fail> {
        if call == Call::Ingest && self.needs(announce) {
            wire.reserve = control;
            if records::put_no_new_streams(wire).is_ok() {
                *self = Self::Sent;
            } else if self.pending() && fresh_room && !wire.wrote {
                return Err(Fail::failed_because(
                    F_LIMIT,
                    "the answer cannot fit the deferred NO_NEW_STREAMS and control",
                ));
            } else {
                *self = Self::Pending;
            }
        }
        Ok(self.pending())
    }
}

pub(crate) struct State {
    events: VecDeque<Event>,
    streams: Streams,
    send: flow::SendWindows,
    opens: flow::Opens,
    resets: reset::Resets,
    // DATA taken during the current synchronous hyper poll until the next body poll or blocked send.
    sending: Option<u64>,
    next: u64,
    highest: u64,
    pub(crate) h2: bool,
    pub(crate) h2_server: bool,
    // Requests an accepted HTTP/2 peer reset before their answer, less the answered ones.
    unanswered_resets: u32,
    pub(crate) request_wire: u32,
    order: VecDeque<u64>,
    submitted: VecDeque<u64>,
    wires: BTreeMap<u32, u64>,
    wire_pending: bool,
    ends: Vec<WireEnd>,
    pub(crate) over: bool,
    pub(crate) recording: bool,
    // The newest HTTP/1 request hyper parsed and its exact body length; `None` when chunked.
    pub(crate) framed: Option<(u64, u64)>,
    conn: Option<Waker>,
    h2_driver: Option<H2Handle>,
    pub(crate) sender: Option<Sender>,
    pub(crate) waiters: Vec<Waker>,
    pub(crate) active: u32,
    pub(crate) no_new: bool,
    notice: CloseNotice,
}

impl State {
    #[cfg(test)]
    pub(crate) fn streams(&self) -> usize {
        self.streams.len()
    }

    pub(crate) fn quiet(&self) -> bool {
        self.streams.is_empty() && self.events.is_empty() && self.ends.is_empty() && !self.over
    }

    pub(crate) fn carried(&self) -> bool {
        self.highest > 0
    }

    /// An outgoing body is still unfinished, so an HTTP/1 dial cannot take another request.
    pub(crate) fn uploading(&self) -> bool {
        self.streams.0.iter().any(|(_, s)| s.out.is_some())
    }

    pub(crate) fn highest(&self) -> u64 {
        self.highest
    }

    pub(crate) fn resume(&mut self, highest: u64) {
        self.highest = self.highest.max(highest);
        self.next = self.next.max(self.highest + 1);
    }

    pub(crate) fn adopt_dial(
        &mut self,
        highest: u64,
        no_new: bool,
        notice: CloseNotice,
        events: VecDeque<Event>,
        ends: Vec<WireEnd>,
        wires: Vec<(u64, Wire)>,
    ) {
        self.adopt(highest, events, ends, wires);
        self.no_new |= no_new;
        self.notice = notice;
    }

    pub(crate) fn adopt(
        &mut self,
        highest: u64,
        events: VecDeque<Event>,
        ends: Vec<WireEnd>,
        wires: Vec<(u64, Wire)>,
    ) {
        self.resume(highest);
        for (id, wire) in wires {
            self.open_at(id, None, None, 0);
            if let Some(s) = self.streams.get_mut(&id) {
                s.wire = wire;
            }
        }
        for event in events.into_iter().rev() {
            self.events.push_front(event);
        }
        self.ends.extend(ends);
    }

    pub(crate) fn shrink(&mut self) {
        self.events.shrink_to_fit();
        self.streams.shrink_to_fit();
        self.order.shrink_to_fit();
        self.submitted.shrink_to_fit();
        self.ends.shrink_to_fit();
        self.waiters.shrink_to_fit();
        self.conn = None;
    }

    /// Validate against the stream watermark without retaining closed-stream history.
    /// HTTP/1 and dialled IDs are sequential; HTTP/2 requests use odd wire IDs, with lower
    /// skipped odd IDs intentionally treated as implicitly closed for late operations.
    pub(crate) fn known(&self, stream: u64) -> Result<(), Fail> {
        if stream != 0 && stream <= self.highest && (!self.h2_server || stream % 2 == 1) {
            Ok(())
        } else {
            Err(Fail::refused_because(
                R_NOT_FOUND,
                "no such stream on this conn",
            ))
        }
    }

    fn out(&mut self, stream: u64) -> Option<&mut OutQueue> {
        self.streams.get_mut(&stream)?.out.as_mut()
    }

    pub(crate) fn open(&mut self, out: Option<OutQueue>, served: Option<Served>, live: u32) -> u64 {
        let id = self.next.max(self.highest + 1);
        self.next = id + 1;
        self.open_at(id, out, served, live);
        id
    }

    pub(crate) fn open_at(
        &mut self,
        id: u64,
        out: Option<OutQueue>,
        served: Option<Served>,
        live: u32,
    ) {
        self.highest = self.highest.max(id);
        self.streams.insert(
            id,
            Stream {
                out,
                served,
                held: None,
                answer: None,
                asker: None,
                abort_reason: None,
                abandoned: false,
                exchanged: false,
                admitted: false,
                reset_reported: false,
                quiet: false,
                live,
                wire_id: None,
                send_window: self.send.open(id),
                wire: Wire::default(),
                credit: 0,
                reader: None,
            },
        );
    }

    pub(crate) fn told(&mut self, stream: u64) {
        let Some(s) = self.streams.get_mut(&stream) else {
            return;
        };
        s.wire.told = true;
        if let Some(Ended::Failed(code)) = s.wire.serializer {
            s.wire.serializer = None;
            s.wire.ended = true;
            self.ends.push(WireEnd {
                stream,
                how: END_FAILED,
                arg: code,
            });
            self.settle(stream);
        }
    }

    pub(crate) fn next_message(&mut self, stream: u64) {
        self.order.push_back(stream);
        self.handed(stream);
    }

    pub(crate) fn next_request(&mut self, stream: u64) {
        self.submitted.push_back(stream);
    }

    pub(crate) fn handed(&mut self, stream: u64) {
        if let Some(s) = self.streams.get_mut(&stream) {
            if self.h2_server && !s.wire.handed {
                self.unanswered_resets = self.unanswered_resets.saturating_sub(1);
            }
            s.wire.handed = true;
        }
    }

    pub(crate) fn tell(&mut self, event: Event) {
        if let Some(s) = self.streams.get_mut(&event.stream()) {
            if s.quiet {
                return;
            }
            if matches!(&event, Event::Reset { .. }) {
                if s.reset_reported {
                    return;
                }
                s.reset_reported = true;
            }
        }
        if let Event::Body { stream, bytes } = &event {
            if self.join(*stream, bytes) {
                return;
            }
        }
        self.events.push_back(event);
    }

    fn join(&mut self, stream: u64, bytes: &[u8]) -> bool {
        if bytes.len() >= JOIN_BELOW {
            return false;
        }
        let joined = match self.events.back_mut() {
            Some(Event::Joined { stream: last, buf })
                if *last == stream && buf.len() + bytes.len() <= PIECE =>
            {
                buf.extend_from_slice(bytes);
                return true;
            }
            Some(Event::Body {
                stream: last,
                bytes: queued,
            }) if *last == stream && queued.len() < JOIN_BELOW => {
                let mut buf = Vec::with_capacity(queued.len() + bytes.len());
                buf.extend_from_slice(&queued[..]);
                buf.extend_from_slice(bytes);
                buf
            }
            _ => return false,
        };
        if let Some(back) = self.events.back_mut() {
            *back = Event::Joined {
                stream,
                buf: joined,
            };
        }
        true
    }

    pub(crate) fn served(&mut self, stream: u64) -> Option<&mut Option<Served>> {
        self.streams
            .get_mut(&stream)
            .filter(|s| !s.abandoned)
            .map(|s| &mut s.served)
    }

    pub(crate) fn body(&mut self, stream: u64, queue: OutQueue) {
        if let Some(s) = self.streams.get_mut(&stream) {
            s.out = Some(queue);
            s.live += 1;
        }
    }

    pub(crate) fn hold(&mut self, stream: u64, resp: http::Response<OutBody>) {
        if let Some(s) = self.streams.get_mut(&stream) {
            s.held = Some(resp);
        }
    }

    // Returns `Some(resp)` if abandoned so the caller drops it outside the hub lock.
    #[must_use]
    pub(crate) fn answer(
        &mut self,
        stream: u64,
        resp: http::Response<OutBody>,
    ) -> Option<http::Response<OutBody>> {
        match self.streams.get_mut(&stream) {
            Some(s) if !s.abandoned => {
                s.answer = Some(resp);
                if let Some(asker) = s.asker.take() {
                    asker.wake();
                }
                None
            }
            _ => Some(resp),
        }
    }

    pub(crate) fn take_answer(
        &mut self,
        stream: u64,
        waker: &Waker,
    ) -> Poll<Result<http::Response<OutBody>, Aborted>> {
        let Some(s) = self.streams.get_mut(&stream) else {
            return Poll::Ready(Err(Aborted(h2::Reason::CANCEL.into())));
        };
        if let Some(resp) = s.answer.take() {
            s.asker = None;
            return Poll::Ready(Ok(resp));
        }
        if s.served.is_none() && s.held.is_none() {
            s.asker = None;
            let reason = s.abort_reason.take().unwrap_or(h2::Reason::CANCEL);
            self.settle(stream);
            return Poll::Ready(Err(Aborted(reason.into())));
        }
        register_waker(&mut s.asker, waker);
        Poll::Pending
    }

    /// hyper dropped its service future before taking the answer. Detach every response before
    /// releasing the lock: their bodies hold this hub and take its lock when dropped.
    #[must_use]
    pub(crate) fn abandon(&mut self, stream: u64) -> Option<http::Response<OutBody>> {
        let s = self.streams.get_mut(&stream)?;
        if s.abandoned {
            return None;
        }
        s.abandoned = true;
        s.abort_reason = None;
        s.served = None;
        s.asker = None;
        let response = s.held.take().or_else(|| s.answer.take());
        s.out = None;
        if !s.quiet && !s.reset_reported {
            s.reset_reported = true;
            self.events.push_back(Event::Reset {
                stream,
                code: RESET_CANCEL,
                flags: 0,
            });
        }
        s.quiet = true;
        if let Some(reader) = s.reader.take() {
            reader.wake();
        }
        // Only the `Answered` future calls this, and only before it has yielded the response to
        // hyper: no byte of the response can be pending, and any HTTP/1 label reserved for it
        // can be removed.
        if !s.wire.ended {
            s.wire.finished = true;
            if s.wire.told {
                s.wire.ended = true;
                self.ends.push(WireEnd {
                    stream,
                    how: END_FAILED,
                    arg: 0,
                });
            } else {
                s.wire.serializer = Some(Ended::Failed(0));
            }
        }
        self.order.retain(|id| *id != stream);
        self.settle(stream);
        response
    }

    // Returns any held response that could not be delivered so the caller drops it outside the lock.
    #[must_use]
    pub(crate) fn engine_end(
        &mut self,
        stream: u64,
        refusal: bool,
    ) -> Option<http::Response<OutBody>> {
        let s = self.streams.get_mut(&stream)?;
        s.wire.engine_ended = true;
        s.wire.refusal |= refusal;
        let held = s.held.take();
        let waiting = s.wire.serializer.take();
        if let Some(how) = waiting.filter(|_| !s.wire.ended) {
            let (how, arg) = s.wire.verdict(how);
            s.wire.ended = true;
            self.ends.push(WireEnd { stream, how, arg });
        }
        let unanswered = held.and_then(|resp| {
            if self.h2_server {
                self.handed(stream);
            } else {
                self.next_message(stream);
            }
            self.answer(stream, resp)
        });
        self.settle(stream);
        unanswered
    }

    pub(crate) fn stream_ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.streams.ids()
    }

    fn abort(
        &mut self,
        stream: u64,
        reason: h2::Reason,
    ) -> (Option<Waker>, Option<http::Response<OutBody>>) {
        self.events.retain(|e| e.stream() != stream);
        let Some(s) = self.streams.get_mut(&stream) else {
            return (None, None);
        };
        s.quiet = true;
        s.wire.cancelled = true;
        if let Some(wire) = s.wire_id.filter(|_| reason != h2::Reason::CANCEL) {
            self.resets
                .requested
                .entry(wire)
                .or_insert(u32::from(reason));
        }
        let answered = s.answer.take();
        let held = s.held.take();
        let unconsumed = answered.is_some();
        if s.served.is_some() || held.is_some() || unconsumed {
            s.abort_reason = Some(reason);
        }
        s.served = None;
        if let Some(asker) = s.asker.take() {
            asker.wake();
        }
        let waker = s.out.as_mut().and_then(|q| {
            q.reset = Some(reason);
            q.sender.take().or_else(|| q.waker.take())
        });
        let reader = s.reader.take();
        if s.wire.open() && (!s.wire.handed || unconsumed || s.wire.serializer.is_some()) {
            s.wire.ended = true;
            s.wire.serializer = None;
            self.ends.push(WireEnd {
                stream,
                how: END_FAILED,
                arg: 0,
            });
        }
        self.order.retain(|id| *id != stream);
        self.settle(stream);
        if let Some(r) = reader {
            r.wake();
        }
        debug_assert!(held.is_none() || answered.is_none());
        (waker, held.or(answered))
    }

    pub(crate) fn exchanged(&mut self, stream: u64, reset: Option<(u32, u32)>) {
        if let Some((code, flags)) = reset {
            self.tell(Event::Reset {
                stream,
                code,
                flags,
            });
        }
        if let Some(s) = self.streams.get_mut(&stream) {
            s.exchanged = true;
            // A completed response leaves its request body with the engine until END or RESET,
            // on HTTP/1 as on HTTP/2, including a cut after an upstream refusal. A failed
            // exchange errors its request body out instead of dropping it: a body found gone
            // reads as a clean end, and hyper would then finish a cut request with END_STREAM
            // or the last chunk.
            if reset.is_some() {
                if let Some(q) = s.out.as_mut() {
                    if q.reset.is_none() {
                        q.reset = Some(h2::Reason::CANCEL);
                    }
                    if let Some(w) = q.sender.take().or_else(|| q.waker.take()) {
                        w.wake();
                    }
                }
            }
            if !s.wire.ended && !s.wire.handed {
                s.wire.ended = true;
                self.ends.push(WireEnd {
                    stream,
                    how: END_FAILED,
                    arg: 0,
                });
            }
        }
        self.active = self.active.saturating_sub(1);
        self.release_open(stream);
        self.settle(stream);
    }

    fn release(&mut self, stream: u64) {
        if let Some(s) = self.streams.get_mut(&stream) {
            s.live = s.live.saturating_sub(1);
        }
        self.settle(stream);
    }

    pub(crate) fn settle(&mut self, stream: u64) {
        if self.streams.get(&stream).is_some_and(|s| {
            s.live == 0
                && s.served.is_none()
                && s.abort_reason.is_none()
                && s.held.is_none()
                && s.answer.is_none()
                && s.wire.ended
        }) {
            if let Some(wire) = self.streams.remove(&stream).and_then(|s| s.wire_id) {
                self.wires.remove(&wire);
            }
        }
    }

    fn label_of(&self, stream: u64, translate: bool) -> Option<u64> {
        if !translate {
            return Some(stream);
        }
        self.streams.get(&stream)?.wire_id.map(u64::from)
    }

    fn named(&self, label: u64, translate: bool) -> u64 {
        if !translate || label == 0 {
            return label;
        }
        u32::try_from(label)
            .ok()
            .and_then(|wire| self.wires.get(&wire).copied())
            .unwrap_or(0)
    }

    fn fail_open(&mut self) -> Vec<http::Response<OutBody>> {
        self.events.clear();
        // An unannounced request has no delivery entry at the engine. Release any response
        // bodies outside the lock, since their destructors re-enter this hub.
        let mut discarded = Vec::new();
        self.streams.0.retain_mut(|(_, s)| {
            if !s.wire.told {
                discarded.extend(s.held.take());
                discarded.extend(s.answer.take());
            }
            s.wire.told
        });
        for (id, s) in self.streams.iter_mut() {
            if s.wire.open() {
                s.wire.ended = true;
                self.ends.push(WireEnd {
                    stream: *id,
                    how: END_FAILED,
                    arg: 0,
                });
            }
        }
        discarded
    }
}

struct Leaving<'a> {
    st: &'a mut State,
    translate: bool,
}

impl Shape for Leaving<'_> {
    fn label(&self, stream: u64, class: u32) -> (u64, u32) {
        let id = self.st.named(stream, self.translate);
        self.st
            .streams
            .get(&id)
            .filter(|s| s.wire.open())
            .map_or((0, WIRE_CONTROL), |s| s.wire.label(id, class))
    }

    fn wrote(&mut self, stream: u64, class: u32, len: usize) {
        if class != WIRE_PAYLOAD {
            return;
        }
        let id = self.st.named(stream, self.translate);
        if let Some(s) = self.st.streams.get_mut(&id) {
            s.wire.wrote(class, len);
        }
    }

    fn sealed(&self, stream: u64, _slot: u32, _offset: u32, _len: u32) -> Option<u64> {
        let id = self.st.named(stream, self.translate);
        self.st
            .streams
            .get(&id)
            .is_some_and(|s| s.wire.open())
            .then_some(id)
    }

    fn end(&mut self, stream: u64, how: Ended) -> Option<(u64, u32, u32)> {
        let id = self.st.named(stream, self.translate);
        let (how, arg) = self.st.streams.get_mut(&id)?.wire.end(how)?;
        self.st.settle(id);
        Some((id, how, arg))
    }
}

pub(crate) struct Hub {
    state: Mutex<State>,
    pub(crate) exec: MemExec,
    pub(crate) closing: AtomicBool,
    // Set on HTTP/2 dials where hyper labels by wire stream ID rather than engine stream ID.
    translate: AtomicBool,
    labels: MemLabels,
}

impl Hub {
    pub(crate) fn new(exec: MemExec, labels: MemLabels) -> Arc<Hub> {
        Arc::new(Hub {
            state: Mutex::new(State {
                events: VecDeque::new(),
                streams: Streams::default(),
                send: flow::SendWindows::default(),
                opens: flow::Opens::default(),
                resets: reset::Resets::default(),
                sending: None,
                next: FIRST_STREAM,
                highest: 0,
                h2: false,
                h2_server: false,
                unanswered_resets: 0,
                request_wire: 0,
                order: VecDeque::new(),
                submitted: VecDeque::new(),
                wires: BTreeMap::new(),
                wire_pending: false,
                ends: Vec::new(),
                over: false,
                recording: true,
                framed: None,
                conn: None,
                h2_driver: None,
                sender: None,
                waiters: Vec::new(),
                active: 0,
                no_new: false,
                notice: CloseNotice::default(),
            }),
            exec,
            closing: AtomicBool::new(false),
            translate: AtomicBool::new(false),
            labels,
        })
    }

    pub(crate) fn translates(&self) {
        self.translate.store(true, Ordering::Release);
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        #[cfg(test)]
        cost::locked();
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn abandon(&self, stream: u64) {
        let response = self.lock().abandon(stream);
        drop(response);
    }

    pub(crate) fn tell(&self, event: Event) {
        self.lock().tell(event);
    }

    pub(crate) fn live(self: &Arc<Self>, stream: u64) -> Live {
        Live {
            hub: self.clone(),
            id: stream,
        }
    }

    pub(crate) fn conn(&self, waker: &Waker) {
        register_waker(&mut self.lock().conn, waker);
    }

    /// Publish a weak handle before handing out the sender or accepting
    /// streams. The driver itself holds the hub through its IO and labels.
    pub(crate) async fn drive_h2(
        &self,
        driver: impl H2Driver + 'static,
        started: impl FnOnce(&Waker),
    ) {
        let driver: Arc<Mutex<dyn H2Driver>> = Arc::new(Mutex::new(driver));
        let mut started = Some(started);
        std::future::poll_fn(|cx| {
            if let Some(started) = started.take() {
                self.lock().h2_driver = Some(H2Handle {
                    driver: Arc::downgrade(&driver),
                    waker: cx.waker().clone(),
                });
                started(cx.waker());
            }
            driver
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .poll(cx, self)
        })
        .await;
    }

    pub(crate) fn dispatch_h2(&self) {
        // IO and label callbacks take the hub lock. Release it before
        // polling, and keep future IO registered to the connection task.
        let Some(handle) = self.lock().h2_driver.clone() else {
            return;
        };
        if let Some(driver) = handle.driver.upgrade() {
            let mut driver = driver.lock().unwrap_or_else(PoisonError::into_inner);
            if driver
                .poll(&mut Context::from_waker(&handle.waker), self)
                .is_ready()
            {
                handle.waker.wake_by_ref();
            }
        }
    }

    pub(crate) fn close(&self) {
        self.closing.store(true, Ordering::Release);
        let waker = self.lock().conn.take();
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(crate) fn abort_all(&self) {
        let ended: Vec<(Option<Waker>, Option<http::Response<OutBody>>)> = {
            let mut st = self.lock();
            // Terminal revocation drops pending notifications, including those for retired streams.
            st.events.clear();
            let open: Vec<u64> = st.stream_ids().collect();
            open.into_iter()
                .map(|id| st.abort(id, h2::Reason::CANCEL))
                .collect()
        };
        // Drop held responses outside the hub lock because `OutBody::drop` re-locks.
        for (waker, held) in ended {
            drop(held);
            if let Some(w) = waker {
                w.wake();
            }
        }
    }

    pub(crate) fn revoke(&self) {
        self.abort_all();
        self.close();
    }

    pub(crate) fn queue(&self, stream: u64, bytes: &[u8], ceiling: u64) -> Result<bool, Fail> {
        let (waker, full) = {
            let mut st = self.lock();
            st.known(stream)?;
            let Some(s) = st.streams.get_mut(&stream) else {
                return Ok(false);
            };
            let len = bytes.len() as u64;
            let given = s.wire.body_given.saturating_add(len);
            let Some(q) = s
                .out
                .as_mut()
                .filter(|q| s.held.is_none() && !q.ended && q.reset.is_none())
            else {
                // A bodiless response still owes an END_NO_BODY verdict for discarded bytes.
                s.wire.body_given = given;
                return Ok(false);
            };
            let prior = if q.streaming { 0 } else { q.total };
            if len > ceiling.saturating_sub(prior) {
                return Err(Fail::failed_because(
                    F_LIMIT,
                    "the request body is over limits.request_body_max_bytes",
                ));
            }
            s.wire.body_given = given;
            if !q.streaming {
                q.total = prior + len;
            }
            if !bytes.is_empty() {
                q.queued += bytes.len();
                q.push(Bytes::copy_from_slice(bytes));
            }
            if q.queued >= HIGH_WATER {
                q.full = true;
            }
            (q.waker.take(), q.full)
        };
        if let Some(w) = waker {
            w.wake();
        }
        Ok(full)
    }

    pub(crate) fn end(&self, stream: u64) -> Result<(), Fail> {
        let (waker, unanswered) = {
            let mut st = self.lock();
            st.known(stream)?;
            let waker = st.out(stream).and_then(|q| {
                q.ended = true;
                q.waker.take()
            });
            (waker, st.engine_end(stream, false))
        };
        // Drop outside the lock because `OutBody::drop` re-locks.
        drop(unanswered);
        if let Some(w) = waker {
            w.wake();
        }
        Ok(())
    }

    pub(crate) fn trailers(&self, stream: u64, trailers: HeaderMap) -> Result<(), Fail> {
        let mut st = self.lock();
        st.known(stream)?;
        if let Some(q) = st.out(stream).filter(|q| !q.ended) {
            q.trailers = Some(trailers);
        }
        Ok(())
    }

    pub(crate) fn reset(&self, stream: u64, code: u32) -> Result<(), Fail> {
        let reason = match code {
            0 | piece::RESET_STALLED => h2::Reason::CANCEL,
            code => h2::Reason::from(code),
        };
        self.abort(stream, reason)
    }

    pub(crate) fn abort_refused(&self, stream: u64, arg: u32) -> Result<(), Fail> {
        let reason = if arg & 0xffff == u32::from(http::StatusCode::INTERNAL_SERVER_ERROR.as_u16())
        {
            h2::Reason::INTERNAL_ERROR
        } else {
            h2::Reason::CANCEL
        };
        self.abort(stream, reason)
    }

    fn abort(&self, stream: u64, reason: h2::Reason) -> Result<(), Fail> {
        let (waker, held) = {
            let mut st = self.lock();
            st.known(stream)?;
            st.abort(stream, reason)
        };
        // Drop outside the lock because `OutBody::drop` re-locks.
        drop(held);
        if let Some(w) = waker {
            w.wake();
        }
        Ok(())
    }

    /// Record cancellation at the point where the sender discarded its output. A body
    /// and its last pending DATA can be dropped separately, in either order.
    fn sender_failed(&self, st: &mut State, id: u64, report: bool) {
        let Some(s) = st.streams.get_mut(&id) else {
            return;
        };
        if s.wire.finished || s.wire.ended {
            return;
        }
        s.wire.finished = true;
        st.release_open(id);
        if let Some(label) = st.label_of(id, self.translate.load(Ordering::Acquire)) {
            self.labels.end(label, Ended::Failed(0));
        }
        if report {
            st.tell(Event::Reset {
                stream: id,
                code: RESET_CANCEL,
                flags: 0,
            });
            if let Some(s) = st.streams.get_mut(&id) {
                s.quiet = true;
                if let Some(reader) = s.reader.take() {
                    reader.wake();
                }
            }
        }
    }

    pub(crate) fn consumed(&self, stream: u64, bytes: u64) -> Result<(), Fail> {
        let reader = {
            let mut st = self.lock();
            st.known(stream)?;
            st.streams.get_mut(&stream).and_then(|s| {
                s.credit = s.credit.saturating_add(bytes);
                s.reader.take()
            })
        };
        if let Some(r) = reader {
            r.wake();
        }
        Ok(())
    }

    pub(crate) fn exchange_alive(&self, stream: u64, waker: &Waker) -> bool {
        let mut st = self.lock();
        let Some(s) = st.streams.get_mut(&stream).filter(|s| !s.quiet) else {
            return false;
        };
        register_waker(&mut s.reader, waker);
        true
    }

    pub(crate) fn take_credit(&self, stream: u64, waker: &Waker) -> Option<u64> {
        let mut st = self.lock();
        let s = st.streams.get_mut(&stream).filter(|s| !s.quiet)?;
        let credit = std::mem::take(&mut s.credit);
        register_waker(&mut s.reader, waker);
        Some(credit)
    }
}

/// Hyper may own a DATA chunk across polls, waiting for capacity without polling
/// OutBody again. Wrap its HTTP/2 tasks so RESET can wake and drop just that sender
/// before another capacity poll. Dropping the stream handles asks h2 for CANCEL.
#[derive(Clone)]
pub(crate) struct H2Exec(pub(crate) Arc<Hub>);

impl<F: Future<Output = ()> + Send + 'static> hyper::rt::Executor<F> for H2Exec {
    fn execute(&self, task: F) {
        let hub = self.0.clone();
        // The client polls a new body pipe eagerly and spawns it only on Pending.
        // The server first polls its body inside the spawned service task.
        let mut blocked = hub.lock().sending.take();
        hyper::rt::Executor::execute(&self.0.exec, async move {
            let mut task = pin!(task);
            std::future::poll_fn(|cx| {
                if let Some(id) = blocked.take() {
                    let mut st = hub.lock();
                    let Some(q) = st.out(id) else {
                        return Poll::Ready(());
                    };
                    q.sender = None;
                    if q.reset.is_some() {
                        return Poll::Ready(());
                    }
                    // If capacity is still zero, this same chunk remains with the task.
                    st.sending = Some(id);
                }
                let result = task.as_mut().poll(cx);
                let mut st = hub.lock();
                if let Some(id) = st.sending.take() {
                    if result.is_pending() {
                        if let Some(q) = st.out(id) {
                            register_waker(&mut q.sender, cx.waker());
                            blocked = Some(id);
                        }
                    }
                }
                result
            })
            .await
        });
    }
}

/// A DATA frame can leave the queue and still be discarded by the sender.
/// Track its unread bytes until h2 consumes them, independently of the body's lifetime.
#[derive(Debug)]
pub(crate) struct OutData {
    bytes: Bytes,
    sender: Option<(std::sync::Weak<Hub>, u64)>,
}

impl std::ops::Deref for OutData {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Buf for OutData {
    fn remaining(&self) -> usize {
        self.bytes.len()
    }

    fn chunk(&self) -> &[u8] {
        &self.bytes
    }

    fn advance(&mut self, cnt: usize) {
        self.bytes.advance(cnt);
    }
}

impl Drop for OutData {
    fn drop(&mut self) {
        if self.bytes.is_empty() {
            return;
        }
        let Some((weak, id)) = self.sender.take() else {
            return;
        };
        let Some(hub) = weak.upgrade() else {
            return;
        };
        let mut st = hub.lock();
        // Discarded bytes did not consume connection credit. A different stream can use it.
        st.add_connection_credit(self.bytes.len() as i64);
        // A live dial exchange reports the peer's own reset code and retry flags.
        let report = st.h2_server || st.streams.get(&id).is_some_and(|s| s.exchanged);
        hub.sender_failed(&mut st, id, report);
    }
}

pub(crate) struct Sink {
    pub(crate) hub: Arc<Hub>,
}

impl std::fmt::Debug for Sink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HttpLabels")
    }
}

impl hyper::serialization::Labels for Sink {
    // Returns 0 for hyper-generated messages (e.g. 400 parse errors) belonging to the connection.
    fn message(&self) -> u64 {
        self.hub.lock().order.pop_front().unwrap_or(0)
    }

    fn request(&self, wire: Option<u32>) {
        let mut st = self.hub.lock();
        let Some(id) = st.submitted.pop_front() else {
            return;
        };
        if let Some(wire) = wire {
            if let Some(s) = st.streams.get_mut(&id) {
                s.wire_id = Some(wire);
                s.wire.handed = true;
                st.wires.insert(wire, id);
            }
        }
    }

    fn span(&self, stream: u64, payload: bool, len: usize) {
        if self.hub.translate.load(Ordering::Acquire) {
            self.hub.lock().resets.encoded += len as u64;
        }
        self.hub.labels.span(stream, payload, len);
    }

    fn sealed(&self, stream: u64, slot: u32, offset: u32, len: u32) {
        self.hub.labels.sealed(stream, slot, offset, len);
    }

    fn end(&self, stream: u64, how: hyper::serialization::End) {
        let mut how = match how {
            hyper::serialization::End::Flush => Ended::Flush,
            hyper::serialization::End::Shutdown => Ended::Shutdown,
            hyper::serialization::End::Failed(code) => Ended::Failed(code),
        };
        {
            let mut st = self.hub.lock();
            let translate = self.hub.translate.load(Ordering::Acquire);
            if let (true, Ended::Failed(code)) = (translate, how) {
                how = Ended::Failed(st.resets.reason(stream as u32, code));
            }
            let id = st.named(stream, translate);
            if let Some(s) = st.streams.get_mut(&id) {
                s.wire.finished = true;
            }
            st.release_open(id);
        }
        self.hub.labels.end(stream, how);
    }
}

pub(crate) struct Live {
    pub(crate) hub: Arc<Hub>,
    pub(crate) id: u64,
}

impl Drop for Live {
    fn drop(&mut self) {
        self.hub.lock().release(self.id);
    }
}

#[derive(Debug)]
pub(crate) struct Aborted(h2::Error);

impl std::fmt::Display for Aborted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the stream was ended by its owner")
    }
}

impl std::error::Error for Aborted {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

// Hyper writes the final framing unit (last chunk / END_STREAM) only once this body reports EOF,
// which is gated on `OutQueue::ended` so completion never precedes the engine's END piece.
pub(crate) struct OutBody {
    hub: Arc<Hub>,
    id: u64,
    done: bool,
    // Server response bodies report mid-stream drop as STREAM_RESET; client request bodies do not.
    reports_cancel: bool,
}

impl OutBody {
    pub(crate) fn new(hub: Arc<Hub>, id: u64, reports_cancel: bool) -> Self {
        OutBody {
            hub,
            id,
            done: false,
            reports_cancel,
        }
    }

    pub(crate) fn empty(hub: Arc<Hub>) -> Self {
        OutBody {
            hub,
            id: 0,
            done: true,
            reports_cancel: false,
        }
    }
}

impl Body for OutBody {
    type Data = OutData;
    type Error = h2::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<OutData>, Self::Error>>> {
        let this = &mut *self;
        let id = this.id;
        if id == 0 {
            return Poll::Ready(None);
        }
        let mut guard = this.hub.lock();
        // Another body poll means the previous DATA was accepted by h2.
        guard.sending = None;
        let State {
            streams,
            events,
            send,
            sending,
            h2,
            ..
        } = &mut *guard;
        let Some(s) = streams.get_mut(&id) else {
            this.done = true;
            return Poll::Ready(None);
        };
        let Some(q) = s.out.as_mut() else {
            this.done = true;
            return Poll::Ready(None);
        };
        if let Some(reason) = q.reset {
            s.out = None;
            return Poll::Ready(Some(Err(reason.into())));
        }
        // Hold the final length-completing HTTP/2 DATA chunk until END, but release high-water so END can arrive.
        if *h2 && q.holds_last() {
            if q.full {
                q.full = false;
                events.push_back(Event::Writable(id));
            }
            register_waker(&mut q.waker, cx.waker());
            return Poll::Pending;
        }
        if let Some(mut chunk) = q.pop() {
            if *h2 {
                let available = send.connection.min(s.send_window).max(0) as usize;
                if available == 0 {
                    // Keep the body pollable. RESET wakes it and returns the requested
                    // h2 error even if the peer never grants another byte.
                    q.first = Some(chunk);
                    register_waker(&mut q.waker, cx.waker());
                    return Poll::Pending;
                }
                if chunk.len() > available {
                    q.first = Some(chunk.split_off(available));
                }
                send.connection -= chunk.len() as i64;
                s.send_window -= chunk.len() as i64;
            }
            q.queued -= chunk.len();
            q.taken += chunk.len() as u64;
            if q.full && q.queued <= LOW_WATER {
                q.full = false;
                events.push_back(Event::Writable(id));
            }
            if *h2 {
                *sending = Some(id);
            }
            let sender = (*h2).then(|| (Arc::downgrade(&this.hub), id));
            return Poll::Ready(Some(Ok(Frame::data(OutData {
                bytes: chunk,
                sender,
            }))));
        }
        if q.ended {
            let trailers = q.trailers.take();
            s.out = None;
            this.done = true;
            return Poll::Ready(trailers.map(|t| Ok(Frame::trailers(t))));
        }
        register_waker(&mut q.waker, cx.waker());
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        if self.id == 0 {
            return true;
        }
        self.hub
            .lock()
            .out(self.id)
            .is_none_or(|q| q.drained() && q.reset.is_none())
    }

    fn size_hint(&self) -> SizeHint {
        if self.id == 0 {
            return SizeHint::with_exact(0);
        }
        match self.hub.lock().out(self.id) {
            Some(OutQueue {
                exact: Some(n),
                taken,
                ..
            }) => SizeHint::with_exact(n.saturating_sub(*taken)),
            _ => SizeHint::default(),
        }
    }
}

impl Drop for OutBody {
    fn drop(&mut self) {
        if self.id == 0 {
            return;
        }
        let mut st = self.hub.lock();
        if st.sending == Some(self.id) {
            st.sending = None;
        }
        // When the queue is drained, an unconsumed final frame can still report a
        // cancellation through OutData. A fully consumed frame needs no further action.
        let unfinished = st
            .streams
            .get_mut(&self.id)
            .and_then(|s| s.out.take())
            .is_some_and(|q| !q.drained());
        if unfinished {
            self.hub
                .sender_failed(&mut st, self.id, self.reports_cancel && !self.done);
        }
        st.release(self.id);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Call {
    Begin(SessionRec),
    Ingest,
    Emit,
    Goodbye,
}

// Drives `MemIo` tasks and writes records in protocol order; only `Ingest` carries events and CLOSE.
pub(crate) fn finish(
    mio: &mut MemIo,
    hub: &Hub,
    out: &mut impl Put,
    now: u64,
    call: Call,
) -> Result<(), Fail> {
    // A newly produced event gets one chance to defer. On retry the first record must fit.
    let deferred = call == Call::Ingest && !hub.lock().events.is_empty();
    let ran = mio.run(now, RUN_BUDGET);
    if ran == Ran::BudgetLeft {
        // Once h2 accepts final DATA and the other half has ended, neither
        // side retains a handle to reset it. Flush uploads and responses
        // before the next ingest can revoke their credit.
        hub.dispatch_h2();
    }
    if let Call::Begin(session) = call {
        session.put(out)?;
    }
    let mut st = hub.lock();
    if ran != Ran::BudgetLeft {
        // The driver drained every runnable cancellation. A peer that had
        // already closed both halves owes no local RST_STREAM.
        st.resets.requested.clear();
    }
    let announce = !st.over && (st.no_new || st.sender.as_ref().is_some_and(Sender::is_closed));
    let mut progressed = false;
    if call == Call::Ingest {
        let control = st.over
            || st.notice.needs(announce)
            || ran != Ran::Idle
            || !st.ends.is_empty()
            || mio.next_wake().is_some()
            || !mio.is_settled();
        while let Some(event) = st.events.pop_front() {
            if matches!(&event, Event::Body { bytes, .. } if bytes.is_empty()) {
                continue;
            }
            let more = !st.events.is_empty() || event.has_suffix();
            if ((control || more) && !event.fits_before_control(out))
                || event.write_one(out).is_err()
            {
                st.events.push_front(event);
                if deferred && !progressed {
                    return Err(Fail::failed_because(
                        F_LIMIT,
                        "the answer cannot fit the first deferred record",
                    ));
                }
                break;
            }
            progressed = true;
            if let Event::Head { stream, .. } | Event::Request { stream, .. } = &event {
                st.told(*stream);
            }
            event.advance(&mut st.events);
        }
    }
    // Emit wire parts before locally generated end marks so stream bytes precede any end verdict.
    let waiting = !st.events.is_empty();
    let mut wire = WireOutput::new(out);
    let left = {
        let mut leaving = Leaving {
            st: &mut st,
            translate: hub.translate.load(Ordering::Acquire),
        };
        mio.flush(&mut wire, &mut leaving)
    };
    if left.fault {
        return Err(Fail::failed_because(
            F_PROTOCOL,
            "the serializer wrote a byte it stated no label for",
        ));
    }
    let mut discarded = Vec::new();
    if call == Call::Goodbye {
        if left.full {
            return Err(Fail::failed_because(
                F_LIMIT,
                "the goodbye answer cannot fit all pending output",
            ));
        }
        discarded = st.fail_open();
    } else if st.over && !st.h2 && !left.full && left.held == 0 {
        // A short final HTTP/1 write leaves hyper's failure label behind spans for bytes
        // it discarded. Once the pipe is empty and closed, that label cannot advance.
        let missing = st.streams.iter_mut().find_map(|(id, s)| {
            let w = &mut s.wire;
            if w.open() && w.handed && w.engine_ended && w.serializer.is_none() {
                w.ended = true;
                Some(*id)
            } else {
                None
            }
        });
        if let Some(stream) = missing {
            st.ends.push(WireEnd {
                stream,
                how: END_FAILED,
                arg: 0,
            });
            st.settle(stream);
        }
    }
    let mut ends_left = false;
    while let Some(end) = st.ends.pop() {
        if end.put(&mut wire).is_err() {
            st.ends.push(end);
            ends_left = true;
            break;
        }
    }
    wire.check_retry(
        &mut st.wire_pending,
        left.full || ends_left,
        call == Call::Ingest && !progressed && !waiting,
    )?;
    let pending = waiting || left.full || ends_left;
    let control = pending || st.over || ran != Ran::Idle || mio.next_wake().is_some();
    let notice = st
        .notice
        .write(&mut wire, call, announce, control, !progressed && !pending)?;
    // EOF can wake more exchanges than fit in this run. Their resets and
    // wire ends must precede CLOSE, even when the pipe itself is empty.
    let unfinished = pending || notice || ran == Ran::BudgetLeft;
    let over = st.over;
    drop(st);
    drop(discarded);

    let closed = (over || ran == Ran::Closed) && !unfinished && left.held == 0;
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
            let wake = if closed && call == Call::Ingest {
                None
            } else if unfinished || closed {
                Some(now)
            } else {
                mio.next_wake()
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

// Emit TAKEN first before mutating session state so a full answer buffer fails cleanly without data loss.
pub(crate) fn put_taken(out: &mut impl Put, n: usize) -> Result<(), Fail> {
    let value = u32::try_from(n)
        .map_err(|_| Fail::failed_because(F_LIMIT, "an input longer than TAKEN can state"))?;
    out.taken(value)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod cost {
    use std::cell::Cell;

    thread_local! {
        static LOCKS: Cell<u64> = const { Cell::new(0) };
        static SPAWNS: Cell<u64> = const { Cell::new(0) };
        static INBOUND: Cell<u64> = const { Cell::new(0) };
        static OUTBOUND: Cell<u64> = const { Cell::new(0) };
        static PARSES: Cell<u64> = const { Cell::new(0) };
        static WIPED: Cell<u64> = const { Cell::new(0) };
    }

    fn add(c: &'static std::thread::LocalKey<Cell<u64>>, n: u64) {
        c.with(|c| c.set(c.get() + n));
    }

    pub(crate) fn locked() {
        add(&LOCKS, 1);
    }

    pub(crate) fn spawned() {
        add(&SPAWNS, 1);
    }

    pub(crate) fn walked_in(n: u64) {
        add(&INBOUND, n);
    }

    pub(crate) fn walked_out(n: u64) {
        add(&OUTBOUND, n);
    }

    pub(crate) fn parsed_in() {
        add(&PARSES, 1);
    }

    /// Counts the zero bytes of a buffer about to be freed.
    pub(crate) fn wiped(freed: &[u8]) {
        add(&WIPED, freed.iter().filter(|b| **b == 0).count() as u64);
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct Cost {
        pub(crate) hub_locks: u64,
        pub(crate) spawned_tasks: u64,
        pub(crate) inbound_head_walks: u64,
        pub(crate) outbound_head_walks: u64,
        pub(crate) dialled_head_parses: u64,
        pub(crate) wiped_trailer_bytes: u64,
    }

    pub(crate) fn take() -> Cost {
        let read = |c: &'static std::thread::LocalKey<Cell<u64>>| c.with(|c| c.replace(0));
        Cost {
            hub_locks: read(&LOCKS),
            spawned_tasks: read(&SPAWNS),
            inbound_head_walks: read(&INBOUND),
            outbound_head_walks: read(&OUTBOUND),
            dialled_head_parses: read(&PARSES),
            wiped_trailer_bytes: read(&WIPED),
        }
    }
}
