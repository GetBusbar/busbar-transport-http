// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the connection's hyper tasks and the session's trait methods share (one lock): the events the tasks
//! produce for the engine, one record per stream (its outbound body queue, its pending answer, the state of
//! its output on the wire), the label sink hyper writes into, and the answer writer ([`finish`]).
//!
//! THE OUTPUT MODEL (transport 2.0). Every byte this session writes leaves as a WIRE_PART under the label
//! hyper stated when it encoded it; a sealed value's place leaves as a WIRE_SEALED; each stream's output ends
//! with exactly one WIRE_END. The engine makes no call about delivery and this session keeps nothing on its
//! behalf: no hold, no release, no table of answers. The one duty (rule L8) is hyper's own behaviour made
//! sure of here: the unit that completes a message is produced only once the engine's END piece has arrived.
//!
//! Tasks run synchronously inside the session's trait methods, so the events a task tells are
//! written into that same call's answer. An `emit` answer carries no STREAM_* record but STREAM_OPENED and
//! STREAM_FULL, so an event told during an `emit` waits for the next `ingest` or `timer`, and `finish` asks
//! for that call with a WAKE_AT for "now".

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

/// HTTP/2 receive windows for both roles, in bytes. Give hyper the same limits the engine sees.
pub(crate) const H2_SESSION: SessionRec = SessionRec {
    flags: S_MULTIPLEX,
    stream_window: 1 << 20,
    conn_window: 4 << 20,
};

/// Keep the current task waker across polls. `Waker::clone_from` reuses it if both wake the same task.
fn register_waker(slot: &mut Option<Waker>, waker: &Waker) {
    if let Some(current) = slot {
        current.clone_from(waker);
    } else {
        *slot = Some(waker.clone());
    }
}

/// A stream's outbound queue is full (STREAM_FULL) at this many queued bytes.
pub(crate) const HIGH_WATER: usize = 256 * 1024;
/// ... and writable again (STREAM_WRITABLE) once it drains to this.
const LOW_WATER: usize = 64 * 1024;
/// The most bytes one STREAM_BODY record carries.
const PIECE: usize = 16 * 1024;
/// A body piece shorter than this, told right after another short piece of the same stream, is joined to
/// it (up to PIECE): a peer that sends its body a few bytes per frame or chunk makes one record per PIECE,
/// not one queued event and one record per frame.
const JOIN_BELOW: usize = 1024;
/// The polls one trait call may spend inside the conn's tasks (`MemIo::run`'s budget; the rest is a WAKE_AT).
pub(crate) const RUN_BUDGET: u32 = 256;

/// The first request's stream: the only one an upgrade may answer (the kept bytes start at its head).
pub(crate) const FIRST_STREAM: u64 = 1;
/// The reset code of a stream that failed on the wire (h2 PROTOCOL_ERROR's value).
pub(crate) const RESET_PROTOCOL: u32 = 1;
/// The reset code of a stream the far end refused before acting on it (h2 REFUSED_STREAM's value).
pub(crate) const RESET_REFUSED: u32 = 7;
/// The reset code of a stream the far end cancelled (h2 CANCEL's value).
pub(crate) const RESET_CANCEL: u32 = 8;
/// The reset code of an exchange that outran `limits.upstream_request_timeout_secs` (outside every wire's space).
pub(crate) const RESET_TIMEOUT: u32 = 0xFFFF_0002;

/// What a task tells the engine, in order. A head and trailers stay in the wiping buffer they were written into.
pub(crate) enum Event {
    /// STREAM_HEAD: `head` is the nested head records (a dial's response).
    Head {
        stream: u64,
        end: bool,
        head: HeadBuf,
    },
    /// STREAM_HEAD of an accepted request: its head records are written straight into the answer from
    /// hyper's parts of it ([`wire::write_request_head`]), never encoded into a buffer of their own first.
    /// The parts are boxed so that every event stays small: the queue's room is kept while the conn is
    /// active. `tls`: the conn came in over TLS.
    Request {
        stream: u64,
        end: bool,
        parts: Box<http::request::Parts>,
        tls: bool,
    },
    /// STREAM_BODY.
    Body { stream: u64, bytes: Bytes },
    /// STREAM_BODY: short body pieces of one stream, joined in order ([`State::tell`]); at most PIECE bytes,
    /// so one record.
    Joined { stream: u64, buf: Vec<u8> },
    /// STREAM_TRAILERS: `pairs` is PAIR records.
    Trailers { stream: u64, pairs: HeadBuf },
    /// STREAM_END.
    End(u64),
    /// STREAM_RESET. `flags`: RESET_NOT_PROCESSED when the far end guarantees it did not act on the stream.
    Reset { stream: u64, code: u32, flags: u32 },
    /// STREAM_WRITABLE.
    Writable(u64),
    /// Records the dial's fast path owed the engine when hyper's connection took the conn (SR6): written
    /// as they are, first.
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

    /// Whether one successful write will still leave body bytes queued.
    pub(crate) fn has_suffix(&self) -> bool {
        matches!(self, Event::Body { bytes, .. } if bytes.len() > PIECE)
    }

    /// Requeue only the suffix after a successful write.
    pub(crate) fn advance(self, events: &mut VecDeque<Event>) {
        if let Event::Body { stream, mut bytes } = self {
            if bytes.len() > PIECE {
                bytes.advance(PIECE);
                events.push_front(Event::Body { stream, bytes });
            }
        }
    }

    /// Whether `write_one` fits in `out` with room left for a trailing WAKE_AT or CLOSE.
    pub(crate) fn fits_before_control(&self, out: &mut impl Put) -> bool {
        let need = match self {
            Event::Head { head, .. } => 16usize.checked_add(head.len()).and_then(HeadBuf::room),
            Event::Request { parts, tls, .. } => {
                return out.fits_head_with_before_control(|nested| {
                    wire::write_request_head(nested, parts, *tls)
                });
            }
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

    /// Write one indivisible record. The caller advances a body only after the write succeeds.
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

/// One stream's outbound body: what the engine's `emit` pieces queued and hyper has not yet taken.
pub(crate) struct OutQueue {
    /// The oldest chunk, kept in the record itself: a body that is handed in one piece (most are) makes no
    /// queue. The rest follow it in `chunks`, in order ([`OutQueue::push`], [`OutQueue::pop`]).
    first: Option<Bytes>,
    chunks: VecDeque<Bytes>,
    queued: usize,
    ended: bool,
    trailers: Option<HeaderMap>,
    reset: Option<h2::Reason>,
    waker: Option<Waker>,
    full: bool,
    /// The body's whole length when the engine stated it (H_BODY_LEN).
    exact: Option<u64>,
    /// Bytes taken by hyper so far.
    taken: u64,
    /// Bytes the engine queued so far (the request-body ceiling).
    total: u64,
    /// An open request body (no length stated, no end yet): the ceiling holds per piece, not over the sum.
    streaming: bool,
    /// The send task waiting on HTTP/2 capacity, independently of the body reader.
    sender: Option<Waker>,
}

impl OutQueue {
    /// An open request body: its length is not known and the engine ends it later.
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

    /// A body that is `bytes` and then over (a refusal's text).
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

    /// An empty body, already over.
    pub(crate) fn empty() -> Self {
        let mut q = OutQueue::new(Some(0));
        q.ended = true;
        q
    }

    /// Queues a chunk after every chunk already queued.
    fn push(&mut self, chunk: Bytes) {
        if self.first.is_none() && self.chunks.is_empty() {
            self.first = Some(chunk);
        } else {
            self.chunks.push_back(chunk);
        }
    }

    /// The oldest chunk queued.
    fn pop(&mut self) -> Option<Bytes> {
        self.first.take().or_else(|| self.chunks.pop_front())
    }

    /// HTTP/2 with a stated length: the oldest chunk meets the length while the engine's END has not come.
    /// That chunk is the DATA that carries END_STREAM, so it waits for END (rule L8) instead of leaving
    /// without the flag and leaving the end to an empty DATA of its own.
    fn holds_last(&self) -> bool {
        let Some(n) = self.exact else {
            return false;
        };
        let front = self.first.as_ref().or_else(|| self.chunks.front());
        !self.ended
            && self.reset.is_none()
            && front.is_some_and(|chunk| self.taken.saturating_add(chunk.len() as u64) >= n)
    }

    /// No chunk is queued.
    fn is_empty(&self) -> bool {
        self.first.is_none() && self.chunks.is_empty()
    }

    /// Over, with nothing left for hyper to take.
    fn drained(&self) -> bool {
        self.ended && self.is_empty()
    }
}

/// What the accepted side keeps for a request until the engine answers it. The answer itself goes into the
/// stream's own record ([`State::answer`]), where hyper's service future takes it ([`State::take_answer`]):
/// nothing is made per request to carry it.
pub(crate) struct Served {
    /// The protocol the request asked to upgrade to (`upgrade:` token, lowercased).
    pub(crate) upgrade: Option<String>,
    /// The request's method was HEAD: its answer carries no body whatever its head says.
    pub(crate) head_method: bool,
}

/// The output of one stream on the wire: the per-stream half of the session state machine.
///
/// ```text
///            emit(HEAD)            emit(END) or emit(REFUSE)        serializer's last unit left
///   Open ----------------> Handed ---------------------------> Ended? --------------------------> Done
///     |                      |  serializer ended first (a length-stated body met its length, a
///     |                      |  head that is the whole message): the end waits in `serializer`
///     |                      |  until emit(END) (rule L5), then goes out in that answer
///     | emit(RESET), or the  | serializer gave the message up (RST_STREAM, the conn went)
///     v message never left   v
///   Done: WIRE_END(END_FAILED)
/// ```
///
/// A stream reaches Done exactly once (`ended`), and after it no record names the stream: a late run under
/// its label leaves as the connection's (stream 0, control).
#[derive(Default)]
pub(crate) struct Wire {
    /// The engine knows the stream (its STREAM_HEAD or STREAM_OPENED is written): a record may name it
    /// (rule L2). Until then its bytes are the connection's and an end waits in `serializer`.
    pub(crate) told: bool,
    /// A message for this stream was handed to hyper (bytes may be labelled with it from now on).
    pub(crate) handed: bool,
    /// The engine's END (or REFUSE) piece arrived: a successful end may be stated.
    pub(crate) engine_ended: bool,
    /// The message is a refusal the engine asked for: its text is not a body the engine gave (rule L6).
    pub(crate) refusal: bool,
    /// Bytes of the BODY pieces the engine emitted on the stream.
    pub(crate) body_given: u64,
    /// PAYLOAD bytes of the stream that left the plugin.
    pub(crate) payload_out: u64,
    /// The serializer ended the message before the engine's END piece: the end mark waits for it.
    pub(crate) serializer: Option<Ended>,
    /// The stream's WIRE_END is written (or queued in `State::ends`).
    pub(crate) ended: bool,
    /// The serializer stated an end for the message (it is in the label queue, or already out): a body
    /// hyper drops from here on finished, it was not cut.
    pub(crate) finished: bool,
    /// RESET arrived before the last serializer label reached the front of the pipe.
    pub(crate) cancelled: bool,
}

impl Wire {
    /// A record may name the stream: the engine knows it and its output has not ended (rule L2).
    pub(crate) fn open(&self) -> bool {
        self.told && !self.ended
    }

    /// The label a record of `class` leaves under on this open stream, numbered `id`: a refusal's text is
    /// control, not a body the engine gave (rule L6).
    pub(crate) fn label(&self, id: u64, class: u32) -> (u64, u32) {
        if class == WIRE_PAYLOAD && !self.refusal {
            (id, WIRE_PAYLOAD)
        } else {
            (id, WIRE_CONTROL)
        }
    }

    /// `len` bytes of `class` left for the stream: PAYLOAD of an open stream that is no refusal counts.
    pub(crate) fn wrote(&mut self, class: u32, len: usize) {
        if class == WIRE_PAYLOAD && self.open() && !self.refusal {
            self.payload_out = self.payload_out.saturating_add(len as u64);
        }
    }

    /// The serializer ended the message as `how`: its end mark, or none when the output already ended or
    /// the mark waits. A successful end is stated only after the engine's END piece (rule L5).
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

    /// The end mark of a stream the serializer finished as `how`, by rules L5 and L6.
    pub(crate) fn verdict(&self, how: Ended) -> (u32, u32) {
        let ok = match how {
            Ended::Failed(code) => return (END_FAILED, code),
            Ended::Shutdown => END_SHUTDOWN,
            Ended::Flush => END_FLUSH,
        };
        if self.refusal || self.payload_out == self.body_given {
            (ok, 0)
        } else if self.payload_out == 0 {
            // The protocol carried no body for this message (HEAD, 204, 304, a stated length of 0).
            (ok, END_NO_BODY)
        } else {
            // The wire carried a different body from the one the engine gave (cut at a stated length).
            (END_FAILED, 0)
        }
    }
}

/// One stream, from the request that opened it until nothing can speak for it, the engine owes it nothing
/// and its output has ended.
struct Stream {
    /// The outbound body: a response on the accepted side, a request on a dial.
    out: Option<OutQueue>,
    /// Accepted side, until the engine answers.
    served: Option<Served>,
    /// Accepted side: a head that is complete by itself (204, 304, an answer to HEAD, a stated
    /// length of 0), kept until the engine's END piece (rule L8).
    held: Option<http::Response<OutBody>>,
    /// Accepted side: the engine's answer, until hyper's service future takes it.
    answer: Option<http::Response<OutBody>>,
    /// ... and that future while it waits for it.
    asker: Option<Waker>,
    /// Kept until the service future can return the protocol error to hyper.
    abort_reason: Option<h2::Reason>,
    /// hyper dropped the request's service future (the far end went, the conn failed): an answer given
    /// from now on goes nowhere, and dropping it tells the engine.
    abandoned: bool,
    /// The dialled response is complete, even if its request sender is still blocked.
    exchanged: bool,
    /// Holds one peer concurrency slot until both halves finish.
    admitted: bool,
    /// A peer reset has already been reported to the engine.
    reset_reported: bool,
    /// The engine ended the stream itself (reset, refuse): what its tasks tell from then on is dropped.
    quiet: bool,
    /// The tasks and bodies still alive that can speak for it.
    live: u32,
    /// HTTP/2 dial only: the reverse of State::wires, assigned when hyper sends the request.
    wire_id: Option<u32>,
    /// Remaining HTTP/2 stream credit, including any SETTINGS reduction.
    send_window: i64,
    /// Its output on the wire.
    wire: Wire,
    /// A multiplexing session: inbound body bytes the engine's reader took and the far end's window has not
    /// been reopened for yet, and the task that reopens it.
    credit: u64,
    reader: Option<Waker>,
}

/// A dialled conn's request sender.
pub(crate) enum Sender {
    /// HTTP/1.1: one exchange holds it at a time.
    H1(http1::SendRequest<OutBody>),
    /// HTTP/2: every exchange has its own clone.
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

/// A conn's streams by number, in number order. Stream numbers only grow, so a new stream is (nearly always)
/// the last; a lookup is a binary search: no hash is computed per lookup, and no choice of numbers by the
/// far end makes one slower than the log of the streams open. The room is what the conn has had open at
/// once (an HTTP/1.1 conn: one stream), grown by doubling, kept while the conn is active and given back by
/// the idle notice ([`State::shrink`]): a kept-alive request makes none.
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
    /// The stream's record; one under the same number is replaced (as a map's insert does).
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

    pub(crate) fn write(
        &mut self,
        wire: &mut WireOutput<'_, impl Put>,
        call: Call,
        announce: bool,
        control: bool,
        fresh_room: bool,
    ) -> Result<bool, Fail> {
        if call == Call::Ingest && (self.pending() || (*self == Self::Unsent && announce)) {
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
    /// DATA taken during the current synchronous hyper poll, until the next body poll or
    /// the executor takes ownership of the blocked send. MemIo polls one task at a time.
    sending: Option<u64>,
    /// The next stream number this session assigns (HTTP/1.1 requests, every dialled exchange).
    next: u64,
    /// The highest stream number ever opened (stream numbers only grow).
    highest: u64,
    /// The conn speaks HTTP/2 (an accepted conn: known at its first request; a dial: at `begin`).
    pub(crate) h2: bool,
    /// An accepted conn speaks HTTP/2, known when its first request arrives.
    pub(crate) h2_server: bool,
    /// Last complete incoming header block offered to the HTTP/2 service.
    pub(crate) request_wire: u32,
    /// HTTP/1: the streams whose message hyper has not started to encode, in the order it will.
    order: VecDeque<u64>,
    /// HTTP/2 dial: the exchanges handed to hyper and not yet given a wire stream, in order; and the wire
    /// stream of each one that was, until its output ends.
    submitted: VecDeque<u64>,
    wires: BTreeMap<u32, u64>,
    /// The previous answer deferred wire output for lack of space.
    wire_pending: bool,
    /// End marks this session states itself (a stream whose message never reached the serializer, or whose
    /// serializer finished before the engine's END piece): written in the next answer.
    ends: Vec<WireEnd>,
    /// The conn's hyper task ended (or, on a dial, never came up): nothing will read or write it again.
    pub(crate) over: bool,
    /// The accepted side keeps the bytes it read until the first request shows it asked no upgrade.
    pub(crate) recording: bool,
    /// The accepted conn's task, to wake for a goodbye.
    conn: Option<Waker>,
    /// Both roles may need to flush DATA before the next input arrives.
    h2_driver: Option<H2Handle>,
    /// A dial's sender once its handshake is done, and the exchanges waiting for it.
    pub(crate) sender: Option<Sender>,
    pub(crate) waiters: Vec<Waker>,
    /// A dial's exchanges in flight.
    pub(crate) active: u32,
    /// A dial whose far end takes no new stream (GOAWAY, `connection: close`): told once.
    pub(crate) no_new: bool,
    notice: CloseNotice,
}

impl State {
    #[cfg(test)]
    pub(crate) fn streams(&self) -> usize {
        self.streams.len()
    }

    /// The conn owes the engine nothing: no stream, no event or end mark to tell, and hyper's task has not
    /// ended (the idle notice's first condition).
    pub(crate) fn quiet(&self) -> bool {
        self.streams.is_empty() && self.events.is_empty() && self.ends.is_empty() && !self.over
    }

    /// The conn has carried a request (an accepted conn's protocol is then chosen).
    pub(crate) fn carried(&self) -> bool {
        self.highest > 0
    }

    /// The highest stream number this session has given (0: none yet).
    pub(crate) fn highest(&self) -> u64 {
        self.highest
    }

    /// The fast path gave stream numbers up to `highest` (SR6): hyper's next request continues after them.
    pub(crate) fn resume(&mut self, highest: u64) {
        self.highest = self.highest.max(highest);
        self.next = self.next.max(self.highest + 1);
    }

    /// hyper's dial connection takes the conn from the fast path (SR6): it numbers after the fast path's
    /// streams, knows what the far end said of new streams, and tells what the fast path still owed first.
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

    /// hyper's connection takes the conn from the fast path (SR6): it numbers after the fast path's streams,
    /// tells what the fast path still owed first, and knows each stream whose end mark has not left.
    pub(crate) fn adopt(
        &mut self,
        highest: u64,
        events: VecDeque<Event>,
        ends: Vec<WireEnd>,
        wires: Vec<(u64, Wire)>,
    ) {
        self.resume(highest);
        // A message whose end mark has not left (its bytes are still in the pipe, or the engine's END is
        // still owed): its stream is known here until that mark leaves, and settles then.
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

    /// The idle notice: the tables give back the storage they grew to (each is empty: [`State::quiet`]), and
    /// the waker of the task about to be dropped is forgotten.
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

    /// Opens a stream under the next number this session assigns, with `live` speakers already counted.
    pub(crate) fn open(&mut self, out: Option<OutQueue>, served: Option<Served>, live: u32) -> u64 {
        let id = self.next.max(self.highest + 1);
        self.next = id + 1;
        self.open_at(id, out, served, live);
        id
    }

    /// Opens stream `id` (an HTTP/2 request: its wire stream number is its stream number).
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

    /// The engine now knows `stream`. A message hyper already gave up on ends here.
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

    /// HTTP/1: `stream`'s message is the next hyper encodes.
    pub(crate) fn next_message(&mut self, stream: u64) {
        self.order.push_back(stream);
        self.handed(stream);
    }

    /// HTTP/2 dial: `stream`'s request is the next handed to hyper.
    pub(crate) fn next_request(&mut self, stream: u64) {
        self.submitted.push_back(stream);
    }

    /// A message for `stream` is with hyper.
    pub(crate) fn handed(&mut self, stream: u64) {
        if let Some(s) = self.streams.get_mut(&stream) {
            s.wire.handed = true;
        }
    }

    /// Queues an event for the engine, unless the engine already ended its stream.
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

    /// Joins a short body piece to the short body piece of the same stream told just before it, while
    /// both fit one record. `false`: it is queued as an event of its own.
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

    /// The answer slot of a request the engine has not answered.
    pub(crate) fn served(&mut self, stream: u64) -> Option<&mut Option<Served>> {
        self.streams
            .get_mut(&stream)
            .filter(|s| !s.abandoned)
            .map(|s| &mut s.served)
    }

    /// Gives the stream its outbound body and counts the `OutBody` that will drain it.
    pub(crate) fn body(&mut self, stream: u64, queue: OutQueue) {
        if let Some(s) = self.streams.get_mut(&stream) {
            s.out = Some(queue);
            s.live += 1;
        }
    }

    /// Keeps a head that is complete by itself until the engine's END piece.
    pub(crate) fn hold(&mut self, stream: u64, resp: http::Response<OutBody>) {
        if let Some(s) = self.streams.get_mut(&stream) {
            s.held = Some(resp);
        }
    }

    /// The engine's answer to an accepted request goes into its stream's record, and hyper's service future
    /// waiting for it is woken. `Some`: no one will take it (hyper gave the request up, or the stream is
    /// gone): the caller drops it once the lock is released, which tells the engine (`OutBody`'s drop).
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

    /// hyper's service future for `stream` asks for the engine's answer: `Ready(Ok)` once it is given,
    /// `Ready(Err)` once the engine ended the stream without one (or the stream is gone), else it waits.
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
            // The engine ended the stream with no answer (reset, abort).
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

    /// The engine's END piece for `stream`: a held head goes to hyper now, and an end mark the serializer
    /// reached first is stated. `Some`: a held answer no one will take, for the caller to drop once the
    /// lock is released.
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
            // A request hyper already gave up on takes no answer: the caller drops it.
            self.answer(stream, resp)
        });
        self.settle(stream);
        unanswered
    }

    /// The numbers of the streams this conn holds a record for.
    pub(crate) fn stream_ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.streams.ids()
    }

    /// The engine ended the stream: its pending answer is dropped, its outbound body errors out (a reset or
    /// abort on the wire), what was told for it and not yet written is taken back, and its tasks are no
    /// longer heard. A message that never reached hyper, or that hyper had already finished, fails here;
    /// one hyper is still writing fails when hyper gives it up (RST_STREAM, or the conn going).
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
        if s.served.is_some() || s.held.is_some() {
            s.abort_reason = Some(reason);
        }
        s.served = None;
        let held = s.held.take();
        // hyper's service future, if it still waits, learns the request will not be answered.
        if let Some(asker) = s.asker.take() {
            asker.wake();
        }
        let waker = s.out.as_mut().and_then(|q| {
            q.reset = Some(reason);
            q.sender.take().or_else(|| q.waker.take())
        });
        let reader = s.reader.take();
        if s.wire.open() && (!s.wire.handed || s.wire.serializer.is_some()) {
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
        (waker, held)
    }

    /// The response side of a dialled exchange is over (`reset`: how it failed).
    /// A request that never got a stream on the wire fails here.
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
            // HTTP/2 is full duplex. A completed response leaves its request body with the
            // engine until END or RESET, including a cut after an upstream refusal. A failed
            // exchange errors its request body out instead of dropping it: a body found gone
            // reads as a clean end, and a pipe polled before hyper's own cancel would then
            // close a cut request with END_STREAM.
            if reset.is_some() {
                if let Some(q) = s.out.as_mut() {
                    if q.reset.is_none() {
                        q.reset = Some(h2::Reason::CANCEL);
                    }
                    if let Some(w) = q.sender.take().or_else(|| q.waker.take()) {
                        w.wake();
                    }
                }
            } else if !self.h2 {
                s.out = None;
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

    /// One speaker for the stream is gone.
    fn release(&mut self, stream: u64) {
        if let Some(s) = self.streams.get_mut(&stream) {
            s.live = s.live.saturating_sub(1);
        }
        self.settle(stream);
    }

    /// Forgets a stream nothing can speak for, the engine owes nothing, and whose output has ended.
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

    /// The label hyper uses for `stream`: itself, except on an HTTP/2 dial (its wire stream, once it has one).
    fn label_of(&self, stream: u64, translate: bool) -> Option<u64> {
        if !translate {
            return Some(stream);
        }
        self.streams.get(&stream)?.wire_id.map(u64::from)
    }

    /// The stream a label names: itself, except on an HTTP/2 dial, where hyper labels by wire stream.
    fn named(&self, label: u64, translate: bool) -> u64 {
        if !translate || label == 0 {
            return label;
        }
        u32::try_from(label)
            .ok()
            .and_then(|wire| self.wires.get(&wire).copied())
            .unwrap_or(0)
    }

    /// The session ends by the engine's decision: every stream still open ends failed.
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

/// The image's say on each labelled record as it leaves ([`Shape`]): rules L2 to L6 of the output model.
struct Leaving<'a> {
    st: &'a mut State,
    translate: bool,
}

impl Shape for Leaving<'_> {
    fn label(&self, stream: u64, class: u32) -> (u64, u32) {
        let id = self.st.named(stream, self.translate);
        // A stream that is not open (never announced to the engine, or already ended) is the connection's.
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

/// One connection's shared state.
pub(crate) struct Hub {
    state: Mutex<State>,
    pub(crate) exec: MemExec,
    /// The engine asked for the accepted conn's goodbye.
    pub(crate) closing: AtomicBool,
    /// An HTTP/2 dial: hyper labels by wire stream, which is not the stream number the engine knows.
    translate: AtomicBool,
    /// The conn's label queue: where this session itself states that a message hyper dropped will not
    /// be completed, at that point of the encoding order.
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
                request_wire: 0,
                order: VecDeque::new(),
                submitted: VecDeque::new(),
                wires: BTreeMap::new(),
                wire_pending: false,
                ends: Vec::new(),
                over: false,
                recording: true,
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

    /// This conn is an HTTP/2 dial.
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

    /// One more speaker for `stream`, already counted by whoever opened it.
    pub(crate) fn live(self: &Arc<Self>, stream: u64) -> Live {
        Live {
            hub: self.clone(),
            id: stream,
        }
    }

    /// The accepted conn's task remembers how to be woken for a goodbye.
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

    /// The CLOSE piece on an accepted conn: its task says goodbye the next time it runs.
    pub(crate) fn close(&self) {
        self.closing.store(true, Ordering::Release);
        let waker = self.lock().conn.take();
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Ends every open stream as the RESET piece ends one ([`State::abort`]: a held response errors out,
    /// which is RST_STREAM on HTTP/2 and a dropped conn on HTTP/1.1).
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
        // Dropping a held response's body takes the hub lock.
        for (waker, held) in ended {
            drop(held);
            if let Some(w) = waker {
                w.wake();
            }
        }
    }

    /// The CLOSE piece with reason CR_REVOKED on an accepted conn: every open stream is ended
    /// ([`Hub::abort_all`]), then the conn says goodbye as for any CLOSE.
    pub(crate) fn revoke(&self) {
        self.abort_all();
        self.close();
    }

    /// Queues `bytes` on the stream's outbound body. `Ok(true)` = the queue reached its high-water mark.
    /// `Ok(false)` with nothing queued also answers a stream already gone (its reset event is on its way).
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

    /// The END piece: ends the stream's outbound body and lets its end mark be stated.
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
        // Dropped with the lock released: its body's drop takes the lock.
        drop(unanswered);
        if let Some(w) = waker {
            w.wake();
        }
        Ok(())
    }

    /// Sets the validated trailers the body ends with.
    pub(crate) fn trailers(&self, stream: u64, trailers: HeaderMap) -> Result<(), Fail> {
        let mut st = self.lock();
        st.known(stream)?;
        if let Some(q) = st.out(stream).filter(|q| !q.ended) {
            q.trailers = Some(trailers);
        }
        Ok(())
    }

    /// RESET with code zero is the caller's cancel. A stall cut uses a transport-neutral code.
    pub(crate) fn reset(&self, stream: u64, code: u32) -> Result<(), Fail> {
        let reason = match code {
            0 | piece::RESET_STALLED => h2::Reason::CANCEL,
            code => h2::Reason::from(code),
        };
        self.abort(stream, reason)
    }

    /// A refusal that cannot be sent as a response aborts the body. The low 16 bits carry its status.
    pub(crate) fn abort_refused(&self, stream: u64, arg: u32) -> Result<(), Fail> {
        let reason = if arg & 0xffff == u32::from(http::StatusCode::INTERNAL_SERVER_ERROR.as_u16())
        {
            h2::Reason::INTERNAL_ERROR
        } else {
            h2::Reason::CANCEL
        };
        self.abort(stream, reason)
    }

    /// The engine ended the stream ([`State::abort`]).
    fn abort(&self, stream: u64, reason: h2::Reason) -> Result<(), Fail> {
        let (waker, held) = {
            let mut st = self.lock();
            st.known(stream)?;
            st.abort(stream, reason)
        };
        // Dropping the held response's body takes the hub lock.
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

    /// The CONSUMED piece: the engine's reader took `bytes` inbound body bytes of `stream`. The task that
    /// reads the stream's body reopens the far end's window by exactly that much (and never by itself).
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

    /// The exchange and its body reader share one task, hence one bounded wake slot.
    pub(crate) fn exchange_alive(&self, stream: u64, waker: &Waker) -> bool {
        let mut st = self.lock();
        let Some(s) = st.streams.get_mut(&stream).filter(|s| !s.quiet) else {
            return false;
        };
        register_waker(&mut s.reader, waker);
        true
    }

    /// The credit given for `stream` since the last call; `None` once the stream is gone or the engine ended
    /// it. `waker` is kept to be woken by the next CONSUMED: the reader waits on credit as well as on bytes,
    /// and credit may arrive in several pieces.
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

/// The label sink hyper writes into: the conn's labels, and the two questions only the session can answer.
pub(crate) struct Sink {
    pub(crate) hub: Arc<Hub>,
}

impl std::fmt::Debug for Sink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HttpLabels")
    }
}

impl hyper::serialization::Labels for Sink {
    /// HTTP/1: the stream of the message hyper encodes next. None waiting: the message is hyper's own (its
    /// 400 to a head it could not parse), which belongs to the connection.
    fn message(&self) -> u64 {
        self.hub.lock().order.pop_front().unwrap_or(0)
    }

    /// HTTP/2 dial: the oldest request handed to hyper got wire stream `wire`, or none at all.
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

/// One live speaker for a stream (a task reading its inbound body, a dialled exchange): the stream's record
/// stays until the last one is gone.
pub(crate) struct Live {
    pub(crate) hub: Arc<Hub>,
    pub(crate) id: u64,
}

impl Drop for Live {
    fn drop(&mut self) {
        self.hub.lock().release(self.id);
    }
}

/// An accepted request ended before the engine supplied a response.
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

/// One stream's outbound body, as hyper polls it (a response on the accepted side, a request on a dial). It is
/// one of its stream's speakers, counted by [`State::body`] (or by the dial that opened the stream).
///
/// RULE L8 LIVES HERE. hyper writes the unit that completes a message (the last chunk, a frame with
/// END_STREAM, the byte that meets a stated length is the engine's own to withhold) only when this body
/// reports its end, and it reports its end only after the engine's END piece set `ended`.
pub(crate) struct OutBody {
    hub: Arc<Hub>,
    id: u64,
    /// Set once the body ended whole, so its drop is not a cancel.
    done: bool,
    /// A response body cancelled mid-way is the far end ending the stream (the engine hears STREAM_RESET); a
    /// request body dropped early is hyper done with it (the far end answered first), which the response
    /// then tells.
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

    /// An immediately empty body not bound to any engine stream (used for framer-generated 400s).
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
        // HTTP/2: the chunk that meets a stated length is the stream's last DATA and carries END_STREAM, so it
        // waits for the engine's END. What waits is at most that chunk: the engine is told it may go on (its
        // END follows), so a queue at its high-water mark never holds the END back.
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
            .is_none_or(|q| q.drained() && q.trailers.is_none() && q.reset.is_none())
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

/// Which trait method an answer is for: what it may carry differs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Call {
    /// `begin`: SESSION, then parts (the preface), WAKE_AT?.
    Begin(SessionRec),
    /// `ingest` and `timer`: STREAM_*, parts, NO_NEW_STREAMS?, WAKE_AT?, CLOSE?.
    Ingest,
    /// `emit`: the records the pieces themselves answer (STREAM_OPENED, STREAM_FULL), parts, WAKE_AT?.
    Emit,
    /// `emit(CLOSE)`: parts, an end mark for every stream still open, then CLOSE.
    Goodbye,
}

/// Runs the conn's tasks and writes the answer, in this order: SESSION (`begin` only); the events (when the
/// call may carry them); the end marks this session states itself; the bytes the tasks wrote, as labelled
/// parts with the end marks hyper reached; NO_NEW_STREAMS; one WAKE_AT; CLOSE once the conn is over.
///
/// Only `ingest` and `timer` may carry events and CLOSE: an `emit` answer carries no STREAM_* record but the
/// ones the pieces answer, so a waiting event or a conn that is over only raises the WAKE_AT.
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
    let mut progressed = false;
    if call == Call::Ingest {
        let control = st.over
            || st.notice.pending()
            || ran == Ran::Closed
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
    // The bytes first, then the end marks: an end mark this session states itself names a stream none of
    // whose bytes are still inside the plugin, so it may follow any part.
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
    let announce = !st.over && (st.no_new || st.sender.as_ref().is_some_and(Sender::is_closed));
    let control = pending || st.over || ran == Ran::Closed || mio.next_wake().is_some();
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
            // Nothing is called on the session after its goodbye: the answer ends the conn.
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

/// Row 18 (interface move): the one TAKEN of an `ingest` or `timer` answer, the bytes of the call's input
/// this session consumed. Both roles hand every byte of an `ingest` to `MemIo` (`feed`), and hyper reads
/// them into its own buffer: the session keeps the whole input as its own, so it states the whole input
/// and leaves core nothing to offer again (a `timer` has no input: 0). What hyper then does with bytes past
/// a message is its framing's: a server reads them as the next request; a dialled HTTP/1.1 conn that holds
/// a byte past a complete response with no request in flight fails ("unexpected message") and ends; HTTP/2
/// frames every byte. Stated first, before the call changes anything: an answer with no room for it fails
/// whole, with the session as it was, and the records that follow it are never lost to a full answer after
/// the session already let them go.
pub(crate) fn put_taken(out: &mut impl Put, n: usize) -> Result<(), Fail> {
    let value = u32::try_from(n)
        .map_err(|_| Fail::failed_because(F_LIMIT, "an input longer than TAKEN can state"))?;
    out.taken(value)?;
    Ok(())
}

/// TEST-ONLY COST COUNTERS (SR6): what one request makes the session do, counted on the calling thread. A
/// hub lock take, a task spawned on the conn's executor, and a walk of a message head (its bytes or its
/// records) in each direction: `inbound` is the request an accepted conn reads (or the response a dial
/// reads), `outbound` the head the engine gave that leaves as bytes.
#[cfg(test)]
pub(crate) mod cost {
    use std::cell::Cell;

    thread_local! {
        static LOCKS: Cell<u64> = const { Cell::new(0) };
        static SPAWNS: Cell<u64> = const { Cell::new(0) };
        static INBOUND: Cell<u64> = const { Cell::new(0) };
        static OUTBOUND: Cell<u64> = const { Cell::new(0) };
    }

    fn add(c: &'static std::thread::LocalKey<Cell<u64>>, n: u64) {
        c.with(|c| c.set(c.get() + n));
    }

    /// The hub's lock was taken.
    pub(crate) fn locked() {
        add(&LOCKS, 1);
    }

    /// A task was spawned on the conn's executor.
    pub(crate) fn spawned() {
        add(&SPAWNS, 1);
    }

    /// `n` walks of an inbound head.
    pub(crate) fn walked_in(n: u64) {
        add(&INBOUND, n);
    }

    /// `n` walks of an outbound head.
    pub(crate) fn walked_out(n: u64) {
        add(&OUTBOUND, n);
    }

    /// What was counted since the last call, on this thread.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct Cost {
        pub(crate) hub_locks: u64,
        pub(crate) spawned_tasks: u64,
        pub(crate) inbound_head_walks: u64,
        pub(crate) outbound_head_walks: u64,
    }

    /// Reads and clears the counters.
    pub(crate) fn take() -> Cost {
        let read = |c: &'static std::thread::LocalKey<Cell<u64>>| c.with(|c| c.replace(0));
        Cost {
            hub_locks: read(&LOCKS),
            spawned_tasks: read(&SPAWNS),
            inbound_head_walks: read(&INBOUND),
            outbound_head_walks: read(&OUTBOUND),
        }
    }
}
