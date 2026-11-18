// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the connection's hyper tasks and the session's trait methods share (one lock): the events the tasks
//! produce for core, the outbound body queues core's `emit` pieces fill, and the answer writer (`finish`).
//!
//! Every task runs inside `MemIo::run`, which only the trait methods call, so the events a task pushes are
//! written into that same call's answer. `emit`'s answer may carry no STREAM_* record but STREAM_OPENED and
//! STREAM_FULL (IF §8.7), so an event produced during an `emit` waits for the next `ingest` or `timer`, and
//! `finish` asks for that call with a WAKE_AT for "now".

use std::collections::{HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::kinds::transport::transport::{
    tag, CloseRec, StreamBody, StreamFlow, StreamHead, StreamReset, WakeAt, CLOSE_GRACEFUL,
    SH_END_STREAM,
};
use busbar_plugin_abi::memio::{MemExec, MemIo, Ran};
use busbar_plugin_abi::records::{Full, Nested, Out, Pod, U32s, Writer};
use bytes::Bytes;
use http::HeaderMap;
use http_body::{Body, Frame, SizeHint};
use hyper::client::conn::{http1, http2};

/// A stream's outbound queue is full (STREAM_FULL) at this many queued bytes.
pub(crate) const HIGH_WATER: usize = 256 * 1024;
/// ... and writable again (STREAM_WRITABLE) once it drains to this.
pub(crate) const LOW_WATER: usize = 64 * 1024;
/// The most bytes one STREAM_BODY record carries.
const PIECE: usize = 16 * 1024;
/// The polls one trait call may spend inside the conn's tasks (`MemIo::run`'s budget; the rest is a WAKE_AT).
pub(crate) const RUN_BUDGET: u32 = 256;

/// The reset code of a stream that failed on the wire (h2 PROTOCOL_ERROR's value).
pub(crate) const RESET_PROTOCOL: u32 = 1;
/// The reset code of a stream the far end cancelled (h2 CANCEL's value).
pub(crate) const RESET_CANCEL: u32 = 8;
/// The reset code of an exchange that outran `limits.upstream_request_timeout_secs` (outside every wire's space).
pub(crate) const RESET_TIMEOUT: u32 = 0xFFFF_0002;

/// What a task tells core, in order.
pub(crate) enum Event {
    /// STREAM_HEAD: `head` is the nested head records.
    Head {
        stream: u64,
        end: bool,
        head: Vec<u8>,
    },
    /// STREAM_BODY.
    Body { stream: u64, bytes: Bytes },
    /// STREAM_TRAILERS: `pairs` is PAIR records.
    Trailers { stream: u64, pairs: Vec<u8> },
    /// STREAM_END.
    End(u64),
    /// STREAM_RESET.
    Reset { stream: u64, code: u32 },
    /// STREAM_WRITABLE.
    Writable(u64),
}

impl Event {
    fn stream(&self) -> u64 {
        match self {
            Event::Head { stream, .. }
            | Event::Body { stream, .. }
            | Event::Trailers { stream, .. }
            | Event::Reset { stream, .. } => *stream,
            Event::End(stream) | Event::Writable(stream) => *stream,
        }
    }
}

/// One stream's outbound body: what core's `emit` pieces queued and hyper has not yet taken.
pub(crate) struct OutQueue {
    chunks: VecDeque<Bytes>,
    queued: usize,
    ended: bool,
    trailers: Option<HeaderMap>,
    reset: bool,
    waker: Option<Waker>,
    full: bool,
    /// The body's whole length when core stated it (H_BODY_LEN).
    exact: Option<u64>,
    /// Bytes taken by hyper so far.
    taken: u64,
    /// Bytes core queued so far (the request-body ceiling).
    pub(crate) total: u64,
}

impl OutQueue {
    pub(crate) fn new(exact: Option<u64>) -> Self {
        OutQueue {
            chunks: VecDeque::new(),
            queued: 0,
            ended: false,
            trailers: None,
            reset: false,
            waker: None,
            full: false,
            exact,
            taken: 0,
            total: 0,
        }
    }

    /// A body that is `bytes` and then over (a refusal's text).
    pub(crate) fn whole(bytes: Bytes) -> Self {
        let mut q = OutQueue::new(Some(bytes.len() as u64));
        q.queued = bytes.len();
        q.total = bytes.len() as u64;
        if !bytes.is_empty() {
            q.chunks.push_back(bytes);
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
}

/// The answer to a server request, once core has stated its head.
pub(crate) type Responder = futures_channel::oneshot::Sender<http::Response<OutBody>>;

/// What the server side keeps per accepted request.
pub(crate) struct Served {
    /// Taken when the response head is sent.
    pub(crate) respond: Option<Responder>,
    /// The protocol the request asked to upgrade to (`upgrade:` token, lowercased).
    pub(crate) upgrade: Option<String>,
}

/// The dialled side's request senders (HTTP/1.1 holds one, an exchange takes it; HTTP/2's is cloned).
pub(crate) struct Senders {
    pub(crate) h1: Option<http1::SendRequest<OutBody>>,
    pub(crate) h2: Option<http2::SendRequest<OutBody>>,
    pub(crate) waiters: Vec<Waker>,
    /// The connection ended or never came up.
    pub(crate) dead: bool,
    /// Exchanges in flight.
    pub(crate) active: u32,
}

pub(crate) struct State {
    pub(crate) events: VecDeque<Event>,
    pub(crate) outs: HashMap<u64, OutQueue>,
    pub(crate) served: HashMap<u64, Served>,
    /// Streams core ended itself (reset, refuse): the tasks' own events for them are dropped.
    pub(crate) quiet: HashSet<u64>,
    pub(crate) next: u64,
    pub(crate) senders: Senders,
    /// The accepted side keeps the bytes it read until the first request shows it asked no upgrade.
    pub(crate) recording: bool,
}

/// One connection's shared state.
pub(crate) struct Hub {
    state: Mutex<State>,
    pub(crate) exec: MemExec,
}

impl Hub {
    pub(crate) fn new(exec: MemExec) -> Arc<Hub> {
        Arc::new(Hub {
            state: Mutex::new(State {
                events: VecDeque::new(),
                outs: HashMap::new(),
                served: HashMap::new(),
                quiet: HashSet::new(),
                next: 1,
                senders: Senders {
                    h1: None,
                    h2: None,
                    waiters: Vec::new(),
                    dead: false,
                    active: 0,
                },
                recording: true,
            }),
            exec,
        })
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues an event for core (dropped at write time when core already ended the stream).
    pub(crate) fn push(&self, event: Event) {
        self.lock().events.push_back(event);
    }

    /// Whether `stream` was ever allocated.
    pub(crate) fn known(&self, stream: u64) -> bool {
        let st = self.lock();
        stream != 0 && stream < st.next
    }

    /// Queues `bytes` on the stream's outbound body. `Ok(true)` = the queue reached its high-water mark.
    /// `Ok(false)` with nothing queued also answers a stream already gone (its reset event is on its way).
    pub(crate) fn queue(&self, stream: u64, bytes: &[u8], ceiling: u64) -> Result<bool, Fail> {
        let (waker, full) = {
            let mut st = self.lock();
            let Some(q) = st.outs.get_mut(&stream) else {
                return Ok(false);
            };
            if q.ended || q.reset {
                return Ok(false);
            }
            q.total = q.total.saturating_add(bytes.len() as u64);
            if q.total > ceiling {
                return Err(Fail::failed_because(
                    busbar_plugin_abi::fail::failed::F_LIMIT,
                    "the request body is over limits.request_body_max_bytes",
                ));
            }
            if !bytes.is_empty() {
                q.queued += bytes.len();
                q.chunks.push_back(Bytes::copy_from_slice(bytes));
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

    /// Ends the stream's outbound body.
    pub(crate) fn end(&self, stream: u64) {
        let waker = {
            let mut st = self.lock();
            st.outs.get_mut(&stream).and_then(|q| {
                q.ended = true;
                q.waker.take()
            })
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Sets the trailers the body ends with.
    pub(crate) fn trailers(&self, stream: u64, trailers: HeaderMap) {
        let mut st = self.lock();
        if let Some(q) = st.outs.get_mut(&stream) {
            q.trailers = Some(trailers);
        }
    }

    /// Core ended the stream: its outbound body errors out (a reset or abort on the wire) and the tasks'
    /// own events for it are dropped.
    pub(crate) fn abort(&self, stream: u64) {
        let waker = {
            let mut st = self.lock();
            st.quiet.insert(stream);
            st.outs.get_mut(&stream).and_then(|q| {
                q.reset = true;
                q.waker.take()
            })
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Forgets everything held for a finished stream.
    pub(crate) fn forget(&self, stream: u64) {
        let mut st = self.lock();
        st.outs.remove(&stream);
        st.served.remove(&stream);
        st.quiet.remove(&stream);
    }
}

/// A body hyper aborts the stream on.
#[derive(Debug)]
pub(crate) struct Aborted;

impl std::fmt::Display for Aborted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the stream was ended by its owner")
    }
}

impl std::error::Error for Aborted {}

/// One stream's outbound body, as hyper polls it (a response on the accepted side, a request on a dial).
pub(crate) struct OutBody {
    hub: Arc<Hub>,
    id: u64,
    /// Set once the body ended whole, so its drop is not a cancel.
    done: bool,
    /// A response body cancelled mid-way is the far end ending the stream (core hears STREAM_RESET); a request
    /// body dropped early is hyper done with it (the far end answered first), which the response then tells.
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
}

impl Body for OutBody {
    type Data = Bytes;
    type Error = Aborted;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Aborted>>> {
        let this = &mut *self;
        let id = this.id;
        let mut guard = this.hub.lock();
        let State { outs, events, .. } = &mut *guard;
        let Some(q) = outs.get_mut(&id) else {
            this.done = true;
            return Poll::Ready(None);
        };
        if q.reset {
            outs.remove(&id);
            return Poll::Ready(Some(Err(Aborted)));
        }
        if let Some(chunk) = q.chunks.pop_front() {
            q.queued -= chunk.len();
            q.taken += chunk.len() as u64;
            if q.full && q.queued <= LOW_WATER {
                q.full = false;
                events.push_back(Event::Writable(id));
            }
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        if q.ended {
            let trailers = q.trailers.take();
            outs.remove(&id);
            this.done = true;
            return Poll::Ready(trailers.map(|t| Ok(Frame::trailers(t))));
        }
        q.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        match self.hub.lock().outs.get(&self.id) {
            None => true,
            Some(q) => q.ended && q.chunks.is_empty() && q.trailers.is_none() && !q.reset,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self.hub.lock().outs.get(&self.id) {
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
        let mut st = self.hub.lock();
        // Hyper stops polling a body once its declared length is met, so a queue that is ended and empty is a
        // body that finished, not one that was cancelled.
        let cancelled = self.reports_cancel
            && !self.done
            && st
                .outs
                .get(&self.id)
                .is_some_and(|q| !(q.ended && q.chunks.is_empty()));
        if cancelled && !st.quiet.contains(&self.id) {
            st.events.push_back(Event::Reset {
                stream: self.id,
                code: RESET_CANCEL,
            });
        }
        st.outs.remove(&self.id);
        // A served request's slot goes with its response body; a dialled stream's is the exchange's.
        st.served.remove(&self.id);
    }
}

/// Splits `head`'s nested records back out of an event (the bytes were written with a `Reply`).
fn write_event(w: &mut Out<'_>, event: &Event) -> Result<(), Full> {
    match event {
        Event::Head { stream, end, head } => w.put_pod_tail(
            tag::STREAM_HEAD,
            &StreamHead {
                stream: *stream,
                flags: if *end { SH_END_STREAM } else { 0 },
                _r: 0,
            },
            head,
        ),
        Event::Body { stream, bytes } => {
            for piece in bytes.chunks(PIECE) {
                w.put_pod_tail(
                    tag::STREAM_BODY,
                    &StreamBody {
                        stream: *stream,
                        flags: 0,
                        _r: 0,
                    },
                    piece,
                )?;
            }
            Ok(())
        }
        Event::Trailers { stream, pairs } => {
            w.put_pod_tail(tag::STREAM_TRAILERS, &StreamFlow { stream: *stream }, pairs)
        }
        Event::End(stream) => w.put_pod(tag::STREAM_END, &StreamFlow { stream: *stream }),
        Event::Reset { stream, code } => w.put_pod(
            tag::STREAM_RESET,
            &StreamReset {
                stream: *stream,
                code: *code,
                _r: 0,
            },
        ),
        Event::Writable(stream) => w.put_pod(tag::STREAM_WRITABLE, &StreamFlow { stream: *stream }),
    }
}

/// Passes every record through to the answer but holds back WAKE_AT, so that the one the answer carries is the
/// earlier of the conn's own timer and "now" when events are still waiting.
struct Tap<'a, 'b> {
    w: &'a mut Out<'b>,
    wake: Option<u64>,
}

impl Writer for Tap<'_, '_> {
    fn put(&mut self, t: u16, body: &[u8]) -> Result<(), Full> {
        if t == tag::WAKE_AT {
            if let Some(ns) = body.get(..8).and_then(|b| <[u8; 8]>::try_from(b).ok()) {
                self.wake = Some(u64::from_le_bytes(ns));
            }
            return Ok(());
        }
        self.w.put(t, body)
    }
    fn put_parts(&mut self, t: u16, parts: &[&[u8]]) -> Result<(), Full> {
        if t == tag::WAKE_AT {
            let mut ns = [0u8; 8];
            let mut at = 0;
            for part in parts {
                let take = part.len().min(ns.len() - at);
                ns[at..at + take].copy_from_slice(&part[..take]);
                at += take;
            }
            if at == ns.len() {
                self.wake = Some(u64::from_le_bytes(ns));
            }
            return Ok(());
        }
        self.w.put_parts(t, parts)
    }
    fn put_pod_nested<T: Pod>(
        &mut self,
        t: u16,
        prefix: &T,
        fill: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        self.w.put_pod_nested(t, prefix, fill)
    }
    fn put_u32s(
        &mut self,
        t: u16,
        fill: impl FnOnce(&mut U32s<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        self.w.put_u32s(t, fill)
    }
    fn put_pod<T: Pod>(&mut self, t: u16, v: &T) -> Result<(), Full> {
        self.w.put_pod(t, v)
    }
    fn put_pod_tail<T: Pod>(&mut self, t: u16, v: &T, tail: &[u8]) -> Result<(), Full> {
        self.w.put_pod_tail(t, v, tail)
    }
    fn put_text(&mut self, t: u16, s: &str) -> Result<(), Full> {
        self.w.put_text(t, s)
    }
    fn put_pair(&mut self, t: u16, name: &str, value: &[u8]) -> Result<(), Full> {
        self.w.put_pair(t, name, value)
    }
    fn put_fact(&mut self, key: u32, value: u64) -> Result<(), Full> {
        self.w.put_fact(key, value)
    }
    fn put_fact_text(&mut self, key: u32, value: &str) -> Result<(), Full> {
        self.w.put_fact_text(key, value)
    }
    fn put_metric(&mut self, id: u32, op: u32, value: f64, labels: &[&str]) -> Result<(), Full> {
        self.w.put_metric(id, op, value, labels)
    }
    fn put_nested(
        &mut self,
        t: u16,
        f: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        self.w.put_nested(t, f)
    }
}

/// Which trait method an answer is for: what it may carry differs (IF §8.7).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Call {
    /// `begin`: WRITE*, WAKE_AT?.
    Begin,
    /// `ingest` and `timer`: STREAM_*, WRITE*, CLOSE?, WAKE_AT?.
    Ingest,
    /// `emit`: WRITE*, WAKE_AT?, and the records the piece itself answers (STREAM_OPENED, STREAM_FULL).
    Emit,
    /// `emit(E_CLOSE)`: WRITE*, then CLOSE? only.
    Goodbye,
}

/// Runs the conn's tasks and writes the answer: the events (when the call may carry them), the bytes the tasks
/// wrote (WRITE), one WAKE_AT, and a CLOSE once the conn is over.
///
/// Only `ingest` and `timer` may carry events: an `emit` answer carries no STREAM_* record but the ones the method
/// writes itself, so a waiting event only raises the WAKE_AT (and `E_CLOSE`'s answer carries no WAKE_AT at all).
pub(crate) fn finish(
    mio: &mut MemIo,
    hub: &Hub,
    out: &mut Out<'_>,
    now: u64,
    call: Call,
) -> Result<(), Fail> {
    let events_ok = call == Call::Ingest;
    let ran = mio.run(now, RUN_BUDGET);
    let mut waiting = false;
    {
        let mut st = hub.lock();
        if events_ok {
            while let Some(event) = st.events.pop_front() {
                if st.quiet.contains(&event.stream()) {
                    continue;
                }
                if write_event(out, &event).is_err() {
                    st.events.push_front(event);
                    waiting = true;
                    break;
                }
            }
        } else {
            let State { events, quiet, .. } = &mut *st;
            events.retain(|e| !quiet.contains(&e.stream()));
            waiting = !events.is_empty();
        }
    }
    let mut tap = Tap {
        w: &mut *out,
        wake: None,
    };
    mio.flush(&mut tap)?;
    let mut wake = tap.wake;
    if waiting {
        wake = Some(now);
    }
    if let Some(ns) = wake.filter(|_| call != Call::Goodbye) {
        out.put_pod(tag::WAKE_AT, &WakeAt { mono_ns: ns })?;
    }
    if ran == Ran::Closed && !waiting && events_ok {
        out.put_pod(
            tag::CLOSE,
            &CloseRec {
                how: CLOSE_GRACEFUL,
                _r: 0,
            },
        )?;
    }
    Ok(())
}
