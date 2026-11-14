// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ENGINE: hyper's `client::conn` (HTTP/1.1 and HTTP/2) run as a sans-IO framer.  One
//! [`Framing`] is one connection.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

pub(crate) use super::hyper_io::{extend_wiped, field_block, held_bytes};
use super::hyper_io::{HeadWords, HostIo, Owed, Piece};
use busbar_contract::abi::transport::sensitive_fields::SensitiveFields;
use bytes::Bytes;
use foldhash::HashMap;
use http_body_util::Full;
use hyper::body::{Body, Incoming};
use hyper::client::conn::{http1, http2};
use hyper::rt::{Executor, Sleep};
use zeroize::Zeroizing;

use crate::{complete_message, request_target, retry_after_secs, EgressHead};

/// Which HTTP a framing speaks, as connection security (or the operator's cleartext key) agreed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    /// HTTP/1.1.
    H1,
    /// HTTP/2.
    H2,
}

/// HTTP/2 flow-control windows a dial declares, in bytes: `SETTINGS_INITIAL_WINDOW_SIZE` per
/// stream, and the connection window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2Windows {
    /// The per-stream window (`SETTINGS_INITIAL_WINDOW_SIZE`).
    pub stream: u32,
    /// The connection window (raised from 65 535 by one `WINDOW_UPDATE` on stream 0).
    pub conn: u32,
}

/// HTTP/2 static flow-control windows (fixed here, not an operator setting): 1 MiB per stream,
/// 4 MiB per connection. Static, so no BDP PING is sent and a stalled reader buffers at most
/// these (the adaptive window could grow to 16 MiB).
pub(crate) const H2_WINDOWS: H2Windows = H2Windows {
    stream: 1 << 20,
    conn: 4 << 20,
};

/// The connection posture 1.5.5's egress client used, carried to every framing.
#[derive(Debug, Clone, Copy)]
pub struct Posture {
    /// HTTP/2 keep-alive ping interval (`None` = no pings).
    pub keep_alive_interval: Option<Duration>,
    /// How long a keep-alive ping may go unanswered.
    pub keep_alive_timeout: Duration,
    /// HTTP/2 static flow-control windows (no adaptive BDP window).
    pub windows: H2Windows,
    /// 1.5.5's `limits.upstream_request_timeout_secs`: ONE clock per attempt, from its start to the
    /// response body's end (reqwest's total timeout). Counted from a stream's first `emit` when the
    /// caller stamped no deadline of its own.
    pub request_timeout: Duration,
    /// The largest REQUEST body carried (its head has its own allowance). A response is not capped here: 1.5.5's incremental
    /// body path carried a body for as long as the far end sent one, and its buffered reads are
    /// the plane's.
    pub max_body_bytes: usize,
}

enum Sender {
    H1(http1::SendRequest<Full<Bytes>>),
    H2(http2::SendRequest<Full<Bytes>>),
}

type BoxFut<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// One exchange's stage; assembly, connection, response head and body share one deadline.
enum Stage {
    /// The request message, still arriving, and the attempt's deadline sleep. The raw buffer
    /// is zeroed when it is dropped (the message refused, or the framing gone), and when it grows
    /// (`extend_wiped`); a whole message's head span is zeroed and its body handed on in place
    /// (`Framing::message`).
    Writing(
        Zeroizing<Vec<u8>>,
        EgressHead,
        Pin<Box<dyn Sleep>>,
        SensitiveFields,
    ),
    /// A whole request, waiting for the connection to take it.
    Queued(http::Request<Full<Bytes>>, Pin<Box<dyn Sleep>>),
    /// Sent; waiting for the response head.
    Asked(
        BoxFut<hyper::Result<http::Response<Incoming>>>,
        Pin<Box<dyn Sleep>>,
    ),
    /// The response body, and where its last queued byte stands in the framing's queue
    /// (`Queue::pushed` just after it was queued).
    Body(Incoming, Pin<Box<dyn Sleep>>, u64),
    /// Refused partway through its request message (HTTP/2): the failure piece is out, and every
    /// later byte of THAT message is dropped until the host's end of it, so the rest is never
    /// read as a fresh request on the same stream (a head the auth never saw).
    Refused,
    /// Answered in full.
    Done,
}

/// Before `incoming` more bytes are appended to `buf`: when they would not fit, move `buf` ONCE
/// into an allocation that holds the whole `total`-byte message (or what has arrived, when that
/// is more), the old allocation wiped as [`extend_wiped`] wipes it. A buffer they fit leaves as it
/// was.
fn reserve_wiped(buf: &mut Vec<u8>, total: usize, incoming: usize) {
    let need = buf.len().saturating_add(incoming);
    if need <= buf.capacity() {
        return;
    }
    let mut grown = Vec::with_capacity(need.max(total));
    grown.extend_from_slice(buf);
    zeroize::Zeroize::zeroize(buf);
    *buf = grown;
}

/// The most a request's head (its request line and fields) may add to its body in one emitted
/// message: hyper's own HTTP/1 read-buffer ceiling (`8192 + 4096 * 100`), the largest head hyper
/// would read back.
pub(crate) const HEAD_MAX_BYTES: usize = 8192 + 4096 * 100;

/// How far an HTTP/2 stream's body may run ahead of the host: once this many queued bytes stand
/// ahead of (and including) its last one, its body is not polled again until the host has taken
/// them.
pub(crate) const BODY_HOLD: u64 = 32 * 1024;

/// How many more `Stage::Done` marks than live exchanges a framing keeps before it compacts.
const MARKS_KEPT: usize = 64;

/// The pieces waiting for the host, and how many piece bytes were ever queued (`pushed`) and taken
/// (`taken`): the sink fill drains the front, a piece at a time or part of one.
type Queue = super::Counted;

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A FRAMING'S OWN TASK LIST, hyper's executor, run once per round of the framing's drive. hyper
/// keeps a clone of its executor inside the tasks it spawns (HTTP/2's connection task, each
/// stream's task), so the executor holds the list only WEAKLY ([`Spawner`]): the framing alone owns
/// it, and the framing's drop drops every task in it. An executor holding its list strongly (the
/// SDK drive's own) would be held by its own tasks, and a framing dropped before they ended would
/// keep them, hyper's connection state and the pipe, for good.
#[derive(Default)]
pub(crate) struct Tasks(Arc<Mutex<VecDeque<Task>>>);

/// hyper's executor over a framing's [`Tasks`], holding it weakly: a task spawned once the framing
/// is gone is dropped unrun.
#[derive(Clone)]
pub(crate) struct Spawner(Weak<Mutex<VecDeque<Task>>>);

impl<F: Future<Output = ()> + Send + 'static> Executor<F> for Spawner {
    fn execute(&self, fut: F) {
        if let Some(list) = self.0.upgrade() {
            list.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push_back(Box::pin(fut));
        }
    }
}

impl Tasks {
    /// The executor hyper is handed.
    pub(crate) fn spawner(&self) -> Spawner {
        Spawner(Arc::downgrade(&self.0))
    }

    /// Poll every task once; one that ends is dropped, one spawned meanwhile runs next round.
    pub(crate) fn run(&self, cx: &mut Context<'_>) {
        let mut tasks = std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));
        // Each task of the round once, in order: an ended one dropped as it ends, a pending one
        // queued again behind the rest.
        for _ in 0..tasks.len() {
            let Some(mut task) = tasks.pop_front() else {
                break;
            };
            if task.as_mut().poll(cx).is_pending() {
                tasks.push_back(task);
            }
        }
        let mut list = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !list.is_empty() {
            cx.waker().wake_by_ref();
        }
        tasks.append(&mut list);
        *list = tasks;
    }
}

/// Why a framing failed; the op that finds it answers FAILED with this text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure(pub Cow<'static, str>);

impl Failure {
    /// A failure whose text is formatted: what a failing op met, named once as it fails (a text
    /// with nothing to format is borrowed as it is). Only failing paths call it.
    pub(crate) fn formatted(text: std::fmt::Arguments<'_>) -> Self {
        if let Some(text) = text.as_str() {
            return Self(Cow::Borrowed(text));
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a failing op names what it met, once, as it fails"
        )]
        let text = std::fmt::format(text);
        Self(Cow::Owned(text))
    }
}

/// A framing's exchanges: keyed by stream, kept in the order the streams began (the order each
/// round drives them in).
type Exchanges = indexmap::IndexMap<u64, Stage, foldhash::fast::RandomState>;

/// One connection's HTTP machine.
pub struct Framing {
    io: HostIo,
    /// hyper's executor ([`Tasks`]).
    tasks: Tasks,
    handshake: Option<BoxFut<hyper::Result<Sender>>>,
    sender: Option<Sender>,
    conn_err: Arc<Mutex<Option<Failure>>>,
    conn_done: Arc<AtomicBool>,
    dial: http::Uri,
    /// Whether this connection has carried a request yet: the dial's own path is its FIRST
    /// request's to inherit (when that request names no target), never a later one's
    /// (`crate::message::request_target`).
    carried: bool,
    proto: Proto,
    posture: Posture,
    /// Each stream's exchange, in the order the streams began (the order each round drives them and an
    /// HTTP/1.1 connection sends them). One that went is left as a `Stage::Done` mark until every
    /// exchange before it went too ([`Framing::settle`]).
    exchanges: VecDeque<(u64, Stage)>,
    /// Where each stream's live exchange stands: its sequence number (`base` + its index).
    at: HashMap<u64, u64>,
    /// The sequence number of `exchanges`' front.
    base: u64,
    /// The queue `settle` compacts into, kept so compaction takes no fresh buffer.
    spare: VecDeque<(u64, Stage)>,
    out: Queue,
    /// Whether the last drive left an HTTP/2 body unpolled for `BODY_HOLD`: the framing asks to
    /// be called again at once (`Owed::next_deadline`), so the body moves on once the host has
    /// taken what was queued.
    held: bool,
    failed: Option<Failure>,
    now_unix_ns: u64,
}

impl Framing {
    /// Open a dialled framing over `dial`, speaking `proto`, at host time `now_ns`.  # Errors
    /// `dial` is not a URI.
    pub fn dial(dial: &str, proto: Proto, posture: Posture, now_ns: u64) -> Result<Self, Failure> {
        let dial = canonical_host(
            dial.parse()
                .map_err(|_| Failure("the target is not a URL".into()))?,
        );

        let io = HostIo::new(now_ns);
        let tasks = Tasks::default();
        let (exec, timer) = (tasks.spawner(), io.timer());
        let conn_err = Arc::new(Mutex::new(None));
        let conn_done = Arc::new(AtomicBool::new(false));
        let (ex, err, done) = (exec.clone(), conn_err.clone(), conn_done.clone());
        let shim = io.stream();
        let handshake: BoxFut<hyper::Result<Sender>> = match proto {
            Proto::H2 => {
                let mut b = http2::Builder::new(exec.clone());
                // `adaptive_window(false)` first: `adaptive_window(true)` after the sizes would
                // reset both to 65 535.
                b.timer(timer.clone())
                    .adaptive_window(false)
                    .initial_stream_window_size(posture.windows.stream)
                    .initial_connection_window_size(posture.windows.conn);
                if let Some(every) = posture.keep_alive_interval {
                    b.keep_alive_interval(every)
                        .keep_alive_timeout(posture.keep_alive_timeout);
                }
                Box::pin(async move {
                    let (s, c) = b.handshake(shim).await?;
                    ex.execute(async move {
                        if let Err(e) = c.await {
                            *err.lock().unwrap_or_else(PoisonError::into_inner) =
                                Some(super::words(format_args!("{e}")));
                        }
                        done.store(true, Ordering::Release);
                    });
                    Ok(Sender::H2(s))
                })
            }
            Proto::H1 => Box::pin(async move {
                let (s, c) = http1::Builder::new().handshake(shim).await?;
                ex.execute(async move {
                    if let Err(e) = c.await {
                        *err.lock().unwrap_or_else(PoisonError::into_inner) =
                            Some(super::words(format_args!("{e}")));
                    }
                    done.store(true, Ordering::Release);
                });
                Ok(Sender::H1(s))
            }),
        };
        Ok(Self {
            io,
            tasks,
            handshake: Some(handshake),
            sender: None,
            conn_err,
            conn_done,
            dial,
            carried: false,
            proto,
            posture,
            exchanges: VecDeque::new(),
            at: HashMap::default(),
            base: 0,
            spare: VecDeque::new(),
            out: Queue::default(),
            held: false,
            failed: None,
            now_unix_ns: 0,
        })
    }

    /// The far side sent `bytes` (`end` = and then ended).
    pub fn ingest(&mut self, bytes: &[u8], end: bool) {
        self.io.ingest(bytes, end);
    }

    /// Bytes for `stream`: part of one HTTP/1.1 request message, rendered by `encode`; `end` is
    /// the host's end of that message (`EmitIn::end_of_frame`).
    pub fn emit(
        &mut self,
        stream: u64,
        bytes: &[u8],
        end: bool,
        now_ns: u64,
        deadline_ns: u64,
    ) -> Result<(), Failure> {
        self.emit_marked(stream, bytes, end, now_ns, deadline_ns, None)
    }

    /// Emit the first part of a request with its immutable host-owned header classification.
    pub fn emit_sensitive(
        &mut self,
        stream: u64,
        bytes: &[u8],
        end: bool,
        now_ns: u64,
        deadline_ns: u64,
        sensitive: &SensitiveFields,
    ) -> Result<(), Failure> {
        self.emit_marked(stream, bytes, end, now_ns, deadline_ns, Some(sensitive))
    }

    fn emit_marked(
        &mut self,
        stream: u64,
        bytes: &[u8],
        end: bool,
        now_ns: u64,
        deadline_ns: u64,
        sensitive: Option<&SensitiveFields>,
    ) -> Result<(), Failure> {
        if let Some(f) = &self.failed {
            return Err(f.clone());
        }
        if self
            .find(stream)
            .is_some_and(|i| matches!(self.exchanges[i].1, Stage::Refused))
        {
            if end {
                self.go(stream);
            }
            return Ok(());
        }

        if bytes.is_empty() && !end && sensitive.is_none() {
            return Ok(());
        }
        let deadline = if deadline_ns != 0 {
            deadline_ns
        } else {
            now_ns.saturating_add(
                u64::try_from(self.posture.request_timeout.as_nanos()).unwrap_or(u64::MAX),
            )
        };
        let read = if bytes.is_empty() && sensitive.is_none() {
            Ok(())
        } else {
            self.message(stream, bytes, deadline, sensitive)
        };

        let read = read.and_then(|()| {
            let short = self
                .find(stream)
                .is_some_and(|i| matches!(self.exchanges[i].1, Stage::Writing(..)));
            if end && short {
                Err(Failure(
                    "request message: it ended short of its stated length".into(),
                ))
            } else {
                Ok(())
            }
        });
        match read {
            Ok(()) => Ok(()),
            Err(f) if self.proto == Proto::H2 => {
                // A stream ended whole goes; one refused partway stays, to drop the rest of its
                // message.
                match (self.find(stream), end) {
                    (Some(_), true) => self.go(stream),
                    (Some(i), false) => self.exchanges[i].1 = Stage::Refused,
                    (None, true) => {}
                    (None, false) => {
                        self.begin(stream, Stage::Refused);
                    }
                }
                self.out.push_back(Piece::failure(stream, &f.0));
                Ok(())
            }
            Err(f) => {
                self.go(stream);
                self.failed = Some(f.clone());
                Err(f)
            }
        }
    }

    fn message(
        &mut self,
        stream: u64,
        bytes: &[u8],
        deadline: u64,
        sensitive: Option<&SensitiveFields>,
    ) -> Result<(), Failure> {
        let max = self.posture.max_body_bytes;
        let idx = match self.find(stream) {
            Some(i) => {
                // A request still being assembled keeps the classification it began under.
                if let (Some(sensitive), Stage::Writing(_, _, _, marked)) =
                    (&sensitive, &self.exchanges[i].1)
                {
                    if sensitive != marked {
                        return Err(Failure(
                            "request sensitivity changed during its head".into(),
                        ));
                    }
                }
                i
            }
            None => {
                let writing = Stage::Writing(
                    Zeroizing::default(),
                    EgressHead::default(),
                    self.io.timer().sleep_until_ns(deadline),
                    sensitive.unwrap_or_default(),
                );
                self.begin(stream, writing)
            }
        };
        let Stage::Writing(buf, head, _wait, marked) = &mut self.exchanges[idx].1 else {
            return Err(Failure(super::words(format_args!(
                "stream {stream} already carries a request"
            ))));
        };
        if bytes.len() > max.saturating_add(HEAD_MAX_BYTES).saturating_sub(buf.len()) {
            return Err(Failure("request message over the body cap".into()));
        }
        if let Some((head_end, crate::raw::BodyFraming::Length(declared), _)) = head.head {
            // The message's whole size is known once its head is read: a buffer that must grow
            // grows ONCE, to exactly that size (within the cap checked above and when the head
            // was read), never doubling past it and wiping, copying and holding twice the body.
            reserve_wiped(buf, head_end.saturating_add(declared), bytes.len());
        }
        extend_wiped(buf, bytes);
        let raw = complete_message(buf, head, max, HEAD_MAX_BYTES)
            .map_err(|e| Failure(super::words(format_args!("request message: {e}"))))?;
        let Some(whole) = raw else { return Ok(()) };

        let parsed = Head::parse(&buf[..whole.head_end])
            .map_err(|e| Failure(super::words(format_args!("request message: {e}"))))?;

        let target = request_target(&self.dial, parsed.path, !self.carried)
            .map_err(|e| Failure(super::words(format_args!("request target: {e}"))))?;
        let mut b = http::Request::builder().method(parsed.method).uri(target);
        if let Some(headers) = b.headers_mut() {
            // Sized once for every line; a head past the map's own ceiling reserves nothing here
            // and is refused by the map as it was.
            let _ = headers.try_reserve(parsed.fields().count());
        }
        for (k, v) in parsed.fields() {
            if k.eq_ignore_ascii_case(b"transfer-encoding") {
                continue;
            }

            let mut value = http::HeaderValue::from_bytes(v)
                .map_err(|error| Failure(super::words(format_args!("request: {error}"))))?;
            value.set_sensitive(marked.contains(k));
            b = b.header(k, value);
        }
        let body = match whole.decoded {
            Some(decoded) => {
                #[cfg(test)]
                crate::wipe_probe::watch("queued decoded body", &decoded);
                held_bytes(decoded)
            }

            None => {
                let mut bytes = std::mem::take(&mut **buf);
                zeroize::Zeroize::zeroize(&mut bytes[..whole.head_end]);
                #[cfg(test)]
                crate::wipe_probe::watch("queued request body", &bytes);
                held_bytes(Zeroizing::new(bytes)).slice(whole.head_end..)
            }
        };
        let mut req = b
            .body(Full::new(body))
            .map_err(|e| Failure(super::words(format_args!("request: {e}"))))?;
        target_form(&mut req, self.proto)?;

        self.carried = true;
        let Stage::Writing(_, _, wait, _) =
            std::mem::replace(&mut self.exchanges[idx], Stage::Done)
        else {
            unreachable!("the request was being assembled")
        };
        self.exchanges[idx] = Stage::Queued(req, wait);
        Ok(())
    }

    /// Drive the connection at host time (`now_ns` monotonic, `now_unix_ns` wall) until nothing
    /// inside it has more to do.
    pub fn drive(&mut self, now_ns: u64, now_unix_ns: u64) {
        self.io.set_time(now_ns);
        self.now_unix_ns = now_unix_ns;
        self.held = false;
        if self.failed.is_some() {
            return;
        }
        let io = self.io.clone();

        let taken = (self.proto == Proto::H2).then(|| self.out.taken());
        if let Err(f) = io.rounds(|cx| {
            self.tasks.run(cx);
            self.step(cx, taken)
        }) {
            self.failed = Some(f);
            self.fail_streams();
            return;
        }
        let err = self
            .conn_err
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(e) = err {
            // busbar:expect(bp::state_scan, reason = "error: the connection failed; whether a stream is still owed its failure is read once, as it fails")
            if self
                .exchanges
                .iter()
                .any(|(_, s)| !matches!(s, Stage::Refused | Stage::Done))
            {
                self.failed = Some(e);
                self.fail_streams();
            }
        }
    }

    /// With output pending, state the recorded failure on every stream not already finished nor
    /// already told it failed (a `Refused` one's failure piece is out), then drop the exchanges
    /// (so a later call pushes nothing).
    fn fail_streams(&mut self) {
        if !(self.io.wire_pending() || !self.out.pieces.is_empty()) {
            return;
        }
        let Some(Failure(why)) = &self.failed else {
            return;
        };
        for (id, stage) in &self.exchanges {
            if !matches!(stage, Stage::Done | Stage::Refused) {
                self.out.push_back(Piece::failure(*id, why));
            }
        }
        self.exchanges.clear();
        self.at.clear();
        self.base = 0;
    }

    /// One round: the handshake, then every stream as far as it goes. A stream's own failure on
    /// HTTP/2 ends THAT stream (dropping its exchange resets it on the wire) with a failure
    /// piece; on HTTP/1.1, or once the connection itself has failed, it fails the framing.
    fn step(&mut self, cx: &mut Context<'_>, taken: Option<u64>) -> Result<(), Failure> {
        if let Some(h) = self.handshake.as_mut() {
            if let Poll::Ready(r) = h.as_mut().poll(cx) {
                self.handshake = None;
                self.sender = Some(r.map_err(|e| Failure(super::words(format_args!("{e}"))))?);
            }
        }
        let k = Knobs {
            now_unix_secs: self.now_unix_ns / 1_000_000_000,
            hold: taken,
        };
        for (at, (id, stage)) in self.exchanges.iter_mut().enumerate() {
            let was_done = matches!(stage, Stage::Done);
            let r = advance(*id, stage, &mut self.sender, &mut self.out, &k, cx);
            if let Err(f) = r.map(|held| self.held |= held) {
                let conn_dead = self
                    .conn_err
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_some();
                if proto == Proto::H1 || conn_dead || f.1 {
                    failed = Some(f.0);
                    return true;
                }
                *stage = if matches!(stage, Stage::Writing(..)) {
                    Stage::Refused
                } else {
                    Stage::Done
                };
                self.out.push_back(Piece::failure(*id, &f.0 .0));
            }
            // A stream that went this round lets go of its place, unless a later exchange on the
            // same stream id holds it.
            if !was_done
                && matches!(stage, Stage::Done)
                && self.at.get(id) == Some(&(self.base + at as u64))
            {
                self.at.remove(id);
            }
            !matches!(stage, Stage::Done)
        });
        if let Some(f) = failed {
            return Err(f);
        }
        self.settle();
        Ok(())
    }

    /// Where `stream`'s live exchange stands in `exchanges`.
    fn find(&self, stream: u64) -> Option<usize> {
        self.at
            .get(&stream)
            .and_then(|seq| usize::try_from(seq - self.base).ok())
    }

    /// Begin `stream`'s exchange behind every other, at `stage`: where it stands.
    fn begin(&mut self, stream: u64, stage: Stage) -> usize {
        let at = self.exchanges.len();
        self.at.insert(stream, self.base + at as u64);
        self.exchanges.push_back((stream, stage));
        at
    }

    /// `stream`'s exchange goes: its stage is dropped here (its buffers wiped as they go) and its
    /// place left as a `Stage::Done` mark, the rest keeping the order they began in.
    fn go(&mut self, stream: u64) {
        if let Some(at) = self.find(stream) {
            self.at.remove(&stream);
            self.exchanges[at].1 = Stage::Done;
        }
        self.settle();
    }

    /// Let go of the marks at the front; and once the marks behind a long-lived front outnumber
    /// the live exchanges (by more than [`MARKS_KEPT`]), move the live ones into the spare queue in
    /// one pass, numbered afresh: amortized over the exchanges that went, never per op.
    fn settle(&mut self) {
        while self
            .exchanges
            .front()
            .is_some_and(|(_, stage)| matches!(stage, Stage::Done))
        {
            self.exchanges.pop_front();
            self.base += 1;
        }
        let live = self.at.len();
        if self.exchanges.len().saturating_sub(live) <= live + MARKS_KEPT {
            return;
        }
        std::mem::swap(&mut self.exchanges, &mut self.spare);
        self.base = 0;
        for (stream, stage) in self.spare.drain(..) {
            if matches!(stage, Stage::Done) {
                continue;
            }
            self.at.insert(stream, self.exchanges.len() as u64);
            self.exchanges.push_back((stream, stage));
        }
    }

    /// Why this framing failed, once it has.
    #[must_use]
    pub fn failure(&self) -> Option<&Failure> {
        self.failed.as_ref()
    }
}

impl Owed for Framing {
    fn wire_into(&mut self, into: &mut busbar_contract::abi::sdk::HostBuf<'_, u8>) {
        self.io.wire_into(into);
    }
    fn take_wire(&mut self, cap: usize) -> Vec<u8> {
        self.io.take_wire(cap)
    }
    fn wire_pending(&self) -> bool {
        self.io.wire_pending()
    }
    fn pieces(&mut self) -> &mut VecDeque<Piece> {
        &mut self.out.pieces
    }
    /// The earliest sleep still waiting, or NOW where a body was held back for the host: once the
    /// host has taken what was queued, the next call polls it on.
    fn next_deadline(&self) -> Option<u64> {
        let at = self.io.next_deadline();
        if !self.held {
            return at;
        }
        let now = self.io.timer().now_ns();
        Some(at.map_or(now, |d| d.min(now)))
    }
    fn ended(&self) -> bool {
        self.conn_done.load(Ordering::Acquire)
    }
}

thread_local! {
    /// This thread's text for a dial's normalised authority ([`canonical_host`]): cleared per
    /// use, its allocation kept.
    static AUTHORITY: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// Normalize the dial authority as the 1.5.5 client's URL parser did.
fn canonical_host(dial: http::Uri) -> http::Uri {
    let dial = super::as_http(dial);
    let Some(host) = dial.host() else {
        return dial;
    };
    let mut authority = String::new();
    match host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        Some(host) => {
            authority.push('[');
            super::offered_name(host, &mut authority);
            authority.push(']');
        }
        None => super::offered_name(host, &mut authority),
    }
    let default_port = match dial.scheme_str() {
        Some("https") => Some(443),
        Some("http") => Some(80),
        _ => None,
    };
    let port = dial.port_u16().filter(|p| Some(*p) != default_port);
    if let Some(p) = port {
        let _ = write!(authority, ":{p}");
    }
    if dial.authority().map(http::uri::Authority::as_str) == Some(authority.as_str()) {
        return dial;
    }
    let Ok(authority) = authority.parse::<http::uri::Authority>() else {
        return dial;
    };
    let mut parts = dial.clone().into_parts();
    parts.authority = Some(authority);
    http::Uri::from_parts(parts).unwrap_or(dial)
}

/// THE FRAMER'S OWN HEAD LINES for a request to `target`, written into `out`: the client defaults
/// the http transport owns (THE DESIGN §5: "When the caller sets none, the http door adds
/// `accept: */*`, and on h1 the host header and origin-form target: the http transport owns the
/// client defaults"), in 1.5.5's order: `accept: */*`, as reqwest added its default after the
/// caller's fields, then hyper-util's `host` (the port only when it is not the scheme's own).
pub(crate) fn write_client_defaults(target: &http::Uri, out: &mut impl std::fmt::Write) {
    let _ = out.write_str("accept: */*\r\n");

    let target = canonical_host(target.clone());
    if let Some(host) = target.host() {
        let secure = matches!(target.scheme_str(), Some("https"));
        lines.push_str("host: ");
        lines.push_str(host);
        let scheme_port = if secure { 443 } else { 80 };
        if let Some(p) = target.port_u16().filter(|p| *p != scheme_port) {
            let _ = write!(lines, ":{p}");
        }
        lines.push_str("\r\n");
    }
}

/// [`write_client_defaults`] into a fresh string, for the cells.
#[cfg(test)]
pub(crate) fn client_defaults(target: &http::Uri) -> String {
    let mut lines = String::new();
    write_client_defaults(target, &mut lines);
    lines
}

/// The request's target form, and nothing added to its head: on HTTP/1.1 the target is rewritten
/// to origin form (the `host` line the host added carries the authority); on HTTP/2 it stays
/// absolute, becoming `:scheme`, `:authority` and `:path`, and a `host` line is that
/// `:authority`, not a field of its own (1.5.5's HTTP/2 requests carried none).
fn target_form(req: &mut http::Request<Full<Bytes>>, proto: Proto) -> Result<(), Failure> {
    if proto == Proto::H2 {
        req.headers_mut().remove(http::header::HOST);
        return Ok(());
    }
    let origin = match req.uri().path_and_query() {
        // An origin-form target is the path and query alone: the parsed one is shared (a count
        // taken on its bytes), as reading its text back into a URI would have read it.
        Some(p) if p.as_str().starts_with('/') && p.as_str() != "/" => http::Uri::from(p.clone()),
        Some(p) if p.as_str() != "/" => p
            .as_str()
            .parse()
            .map_err(|_| Failure("request target: not an origin-form target".into()))?,
        _ => http::Uri::default(),
    };
    *req.uri_mut() = origin;
    Ok(())
}

/// What every stream's round reads.
struct Knobs {
    now_unix_secs: u64,
    /// HTTP/2 only: the queue bytes the host had taken when the round began, against which a
    /// body's [`BODY_HOLD`] is judged.
    hold: Option<u64>,
}

/// The failure a stream's deadline passing is.
fn timed_out() -> (Failure, bool) {
    (
        Failure("the request timeout passed before the response was whole".into()),
        false,
    )
}

/// Move one stream as far as it goes this round: `Ok(true)` = its body was held back for the host
/// (`BODY_HOLD`).
fn advance(
    id: u64,
    stage: &mut Stage,
    sender: &mut Option<Sender>,
    out: &mut Queue,
    k: &Knobs,
    cx: &mut Context<'_>,
) -> Result<bool, (Failure, bool)> {
    let own = |e: hyper::Error| (Failure(super::words(format_args!("{e}"))), false);
    loop {
        let wait = match &mut *stage {
            Stage::Writing(_, _, wait, _)
            | Stage::Queued(_, wait)
            | Stage::Asked(_, wait)
            | Stage::Body(_, wait, _) => Some(wait),
            Stage::Refused | Stage::Done => None,
        };
        if wait.is_some_and(|wait| wait.as_mut().poll(cx).is_ready()) {
            return Err(timed_out());
        }
        match stage {
            Stage::Writing(..) | Stage::Refused | Stage::Done => return Ok(false),
            Stage::Queued(_, wait) => {
                if wait.as_mut().poll(cx).is_ready() {
                    return Err(timed_out());
                }
                let Some(s) = sender.as_mut() else {
                    return Ok(false);
                };
                let ready = match s {
                    Sender::H1(s) => s.poll_ready(cx),
                    Sender::H2(s) => s.poll_ready(cx),
                };
                match ready {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(r) => {
                        r.map_err(|e| (Failure(super::words(format_args!("{e}"))), true))?
                    }
                }
                let Stage::Queued(req, wait) = std::mem::replace(stage, Stage::Done) else {
                    unreachable!("matched above")
                };
                let f: BoxFut<_> = match s {
                    Sender::H1(s) => Box::pin(s.send_request(req)),
                    Sender::H2(s) => Box::pin(s.send_request(req)),
                };
                *stage = Stage::Asked(f, wait);
            }
            Stage::Asked(f, wait) => match f.as_mut().poll(cx) {
                Poll::Pending => {
                    if wait.as_mut().poll(cx).is_ready() {
                        return Err(timed_out());
                    }
                    return Ok(false);
                }
                Poll::Ready(r) => {
                    let r = r.map_err(own)?;
                    out.push_back(head_piece(id, &r, k.now_unix_secs));
                    let Stage::Asked(_, wait) = std::mem::replace(stage, Stage::Done) else {
                        unreachable!("matched above")
                    };
                    *stage = Stage::Body(r.into_body(), wait, out.pushed);
                }
            },
            Stage::Body(b, wait, last) => {
                if k.hold
                    .is_some_and(|taken| last.saturating_sub(taken) >= BODY_HOLD)
                {
                    if wait.as_mut().poll(cx).is_ready() {
                        return Err(timed_out());
                    }
                    return Ok(true);
                }
                match Pin::new(&mut *b).poll_frame(cx) {
                    Poll::Pending => {
                        if wait.as_mut().poll(cx).is_ready() {
                            return Err(timed_out());
                        }
                        return Ok(false);
                    }
                    Poll::Ready(Some(Err(e))) => return Err(own(e)),

                    Poll::Ready(Some(Ok(fr))) => {
                        if let Ok(d) = fr.into_data() {
                            if !d.is_empty() {
                                out.push_back(Piece::data(id, d));
                                *last = out.pushed;
                            }
                        }
                    }
                    Poll::Ready(None) => {
                        out.push_back(Piece::end(id));
                        *stage = Stage::Done;
                        return Ok(false);
                    }
                }
            }
        }
    }
}

/// The response head as the frame the layer above reads: ONE field block
/// (`busbar_contract::abi::transport::fields`) carrying the status and any `Retry-After`, framed
/// even when no field is left in it, so it always comes before the body.
fn head_piece(stream: u64, r: &http::Response<Incoming>, now_unix_secs: u64) -> Piece {
    let bodiless = r.body().is_end_stream();
    Piece {
        status: Some(r.status().as_u16()),
        retry_after_secs: retry_after_secs(r.headers(), now_unix_secs),
        declared_len: declared_len(r.headers()).filter(|n| *n == 0 || !bodiless),
        head: reason_phrase(r).map(HeadWords::reason),
        ..Piece::fields(stream, Bytes::from(field_block(r.headers(), &[])))
    }
}

/// The body length an answer's head declared: its `Content-Length`, where every value it names
/// (each line, each comma-list member) is the same `1*DIGIT` (RFC 9110 8.6).
fn declared_len(headers: &http::HeaderMap) -> Option<u64> {
    if headers.contains_key(http::header::TRANSFER_ENCODING) {
        return None;
    }
    let mut one: Option<u64> = None;
    for v in headers.get_all(http::header::CONTENT_LENGTH) {
        for s in v.to_str().ok()?.split(',').map(str::trim) {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let n = s.parse::<u64>().ok()?;
            if one.is_some_and(|m| m != n) {
                return None;
            }
            one = Some(n);
        }
    }
    one
}

/// An HTTP/1 answer's reason phrase exactly as sent: hyper keeps a phrase that differs from the
/// canonical one, and one it did not keep was the canonical phrase.
fn reason_phrase(r: &http::Response<Incoming>) -> Option<Bytes> {
    if r.version() >= http::Version::HTTP_2 {
        return None;
    }
    let phrase = r
        .extensions()
        .get::<hyper::ext::ReasonPhrase>()
        .map_or_else(
            || Bytes::from_static(r.status().canonical_reason().unwrap_or("").as_bytes()),
            |p| Bytes::copy_from_slice(p.as_bytes()),
        );
    (!phrase.is_empty()).then_some(phrase)
}

#[cfg(test)]
#[path = "tests/engine_tests.rs"]
mod tests;
