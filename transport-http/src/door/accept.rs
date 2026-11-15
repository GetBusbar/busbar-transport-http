// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ACCEPTED SIDE: hyper's server, run as a sans-IO framer over a connection the connector
//! accepted (under the TLS server wrap when configured; the ALPN offer is the framer's).

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use busbar_contract::abi::auth::{AuthPoint, POINT_HEAD, POINT_HEAD_BODY, POINT_PEER};
use busbar_contract::abi::host::service::{
    AuthRef, UnitRef, FLOW_CONTINUE, LINE_NONE, REFUSE_CHECK_FAILED, REFUSE_METHOD_MISS,
    REFUSE_NO_ROUTE, REFUSE_OVER_GATE, REFUSE_STOPPED, SCHEME_PLAIN,
};
use busbar_contract::abi::mechanism::ticket::Ticket;
use busbar_contract::abi::sdk::services::{HeadViewArgs, Pend, Place, RefusalCopy, ServiceError};
use busbar_contract::abi::sdk::transport::policy::Loans;
use busbar_contract::abi::sdk::wipe::wipe_bytes;
use busbar_contract::abi::transport::fields;
use busbar_contract::abi::transport::guest_policy::Policy;
use busbar_contract::secure::SecureVec;
use bytes::Bytes;
use foldhash::{HashMap, HashSet};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper_util::server::conn::auto;

use super::engine::{extend_wiped, Failure, Tasks, HEAD_MAX_BYTES};
use super::guest::{self, Line, Matched};
use super::hyper_io::{HeadWords, HostIo, HostTimer, Owed, Piece};

/// v1.5.5's HTTP/1 header-read bound (`hardened_conn_builder`).
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The accepted-side idle timeout uses the host's clock and matches the 1.5.5 data listener.
pub(crate) const IDLE_TIMEOUT: Duration = HEADER_READ_TIMEOUT;
/// An idle connection is first asked to close gracefully (HTTP/2: GOAWAY); one that has not
/// closed this long after is dropped.
pub(crate) const CLOSE_GRACE: Duration = Duration::from_secs(10);
/// A request body the framing reads (carried up, or held for a `HeadBody` auth) that delivers
/// nothing for this long fails (v1.5.5's `body_read_timeout`).
pub(crate) const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// After this grace, a request body below [`MIN_BODY_BYTES_PER_SEC`] fails, matching 1.5.5.
pub const BODY_THROUGHPUT_GRACE: Duration = Duration::from_secs(10);
/// The throughput floor a request body keeps past its grace.
pub(crate) const MIN_BODY_BYTES_PER_SEC: u64 = 1024;

/// An answer body holds at most this many queued bytes before its `emit` answers the stream full.
pub(crate) const REPLY_HIGH_WATER: usize = 256 * 1024;
/// A stream answered full is writable again once its queue drains below this.
pub(crate) const REPLY_LOW_WATER: usize = 64 * 1024;

/// The status that switches protocols.
const SWITCHING_PROTOCOLS: u16 = 101;

/// What an HTTP/2 connection opens with (RFC 9113 §3.4).
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

type BoxFut<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type ConnResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

/// hyper's served connection, which can be asked to close gracefully.
trait Served: Future<Output = ConnResult> + Send + Unpin {
    /// Start a graceful close (hyper-util's `graceful_shutdown`: before the protocol is read, it
    /// stops reading; HTTP/1.1 closes once idle; HTTP/2 says GOAWAY).
    fn shut(&mut self);
}

/// A served connection `C` and how to close it gracefully.
struct Conn<C> {
    c: Pin<Box<C>>,
    shut: fn(Pin<&mut C>),
}

impl<C: Future<Output = ConnResult> + Send> Future for Conn<C> {
    type Output = ConnResult;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<ConnResult> {
        self.get_mut().c.as_mut().poll(cx)
    }
}

impl<C: Future<Output = ConnResult> + Send> Served for Conn<C> {
    fn shut(&mut self) {
        (self.shut)(self.c.as_mut());
    }
}

/// A sleep on the host's clock, and the host time it ends at.
type Deadline = (u64, Pin<Box<dyn hyper::rt::Sleep>>);

/// Convert a duration to saturating host-clock nanoseconds.
fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// The host time `d` after `now`.
fn after(now: u64, d: Duration) -> u64 {
    now.saturating_add(nanos(d))
}

/// The clock on one request body the framing reads, from its first poll.
struct BodyClock {
    started: u64,
    last: u64,
    bytes: u64,
    /// The inter-frame bound's wake-up, re-armed on every data frame.
    _wake: Pin<Box<dyn hyper::rt::Sleep>>,
}

/// What a request body's bounds are judged against in one round.
struct Bounds<'a> {
    now: u64,
    timer: &'a HostTimer,
    /// The total a body may take: the body cap read at the throughput floor.
    total_ns: u64,
}

impl Bounds<'_> {
    fn wake(&self) -> Pin<Box<dyn hyper::rt::Sleep>> {
        self.timer
            .sleep_until_ns(after(self.now, BODY_READ_TIMEOUT))
    }

    /// `a`'s body was polled: `got` data bytes arrived (`None`: nothing yet). The bound it broke.
    fn polled(&self, a: &mut Answer, got: Option<usize>) -> Option<&'static str> {
        let c = a.clock.get_or_insert_with(|| BodyClock {
            started: self.now,
            last: self.now,
            bytes: 0,
            _wake: self.wake(),
        });
        if let Some(n) = got {
            c.bytes = c.bytes.saturating_add(n as u64);
            c.last = self.now;
            hyper::rt::Timer::reset(
                self.timer,
                &mut c._wake,
                self.timer.at_ns(after(self.now, BODY_READ_TIMEOUT)),
            );
        }
        let elapsed = self.now.saturating_sub(c.started);
        if elapsed > self.total_ns {
            return Some("the request body passed its total read deadline");
        }
        let grace = nanos(BODY_THROUGHPUT_GRACE);
        if elapsed > grace
            && c.bytes < MIN_BODY_BYTES_PER_SEC.saturating_mul(elapsed / 1_000_000_000)
        {
            return Some("the request body fell below the minimum throughput floor");
        }
        if got.is_none() && self.now.saturating_sub(c.last) >= nanos(BODY_READ_TIMEOUT) {
            return Some("the request body read timed out");
        }
        None
    }
}

/// One answer body's queue: what the host emitted and hyper has not taken.
#[derive(Default)]
struct ReplyQ {
    chunks: VecDeque<Bytes>,
    /// Final fields follow every queued data frame and precede the body's end.
    trailers: Option<http::HeaderMap>,
    /// HTTP/1 only writes names declared in the initial Trailer field.
    trailer_names: Option<HashSet<http::HeaderName>>,
    trailers_supported: bool,
    queued: usize,
    /// Explicit wire length may finish in Hyper before the host sends its logical End.
    declared: Option<u64>,
    bodyless: bool,
    delivered: u64,
    ended: bool,
    full: bool,
    waker: Option<Waker>,
    /// The host refused the stream after its head went (`RefuseIn::head_sent`): the answer ends
    /// failed, never as whole.
    broken: bool,
    /// hyper let the answer's body go ([`Reply`]'s drop): as it ended, or because the far side
    /// gave the stream up (an HTTP/2 reset) while the answer was still owed.
    gone: bool,
}

/// An answer body fed by the host's emits. Its size is never stated here: a head that states
/// `content-length` frames it, any other is chunked.
struct Reply(Arc<Mutex<ReplyQ>>, Option<u64>);

/// hyper lets an answer's body go when it is whole, and when the far side gives its stream up
/// mid-answer (an HTTP/2 reset): either way the framing is told ([`ReplyQ::gone`]).
impl Drop for Reply {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).gone = true;
    }
}

impl Body for Reply {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        let mut q = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if q.broken {
            return Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "the host refused the stream after its head",
            ))));
        }
        if let Some(c) = q.chunks.pop_front() {
            q.queued -= c.len();
            q.delivered = q.delivered.saturating_add(c.len() as u64);
            return Poll::Ready(Some(Ok(Frame::data(c))));
        }
        if let Some(trailers) = q.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        if q.ended {
            return Poll::Ready(None);
        }
        q.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        let q = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        q.ended && q.chunks.is_empty() && q.trailers.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        self.1.map_or_else(SizeHint::default, SizeHint::with_exact)
    }
}

/// One request's answer side.
struct Answer {
    /// Hyper's HTTP/1 trailer negotiation is fixed by the original request, before auth strips.
    h1: bool,
    head_method: bool,
    trailer_peer: bool,
    /// Where the head goes, until the first emit.
    respond: Option<futures_channel::oneshot::Sender<http::Response<Reply>>>,
    /// The body queue, once the head went.
    reply: Option<Arc<Mutex<ReplyQ>>>,
    /// The request asked to upgrade: hyper's handle on the switched connection.
    upgrade: Option<hyper::upgrade::OnUpgrade>,
    /// The answer was a `101`.
    switched: bool,
    /// The request body, carried up as it arrives once admitted, or held for a `HeadBody` auth.
    body: Option<Incoming>,
    /// The request is whole (its last piece went up).
    asked: bool,
    /// The decoded head, held until it is admitted (stripped) or refused.
    parts: Option<http::request::Parts>,
    /// Where the request stands on its way through the guest list.
    gate: Gate,
    /// The stream's immutable policy loan: its lines are matched where the loan holds them.
    policy: Option<Arc<Policy>>,
    loan_ticket: Option<Ticket>,
    opened_on: Option<Ticket>,
    /// The body held for a `HeadBody` auth; zeroised once handed on, and every allocation it
    /// outgrew zeroised as it grew ([`extend_wiped`]).
    held: Vec<u8>,
    /// The held body is whole.
    held_whole: bool,
    /// The held body passed its line's `body_limit`.
    held_over: bool,
    /// The clock on the body this framing reads ([`Bounds`]).
    clock: Option<BodyClock>,
    /// The request's unit, as the kernel answered it.
    unit: UnitRef,
    /// A pending `auth.call`'s handle, `(ticket, seq)`: re-issued only on that ticket's resume.
    parked: Option<(Ticket, u32)>,
    /// The auth handle a pending connection verdict of this stream's is kept under
    /// ([`Accepted::policy_peer_parked`]).
    peer_key: Option<(u64, u64)>,
    /// The `seq` of the head piece that took the request up ([`Pieces`]); `0` before.
    head_seq: u64,
    /// The head went up to the host.
    up: bool,
    /// The host was told the stream ended (its failure piece went), or ended it itself.
    told: bool,
}

/// Where a request stands on its way through the guest list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gate {
    /// Decoded, not yet matched.
    Arrived,
    /// The selected generation's matched auth has not completed its connection point.
    Peer(usize),
    /// Matched line `.0`, whose auth needs `HeadBody`: the body is being held.
    Hold(usize),
    /// Matched line `.0`: its auth is called at the current request point.
    Auth(usize, AuthPoint),
    /// Matched line `.0`: handed in.
    HandIn(usize),
    /// Admitted: its head went up, its body follows.
    Admitted,
    /// The kernel's refusal was framed.
    Refused,
    /// Neither admitted nor refused: left unanswered, for hyper to end.
    Failed,
}

fn request_gate(points: u32, line: usize) -> Gate {
    if points & POINT_HEAD != 0 {
        Gate::Auth(line, AuthPoint::Head)
    } else if points & POINT_HEAD_BODY != 0 {
        Gate::Hold(line)
    } else {
        Gate::HandIn(line)
    }
}

/// Pieces waiting for the host, each with its place in the connection's order (`seq`, minted by
/// the shared queue the pieces are first pushed onto) and where it ends in the bytes ever queued.
/// The host's sink drains the framing's queue from the front, a piece at a time or part of one, so
/// what is still queued and whether a piece has gone are read off the front, never by walking the
/// queue. Pieces leave in only three ways: the sink's drain, [`Pieces::append`] (the shared queue
/// into the framing's, whole) and [`Pieces::drop_streams`] (a cancel).
#[derive(Default)]
pub(crate) struct Pieces {
    q: VecDeque<Piece>,
    /// `(seq, end)` for each piece in `q`, oldest first, after the leading entries of pieces the
    /// sink has since taken whole.
    marks: VecDeque<(u64, u64)>,
    /// The bytes ever queued here: the `end` of the newest piece.
    pushed: u64,
    /// The last `seq` minted (the shared queue only).
    seq: u64,
}

impl Pieces {
    /// Let the marks of the pieces the sink took whole go.
    fn settle(&mut self) {
        let gone = self.marks.len().saturating_sub(self.q.len());
        self.marks.drain(..gone);
    }

    /// The mark of the piece at the front, once the taken ones are past.
    fn front_mark(&self) -> Option<(u64, u64)> {
        self.marks
            .get(self.marks.len().saturating_sub(self.q.len()))
            .copied()
    }

    /// Queue `p` at the back (its `seq` minted here); answers that `seq`.
    pub(crate) fn push_back(&mut self, p: Piece) -> u64 {
        self.settle();
        self.seq += 1;
        self.pushed += p.bytes.len() as u64;
        self.marks.push_back((self.seq, self.pushed));
        self.q.push_back(p);
        self.seq
    }

    /// Move every piece of `from` to the back, in order, keeping each one's `seq`.
    pub(crate) fn append(&mut self, from: &mut Self) {
        self.settle();
        from.settle();
        let base = self.pushed.saturating_sub(from.taken());
        self.marks
            .extend(from.marks.drain(..).map(|(seq, end)| (seq, base + end)));
        self.pushed = base + from.pushed;
        from.pushed = 0;
        self.q.append(&mut from.q);
    }

    /// The bytes ever queued that left from the front: all of them once nothing is queued.
    fn taken(&self) -> u64 {
        match (self.front_mark(), self.q.front()) {
            (Some((_, end)), Some(front)) => end.saturating_sub(front.bytes.len() as u64),
            _ => self.pushed,
        }
    }

    /// The piece bytes still queued.
    pub(crate) fn queued_bytes(&self) -> u64 {
        self.pushed - self.taken()
    }

    /// Whether the piece numbered `seq` (or a later one) is still queued here.
    pub(crate) fn holds_from(&self, seq: u64) -> bool {
        self.front_mark().is_some_and(|(front, _)| front <= seq)
    }

    /// Whether nothing is queued.
    pub(crate) fn is_empty(&self) -> bool {
        self.q.is_empty()
    }

    /// Take out every piece `gone` names by `(stream, seq)`, keeping the rest in order, their marks
    /// recounted (a cancel: the host aborting an op).
    pub(crate) fn drop_streams(&mut self, gone: impl Fn(u64, u64) -> bool) {
        self.settle();
        let base = self.taken();
        let pieces = std::mem::take(&mut self.q);
        let marks = std::mem::take(&mut self.marks);
        let mut end = base;
        for (p, (seq, _)) in pieces.into_iter().zip(marks) {
            if gone(p.stream, seq) {
                continue;
            }
            end += p.bytes.len() as u64;
            self.marks.push_back((seq, end));
            self.q.push_back(p);
        }
        self.pushed = end;
    }
}

/// The streams each ticket holds, by `(slot, generation, stream)`, counted once per tie (a
/// stream's `loan_ticket`, `opened_on` and `parked`): what a ticket's cancel or completion visits,
/// read as one key range, never by walking the streams.
type Ties = std::collections::BTreeMap<(u32, u32, u64), u8>;

/// The `ties` key of `stream` held by `ticket`.
const fn tie_key(ticket: Ticket, stream: u64) -> (u32, u32, u64) {
    (ticket.slot, ticket.generation, stream)
}

/// The next stream at or after `from` that `ticket` holds.
fn next_tied(ties: &Ties, ticket: Ticket, from: u64) -> Option<u64> {
    ties.range(tie_key(ticket, from)..=tie_key(ticket, u64::MAX))
        .next()
        .map(|(&(_, _, stream), _)| stream)
}

/// Point one of `stream`'s ticket ties (`field`) at `to`, keeping `ties` in step.
fn retie(ties: &mut Ties, stream: u64, field: &mut Option<Ticket>, to: Option<Ticket>) {
    if *field == to {
        return;
    }
    if let Some(old) = field.take() {
        untie(ties, old, stream);
    }
    if let Some(new) = to {
        *ties.entry(tie_key(new, stream)).or_default() += 1;
    }
    *field = to;
}

/// Point `stream`'s parked call (`field`, `(ticket, seq)`) at `to`, keeping `ties` in step.
fn repark(
    ties: &mut Ties,
    stream: u64,
    field: &mut Option<(Ticket, u32)>,
    to: Option<(Ticket, u32)>,
) {
    let mut ticket = field.map(|(t, _)| t);
    retie(ties, stream, &mut ticket, to.map(|(t, _)| t));
    *field = to;
}

/// One tie of `stream` to `ticket` let go.
fn untie(ties: &mut Ties, ticket: Ticket, stream: u64) {
    let key = tie_key(ticket, stream);
    if let Some(n) = ties.get_mut(&key) {
        *n -= 1;
        if *n == 0 {
            ties.remove(&key);
        }
    }
}

/// Every tie of a stream whose record goes.
fn untie_all(ties: &mut Ties, stream: u64, a: &Answer) {
    for ticket in [a.loan_ticket, a.opened_on, a.parked.map(|(t, _)| t)]
        .into_iter()
        .flatten()
    {
        untie(ties, ticket, stream);
    }
}

/// What the service and the framing share.
struct Shared {
    out: Pieces,
    next: u64,
    streams: HashMap<u64, Answer>,
    /// The streams not yet through the guest list, in arrival order.
    waiting: Vec<u64>,
    /// A request asking no upgrade was decoded: the connection can no longer be handed over as
    /// sent, so the copy kept for that goes.
    no_hand_over: bool,
    /// The stream whose answer switched protocols (a `101` to a request that asked to upgrade):
    /// what `detach` hands over.
    switched: Option<u64>,
}

/// What an inbound `auth.call` answers the accepted side: the flow (`FLOW_*`), the request's
/// unit, and the names to strip, each with its place.
pub type AuthCalled = (u32, UnitRef, Vec<(String, Place)>);

/// THE HOST AUTH HANDLE as the accepted side calls it (`abi::host::service`, `op::AUTH_CALL`,
/// `op::UNIT_HAND_IN`, `op::UNIT_REFUSE`), each call under completion sequence `seq` of the op's
/// ticket; the door's is the SDK's `Services` (`door::HostKernel`).
pub trait Kernel {
    /// The ticket of the op the calls are made on; a call that pends is parked on it.
    /// [`Ticket::NONE`] on an op with no ticket, where no `auth.call` is made.
    fn ticket(&self) -> Ticket;

    /// Select a stream's immutable host policy before matching or reading its body.  # Errors The
    /// policy reply is invalid or the host did not provide this service.
    fn open_policy(
        &mut self,
        _loans: &mut Loans,
        _stream: u64,
    ) -> Result<Option<Arc<Policy>>, ServiceError> {
        Err(ServiceError::Unserved)
    }

    /// `auth.call`: the flow, the request's unit and the names to strip.
    #[expect(
        clippy::too_many_arguments,
        reason = "the host service call's own arguments, one for one"
    )]
    fn auth_call(
        &mut self,
        seq: u32,
        auth: AuthRef,
        unit: UnitRef,
        point: u32,
        stream: u64,
        request: &HeadViewArgs<'_>,
        body: Option<&[u8]>,
    ) -> Pend<AuthCalled>;
    /// `unit.hand_in`: the flow and the request's unit.  # Errors  The service's.
    fn hand_in(
        &mut self,
        seq: u32,
        auth: AuthRef,
        unit: UnitRef,
        line: u32,
        stream: u64,
        request: &HeadViewArgs<'_>,
    ) -> Result<(u32, UnitRef), ServiceError>;
    /// `unit.refuse`: the kernel's refusal, copied.  # Errors  The service's.
    fn refuse(
        &mut self,
        seq: u32,
        unit: UnitRef,
        cause: u32,
        line: u32,
        stream: u64,
        request: &HeadViewArgs<'_>,
    ) -> Result<RefusalCopy, ServiceError>;
}

/// What one [`Accepted::admit`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Admitted {
    /// Some request moved (up, refused or failed), or the peer point was decided.
    pub moved: bool,
    /// An `auth.call` is pending: its stream is parked until the next drive.
    pub parked: bool,
    /// The operation issued an empty `guest.open` yield.
    pub policy_requested: bool,
    /// A malformed policy reply cannot silently discard a host-granted stream.
    pub policy_failed: bool,
    /// Flush current progress before opening another waiting stream.
    pub more: bool,
}

/// One accepted connection's HTTP machine.
pub struct Accepted {
    io: HostIo,
    /// hyper's executor (`engine::Tasks`): held weakly by the tasks hyper spawns on it.
    tasks: Tasks,
    conn: Option<Pin<Box<dyn Served>>>,
    /// The idle period's end, including the initial protocol-detection wait.
    idle: Option<Deadline>,
    /// A graceful close's end ([`CLOSE_GRACE`]), once asked for.
    closing: Option<Deadline>,
    /// The total a request body may take ([`Bounds::total_ns`]); see [`Accepted::with_body_max`].
    body_total_ns: u64,
    /// Why hyper ended the connection, when it ended in an error (its own text: a header-read
    /// timeout, a protocol violation, a malformed request; it repeats no request byte): the words
    /// every stream it ended is told after its own.
    ended_by: Option<Cow<'static, str>>,
    shared: Arc<Mutex<Shared>>,
    /// The pieces for the host's sink. Only [`Pieces::append`] (from the shared queue) and
    /// [`Pieces::drop_streams`] add or take out a piece here, so their `seq`s stay in order.
    out: Pieces,
    ended: bool,
    /// What the far side sent after a switched request, waiting for `detach`.
    leftover: Option<VecDeque<u8>>,
    /// Every byte the far side sent, kept until the connection's first answer: a connection
    /// nothing answered yet is handed over AS SENT, its upgrade request first, for the upgrade
    /// framer to answer itself (`adopt`).
    raw: Option<Vec<u8>>,
    /// The listener's guest list, in match order.
    lines: Arc<guest::Lines>,
    loans: Option<Loans>,
    /// Operations whose original input was consumed before a policy roundtrip.
    policy_input: HashSet<Ticket>,
    /// Heads handed in but not yet completely copied to a READY answer: `(seq, stream)`, the `seq`
    /// of the stream's head piece ([`Pieces`]), oldest first. A record of a stream that went since
    /// is let go when its turn comes.
    publishing: VecDeque<(u64, u64)>,
    /// The streams each active operation holds ([`Ties`]): its loan, its unpublished custody
    /// (`opened_on`) and its parked calls.
    ties: Ties,
    /// The streams a cancel aborts: cleared per cancel, its allocation kept.
    cancelled: HashSet<u64>,
    /// The distinct auth handles the lines call at the peer point, in list order.
    peer_auths: Arc<guest::Peers>,
    /// How many of them answered CONTINUE.
    peer_done: usize,
    /// A pending peer call's handle, `(ticket, seq)`.
    peer_parked: Option<(Ticket, u32)>,
    /// Successful connection verdicts are reusable only for the exact sealed auth handle.
    checked_peers: HashSet<(u64, u64)>,
    /// A generation's pending connection verdict belongs to one stream and operation.
    policy_peer_parked: HashMap<(u64, u64), (Ticket, u32, u64)>,
    /// The last completion sequence number issued.
    seq: u32,
    /// The upstream's scheme the auth handle is shown (`SCHEME_*`, never `0`), as the host stated
    /// it for the connection ([`Accepted::with_scheme`]).
    scheme: u8,
    /// The host refused the whole connection: its bytes are written, and nothing more is framed.
    refused_whole: bool,
    /// The connection opened with the HTTP/2 preface: it is HTTP/2.
    h2: bool,
    /// The protocol the secure layer's handshake agreed (ALPN), as its position in the accepting
    /// offer; `0` where no handshake stated one (a cleartext connection).
    alpn: u32,
    /// The protocol hyper serves, as its position in the accepting offer, once the connection's
    /// first bytes show it: the HTTP/2 preface, or anything else (HTTP/1.1).
    spoken: Option<u32>,
    /// The first bytes, held only until they show whether they open the HTTP/2 preface.
    lead: Vec<u8>,
    /// Bytes owed to the far side that are not hyper's: a whole-connection refusal's.
    owed: VecDeque<u8>,
    /// The text a stripped request target is spelled in before it is copied into the request
    /// ([`strip`]): cleared per use, its allocation kept.
    strip_target: String,
}

impl Drop for Accepted {
    fn drop(&mut self) {
        self.let_raw_go();
        self.let_leftover_go();
        // Every request record goes with the framing, a poisoned lock or not: each one wipes the
        // body it held as it drops ([`Answer`]).
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .streams
            .clear();
    }
}

/// A request's record wipes the body it held as it goes, wherever it goes from (the framing's
/// drop included): no walk over the streams is needed to wipe them.
impl Drop for Answer {
    fn drop(&mut self) {
        let_held_go(&mut self.held);
    }
}

impl Accepted {
    /// Use host-selected per-stream policies when the initial Begin advertised them.
    #[must_use]
    pub fn with_policies(mut self, loans: Option<Loans>) -> Self {
        self.loans = loans;
        self
    }

    /// Serve an accepted connection at host time `now_ns`, under guest list `lines`, for the cells
    /// (`begin` takes the list and its peer auths as the instance keeps them: [`Accepted::listed`]).
    #[cfg(test)]
    #[must_use]
    pub fn accept(now_ns: u64, lines: impl Into<Vec<Line>>) -> Self {
        let lines = Arc::new(guest::Lines(lines.into()));
        let peers = guest::peers_of(&lines);
        Self::listed(now_ns, lines, peers)
    }

    /// Serve an accepted connection at host time `now_ns`, under guest list `lines`, whose
    /// distinct peer-point auths are `peer_auths` (in list order, [`guest::peers_of`]).
    #[must_use]
    pub fn listed(now_ns: u64, lines: Arc<guest::Lines>, peer_auths: Arc<guest::Peers>) -> Self {
        let io = HostIo::new(now_ns);
        let shared = Arc::new(Mutex::new(Shared {
            out: Pieces::default(),
            next: 1,
            streams: HashMap::default(),
            waiting: Vec::new(),
            no_hand_over: false,
            switched: None,
        }));
        let sh = shared.clone();
        let service =
            hyper::service::service_fn(move |req: http::Request<Incoming>| serve(&sh, req));
        let tasks = Tasks::default();
        let mut builder = auto::Builder::new(tasks.spawner());
        builder
            .http1()
            // Preserve responses and pending admission when the peer closes only its write side.
            // Hyper still rejects EOF before a declared request body is complete.
            .half_close(true)
            .timer(io.timer())
            .header_read_timeout(HEADER_READ_TIMEOUT);
        let conn = builder
            .serve_connection_with_upgrades(io.stream(), service)
            .into_owned();
        let conn: Pin<Box<dyn Served>> = Box::pin(Conn {
            c: Box::pin(conn),
            shut: |c| c.graceful_shutdown(),
        });
        Self {
            io,
            tasks,
            conn: Some(conn),
            idle: None,
            closing: None,
            body_total_ns: u64::MAX,
            ended_by: None,
            shared,
            out: Pieces::default(),
            ended: false,
            leftover: None,
            raw: Some(Vec::new()),
            lines,
            loans: None,
            policy_input: HashSet::default(),
            publishing: VecDeque::new(),
            ties: Ties::new(),
            cancelled: HashSet::default(),
            peer_auths,
            peer_done: 0,
            peer_parked: None,
            checked_peers: HashSet::default(),
            policy_peer_parked: HashMap::default(),
            seq: 0,
            scheme: SCHEME_PLAIN,
            refused_whole: false,
            h2: false,
            alpn: 0,
            spoken: None,
            lead: Vec::new(),
            owed: VecDeque::new(),
            strip_target: String::new(),
        }
    }

    /// The largest request body (`limits.request_body_max_bytes`): a body read at the throughput
    /// floor takes at most `max / MIN_BODY_BYTES_PER_SEC` seconds, its total read deadline (as
    /// v1.5.5's `total_body_deadline`).
    #[must_use]
    pub fn with_body_max(mut self, max: usize) -> Self {
        let secs = (max as u64).div_ceil(MIN_BODY_BYTES_PER_SEC).max(1);
        self.body_total_ns = secs.saturating_mul(1_000_000_000);
        self
    }

    /// The idle bound, at the start of a drive at host time `now`: a graceful close once the idle
    /// period has ended with nothing owed to the far side (still owed: the period starts again),
    /// and the connection dropped once that close's grace has ended.
    fn close_when_idle(&mut self, now: u64) {
        if self.closing.as_ref().is_some_and(|(at, _)| *at <= now) {
            self.closing = None;
            if self.conn.take().is_some() {
                self.ended = true;
            }
        }
        if self.idle.as_ref().is_some_and(|(at, _)| *at <= now) {
            self.idle = None;
            if self.wire_pending() {
                return;
            }
            if let Some(c) = self.conn.as_mut() {
                c.shut();
                let at = after(now, CLOSE_GRACE);
                self.closing = Some((at, self.io.timer().sleep_until_ns(at)));
            }
        }
    }

    /// The idle bound, at the end of a drive at host time `now`: its period starts (once) when no
    /// request is in flight, and ends when one is.
    fn arm_idle(&mut self, now: u64) {
        if self.conn.is_none() {
            self.idle = None;
            self.closing = None;
            return;
        }
        if self.closing.is_some() {
            return;
        }
        if !self
            .shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .streams
            .is_empty()
        {
            self.idle = None;
        } else if self.idle.is_none() {
            let at = after(now, IDLE_TIMEOUT);
            self.idle = Some((at, self.io.timer().sleep_until_ns(at)));
        }
    }

    /// Let the bytes kept for a hand-over as sent go, zeroised.
    fn let_raw_go(&mut self) {
        if let Some(mut raw) = self.raw.take() {
            wipe_bytes(&mut raw);
        }
    }

    /// Wipe what a detach left waiting (it may be the connection as sent, credential lines
    /// included).
    fn let_leftover_go(&mut self) {
        if let Some(left) = self.leftover.as_mut() {
            left.resize(left.capacity(), 0);
            let (x, y) = left.as_mut_slices();
            x.fill(0);
            y.fill(0);
        }
    }

    /// The next completion sequence number.
    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    /// THE PROTOCOL THE SECURE LAYER AGREED (`ConnFacts::agreed_protocol`, the ALPN result), when
    /// its handshake stated one: stated as agreed (`FramerYield::agreed`) from `begin` on.
    #[must_use]
    pub fn with_alpn(mut self, protocol: &[u8]) -> Self {
        self.alpn = offer_position(protocol);
        self
    }

    /// THE PROTOCOL AGREED (`FramerYield::agreed`): its 1-based position in the door's accepting
    /// offer (`super::ACCEPT_OFFER`), `0` = not stated.
    #[must_use]
    pub fn agreed(&self) -> u32 {
        self.spoken.unwrap_or(self.alpn)
    }

    /// Read the connection's first bytes until they show whether they open the HTTP/2 preface, as
    /// hyper's auto server reads them to choose its protocol.
    fn note_lead(&mut self, bytes: &[u8]) -> bool {
        if self.ended {
            return false;
        }
        if self.spoken.is_some() {
            return true;
        }
        let room = H2_PREFACE.len() - self.lead.len();
        self.lead.extend_from_slice(&bytes[..bytes.len().min(room)]);
        let spoken = if self.lead.starts_with(H2_PREFACE) {
            b"h2".as_slice()
        } else if H2_PREFACE.starts_with(&self.lead) {
            return true;
        } else {
            b"http/1.1".as_slice()
        };
        let position = offer_position(spoken);
        if self.alpn != 0 && self.alpn != position {
            // The auto server must never see a prefix completing a different protocol:
            // its upgrade-capable entry point does not honor http1_only/http2_only.
            self.ended_by = Some("the HTTP preface disagrees with the negotiated protocol".into());
            self.conn = None;
            self.ended = true;
            wipe_bytes(&mut self.lead);
            self.let_raw_go();
            return false;
        }
        self.h2 = spoken == b"h2";
        self.spoken = Some(position);
        wipe_bytes(&mut self.lead);
        self.lead = Vec::new();
        true
    }

    /// The far side sent `bytes` (`end` = and then ended).
    pub fn ingest(&mut self, bytes: &[u8], end: bool) {
        if !self.note_lead(bytes) {
            return;
        }
        if self.h2
            || self
                .raw
                .as_ref()
                .is_some_and(|raw| bytes.len() > HEAD_MAX_BYTES.saturating_sub(raw.len()))
        {
            self.let_raw_go();
        } else if let Some(raw) = self.raw.as_mut() {
            extend_wiped(raw, bytes);
        }
        self.io.ingest(bytes, end);
    }

    /// Bound the copy kept for a hand-over as sent (a bound on live work is a refusal at
    /// admission): it goes once a request asking no upgrade, or one carrying a body, was decoded
    /// (no hand-over as sent is possible after it), and past the head limit hyper reads a head
    /// under (`engine::HEAD_MAX_BYTES`, all an upgrade request and what follows it may hold
    /// before it is answered) it goes too: the connection is served on, as v1.5.5's server served
    /// it.
    fn bound_raw(&mut self) {
        if std::mem::take(
            &mut self
                .shared
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .no_hand_over,
        ) {
            self.let_raw_go();
        }
        if self.raw.as_ref().is_some_and(|r| r.len() > HEAD_MAX_BYTES) {
            self.let_raw_go();
        }
    }

    /// THE SCHEME the auth handle is shown for this connection's requests (`HeadView::scheme`,
    /// `SCHEME_PLAIN` or `SCHEME_SECURE`; `SCHEME_UNDECLARED` is refused off the peer point): the
    /// one the host states for the accepted connection (`door::Begin`).
    #[must_use]
    pub const fn with_scheme(mut self, scheme: u8) -> Self {
        self.scheme = scheme;
        self
    }

    /// The initial connection policy's peer checks completed without ending the connection.
    pub fn peer_ready(&self) -> bool {
        self.peer_done == self.peer_auths.len() && !self.ended
    }

    /// The connection's recorded failure, when it has one.
    pub fn failure_reason(&self) -> Option<&str> {
        self.ended_by.as_deref()
    }

    /// Whether anything here is held by the op on `ticket`: a policy roundtrip, a pending loan, a
    /// parked call or a stream it opened ([`Accepted::cancel`] has something to let go).
    pub fn holds(&self, ticket: Ticket) -> bool {
        self.policy_input.contains(&ticket)
            || self.peer_parked.is_some_and(|(t, _)| t == ticket)
            || self
                .loans
                .as_ref()
                .is_some_and(|loans| loans.pending_stream(ticket).is_some())
            || next_tied(&self.ties, ticket, 0).is_some()
    }

    /// A policy roundtrip recalls the operation with its original input, already consumed.
    pub fn policy_pending(&self, ticket: Ticket) -> bool {
        self.policy_input.contains(&ticket)
    }

    /// CANCEL of the op on `ticket`: every `auth.call` parked on it is let go (a later op calls
    /// afresh, under a new handle), and `true` when there was one (the op's bytes were taken: the
    /// cancel is partial).
    pub fn cancel(&mut self, ticket: Ticket) -> bool {
        let mut any = self.policy_input.remove(&ticket);
        if let Some(loans) = &mut self.loans {
            any |= loans.cancel(ticket).is_some();
        }
        if self.peer_parked.is_some_and(|(t, _)| t == ticket) {
            self.peer_parked = None;
            any = true;
        }
        if next_tied(&self.ties, ticket, 0).is_none() {
            return any;
        }
        let mut sh = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        let Shared { out, streams, .. } = &mut *sh;
        self.cancelled.clear();
        // The failure pieces this cancel queues come after `mark`; only older pieces of its streams go.
        let mark = out.seq;
        // Only the streams the ticket holds, read off its key range.
        let mut from = 0;
        while let Some(id) = next_tied(&self.ties, ticket, from) {
            if let Some(a) = streams.get_mut(&id) {
                if let Some(key) = a.peer_key {
                    if self
                        .policy_peer_parked
                        .get(&key)
                        .is_some_and(|(owner, _, stream)| *owner == ticket && *stream == id)
                    {
                        self.policy_peer_parked.remove(&key);
                        any = true;
                    }
                }
                if a.loan_ticket == Some(ticket) || a.opened_on == Some(ticket) {
                    self.cancelled.insert(id);
                    if a.up && !a.told {
                        out.push_back(Piece::failure(id, "the opening operation was cancelled"));
                    }
                    a.told |= a.up;
                    retie(&mut self.ties, id, &mut a.loan_ticket, None);
                    retie(&mut self.ties, id, &mut a.opened_on, None);
                    a.policy = None;
                    a.parts = None;
                    a.body = None;
                    a.respond = None;
                    a.asked = true;
                    a.gate = Gate::Failed;
                    let_held_go(&mut a.held);
                    any = true;
                }
                if a.parked.is_some_and(|(t, _)| t == ticket) {
                    repark(&mut self.ties, id, &mut a.parked, None);
                    any = true;
                }
            }
            // A record that went keeps no tie; one left behind goes with the visit.
            self.ties.remove(&tie_key(ticket, id));
            let Some(next) = id.checked_add(1) else {
                break;
            };
            from = next;
        }
        if !self.cancelled.is_empty() {
            let cancelled = &self.cancelled;
            let gone = |stream: u64, seq: u64| seq <= mark && cancelled.contains(&stream);
            out.drop_streams(gone);
            self.out.drop_streams(gone);
            self.out.append(out);
        }
        any
    }

    /// Whether the host refused the whole connection.
    #[must_use]
    pub const fn refused_whole(&self) -> bool {
        self.refused_whole
    }

    /// THE HOST'S REFUSAL (`refuse`, the transport ABI's `RefuseIn`):
    ///
    /// * for the WHOLE connection (`stream` `None`): `bytes` are the transport's whole envelope, as
    ///   the host rendered it (the connector's `unit0_refusal`), written as they are; hyper is let
    ///   go and the connection is over;
    /// * for a stream whose answer head has not gone, with a neutral `status`: `bytes` are its
    ///   answer's body, at `status` (`200..=599`, else `500`; a refusal is never a switch, so `101` is `500`, the status v1.5.5's server gave a
    ///   handler's failure), its length stated, as v1.5.5's server answered a handler's error
    ///   response;
    /// * for such a stream with NO neutral status (`0`, "none stated": the connector's
    ///   `unit0_refusal`, whose bytes are the transport's whole envelope, D3): the host framed the
    ///   refusal whole, its status line and fields included, so `bytes` are written as they are and
    ///   the connection is over, as for the whole connection. An HTTP/2 connection carries no such
    ///   envelope on a stream: refused;
    /// * for a stream whose head went (`head_sent`): the answer ends failed (HTTP/1.1 closes the
    ///   connection with no terminating chunk, HTTP/2 resets the stream); `bytes` are not written.
    ///
    /// A re-call after `YIELD_MORE` carries no bytes and only drains what the first owed.
    ///
    /// # Errors
    ///
    /// No request the host was handed on `stream`, or one whose answer already went.
    pub fn refuse(
        &mut self,
        stream: Option<u64>,
        bytes: &[u8],
        status: u32,
        head_sent: bool,
    ) -> Result<(), Failure> {
        let Some(stream) = stream else {
            if !self.refused_whole {
                self.refused_whole = true;
                self.conn = None;
                self.ended = true;
                self.let_raw_go();
                self.owed.extend(bytes);
            }
            return Ok(());
        };

        if self.refused_whole && bytes.is_empty() {
            return Ok(());
        }
        let mut sh = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(a) = sh.streams.get_mut(&stream).filter(|a| a.up) else {
            return Err(Failure::formatted(format_args!(
                "refuse: no request on stream {stream}"
            )));
        };
        if head_sent {
            let Some(q) = a.reply.as_ref() else {
                return Err(Failure::formatted(format_args!(
                    "refuse: stream {stream} sent no head"
                )));
            };
            let mut q = q.lock().unwrap_or_else(PoisonError::into_inner);

            q.broken = true;
            q.ended = true;
            q.chunks.clear();
            q.queued = 0;
            if let Some(w) = q.waker.take() {
                w.wake();
            }
            drop(q);
            let_unread_body_go(a);
            a.told = true;
            return Ok(());
        }
        if a.respond.is_none() {
            if bytes.is_empty() && a.gate == Gate::Refused {
                return Ok(());
            }
            return Err(Failure::formatted(format_args!(
                "refuse: stream {stream}'s answer already went"
            )));
        }
        if status == 0 {
            if self.h2 {
                return Err(Failure::formatted(format_args!(
                    "refuse: stream {stream}: an HTTP/1.1 envelope on an HTTP/2 connection"
                )));
            }
            a.respond = None;
            a.gate = Gate::Refused;
            a.told = true;
            drop(sh);
            self.refused_whole = true;
            self.conn = None;
            self.ended = true;
            self.let_raw_go();
            self.owed.extend(bytes);
            return Ok(());
        }
        let status = final_status(status, false).map_or(500, |s| s.as_u16());
        let framed = frame_refusal(a, u32::from(status), &[], Bytes::copy_from_slice(bytes));
        if !framed {
            return Err(Failure::formatted(format_args!(
                "refuse: {status} is no answer"
            )));
        }
        let_unread_body_go(a);
        a.gate = Gate::Refused;
        drop(sh);
        self.let_raw_go();
        Ok(())
    }

    /// Whether `stream`'s answer queue is at its high-water mark (its emits held until a
    /// `PIECE_WRITABLE`).
    #[must_use]
    pub fn stream_full(&self, stream: u64) -> bool {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .streams
            .get(&stream)
            .and_then(|a| a.reply.as_ref())
            .is_some_and(|q| q.lock().unwrap_or_else(PoisonError::into_inner).full)
    }

    /// Whether `stream`'s next emit carries its answer's head.
    #[must_use]
    pub fn answers_head(&self, stream: u64) -> bool {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .streams
            .get(&stream)
            .is_some_and(|a| a.up && a.respond.is_some())
    }

    /// Bytes for `stream`'s answer: its head (a field block, with `status`) on the first emit,
    /// body bytes after it.
    pub fn emit(
        &mut self,
        stream: u64,
        bytes: &[u8],
        end: bool,
        status: u32,
    ) -> Result<bool, Failure> {
        if bytes.is_empty() && !end && status == 0 {
            return Ok(self.stream_full(stream));
        }
        let mut sh = self.shared.lock().unwrap_or_else(PoisonError::into_inner);

        let Some(a) = sh.streams.get_mut(&stream).filter(|a| a.up) else {
            return Err(Failure::formatted(format_args!(
                "emit: no request on stream {stream}"
            )));
        };
        if a.respond.is_some() {
            let code = final_status(status, a.upgrade.is_some()).ok_or_else(|| {
                Failure::formatted(format_args!(
                    "emit: {status} is not a supported final HTTP status"
                ))
            })?;
            let mut b = http::Response::builder().status(code);

            let mut read = 0;
            for (name, value) in fields::lines(bytes) {
                read += name.len() + fields::SEPARATOR.len() + value.len() + fields::LINE_END.len();
                b = b.header(name, value);
            }
            if read != bytes.len() {
                return Err(Failure(
                    "emit: the head is not an answer: a field line is not `name: value` CRLF"
                        .into(),
                ));
            }
            let q = Arc::new(Mutex::new(ReplyQ {
                ended: end,
                ..ReplyQ::default()
            }));
            let resp = b.body(Reply(q.clone(), None)).map_err(|e| {
                Failure::formatted(format_args!("emit: the head is not an answer: {e}"))
            })?;
            {
                let mut queue = q.lock().unwrap_or_else(PoisonError::into_inner);
                queue.bodyless = a.head_method
                    || code == http::StatusCode::NO_CONTENT
                    || code == http::StatusCode::NOT_MODIFIED;
                queue.declared = (a.h1
                    && !resp.headers().contains_key(http::header::TRANSFER_ENCODING)
                    && resp
                        .headers()
                        .get_all(http::header::CONTENT_LENGTH)
                        .iter()
                        .count()
                        == 1)
                    .then(|| {
                        resp.headers()
                            .get(http::header::CONTENT_LENGTH)
                            .filter(|v| {
                                !v.as_bytes().is_empty()
                                    && v.as_bytes().iter().all(u8::is_ascii_digit)
                            })
                            .and_then(|v| v.to_str().ok())
                            .and_then(|v| v.parse().ok())
                    })
                    .flatten();
                queue.trailers_supported = a.trailer_peer
                    && !code.is_informational()
                    && code != http::StatusCode::NO_CONTENT
                    && code != http::StatusCode::NOT_MODIFIED
                    && (!a.h1 || !resp.headers().contains_key(http::header::CONTENT_LENGTH));
                if a.h1 {
                    let names = queue.trailer_names.get_or_insert_with(HashSet::default);
                    names.clear();
                    names.extend(
                        resp.headers()
                            .get_all(http::header::TRAILER)
                            .iter()
                            .filter_map(|value| value.to_str().ok())
                            .flat_map(|value| value.split(','))
                            .filter_map(|name| {
                                http::HeaderName::from_bytes(name.trim().as_bytes()).ok()
                            }),
                    );
                }
            }
            let Some(respond) = a.respond.take() else {
                unreachable!("checked above, under the same lock")
            };

            if let Some(mut raw) = self.raw.take() {
                wipe_bytes(&mut raw);
            }
            let switched = code.as_u16() == SWITCHING_PROTOCOLS && a.upgrade.is_some();
            a.switched = switched;
            a.reply = Some(q);

            let _ = respond.send(resp);
            if end {
                let_unread_body_go(a);
            }
            if switched {
                sh.switched = Some(stream);
            }
            return Ok(false);
        }
        let Some(q) = a.reply.as_ref() else {
            return Err(Failure::formatted(format_args!(
                "emit: stream {stream} has no answer"
            )));
        };
        let mut q = q.lock().unwrap_or_else(PoisonError::into_inner);
        if q.ended {
            return Err(Failure::formatted(format_args!(
                "emit: stream {stream}'s answer already ended"
            )));
        }
        // Hyper can release a fixed-length body as soon as its declared bytes are consumed.
        // Only the host's empty logical End may follow that completed wire body.
        if q.gone && (!end || !bytes.is_empty() || !wire_body_complete(&q)) {
            return Err(Failure("emit: the wire answer already ended".into()));
        }
        if !bytes.is_empty() {
            q.queued += bytes.len();
            q.chunks.push_back(Bytes::copy_from_slice(bytes));
        }
        q.ended |= end;
        if q.queued >= REPLY_HIGH_WATER {
            q.full = true;
        }
        if let Some(w) = q.waker.take() {
            w.wake();
        }
        let full = q.full;
        drop(q);
        if end {
            let_unread_body_go(a);
        }
        Ok(full)
    }

    /// Accept one whole terminal field block. Validation precedes mutation, so a malformed or
    /// unsupported trailer leaves the answer open for a corrected emit or a host refusal.
    pub fn emit_trailers(&mut self, stream: u64, bytes: &[u8]) -> Result<bool, Failure> {
        let mut trailers = http::HeaderMap::new();
        let mut read = 0;
        for (name, value) in fields::lines(bytes) {
            read += name.len() + fields::SEPARATOR.len() + value.len() + fields::LINE_END.len();
            let name = http::HeaderName::from_bytes(name)
                .map_err(|_| Failure("emit: invalid trailer field name".into()))?;
            let value = http::HeaderValue::from_bytes(value)
                .map_err(|_| Failure("emit: invalid trailer field value".into()))?;
            if fields::hop_by_hop(name.as_str(), std::iter::empty::<&[u8]>()) {
                return Err(Failure("emit: field cannot be carried in trailers".into()));
            }
            trailers.append(name, value);
        }
        if read != bytes.len() {
            return Err(Failure("emit: malformed terminal field block".into()));
        }
        let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(answer) = shared.streams.get_mut(&stream).filter(|answer| answer.up) else {
            return Err(Failure::formatted(format_args!(
                "emit: no request on stream {stream}"
            )));
        };
        if answer.respond.is_some() {
            return Err(Failure("emit: trailers precede the answer head".into()));
        }

        if trailers.keys().any(|name| {
            matches!(
                name.as_str(),
                "authorization"
                    | "cache-control"
                    | "content-encoding"
                    | "content-length"
                    | "content-range"
                    | "content-type"
                    | "host"
                    | "max-forwards"
                    | "set-cookie"
                    | "trailer"
                    | "transfer-encoding"
                    | "te"
            )
        }) {
            return Err(Failure("emit: field cannot be carried in trailers".into()));
        }
        let Some(queue) = answer.reply.as_ref() else {
            return Err(Failure("emit: stream has no answer".into()));
        };
        let mut queue = queue.lock().unwrap_or_else(PoisonError::into_inner);
        if queue.ended || queue.gone || queue.broken {
            return Err(Failure("emit: trailers follow an ended answer".into()));
        }
        if !trailers.is_empty()
            && (!queue.trailers_supported
                || queue.trailer_names.as_ref().is_some_and(|names| {
                    names.is_empty() || trailers.keys().any(|name| !names.contains(name))
                }))
        {
            return Err(Failure(
                "emit: trailers were not negotiated and declared for this answer".into(),
            ));
        }
        queue.trailers = (!trailers.is_empty()).then_some(trailers);
        queue.ended = true;
        let full = queue.full;
        let wake = queue.waker.take();
        drop(queue);
        let_unread_body_go(answer);
        drop(shared);
        if let Some(wake) = wake {
            wake.wake();
        }
        Ok(full)
    }

    /// Undelivered carrier input plus pieces still waiting for the host's sink. Call after
    /// selecting a yield so bytes copied into that yield are counted only by the host.
    pub fn retained_input(&self) -> usize {
        let shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        let queued = self
            .out
            .queued_bytes()
            .saturating_add(shared.out.queued_bytes());
        self.io
            .pending_input()
            .saturating_add(usize::try_from(queued).unwrap_or(usize::MAX))
    }

    /// Drive the connection at host time `now_ns` until nothing inside it has more to do.
    pub fn drive(&mut self, now_ns: u64) {
        self.io.set_time(now_ns);
        self.close_when_idle(now_ns);
        let io = self.io.clone();
        let timer = io.timer();
        let bounds = Bounds {
            now: now_ns,
            timer: &timer,
            total_ns: self.body_total_ns,
        };
        let conn = &mut self.conn;
        let ended = &mut self.ended;
        let ended_by = &mut self.ended_by;
        let shared = &self.shared;
        let lines = &self.lines;
        let tasks = &self.tasks;
        let _ = io.rounds(|cx| {
            tasks.run(cx);
            if let Some(c) = conn.as_mut() {
                if let Poll::Ready(r) = c.as_mut().poll(cx) {
                    if let Err(e) = r {
                        *ended_by = Some(Failure::formatted(format_args!("{e}")).0);
                    }
                    *conn = None;
                    *ended = true;
                }
            }
            carry_bodies(
                &mut shared.lock().unwrap_or_else(PoisonError::into_inner),
                lines,
                &bounds,
                cx,
            );
            Ok::<(), Failure>(())
        });
        let mut sh = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        let Shared { out, streams, .. } = &mut *sh;
        let (ended, cause) = (self.ended, self.ended_by.as_deref());
        // ONE pass over the streams: each one's end with the connection, abandonment by the far
        // side and writability settled in turn, and a finished record taken out as it is met.
        let gone = streams.extract_if(|s, a| {
            let s = *s;
            if ended && a.up && !a.asked && !a.told && !a.switched {
                a.asked = true;
                a.told = true;
                out.push_back(Piece::failure(
                    s,
                    &with_cause("the connection ended before the request was whole", cause),
                ));
            }
            if given_up(a) {
                let tell = (a.up || a.policy.is_some() || a.loan_ticket.is_some()) && !a.told;
                a.told = true;
                a.respond = None;
                a.body = None;
                a.asked = true;
                if let Some(q) = a.reply.as_ref() {
                    let mut q = q.lock().unwrap_or_else(PoisonError::into_inner);
                    q.chunks.clear();
                    q.queued = 0;
                    q.ended = true;
                }
                if !matches!(a.gate, Gate::Admitted | Gate::Refused) {
                    a.gate = Gate::Failed;
                }
                let_held_go(&mut a.held);
                if tell {
                    out.push_back(Piece::failure(
                        s,
                        &with_cause("the far side gave the stream up", cause),
                    ));
                }
            }
            if let Some(q) = &a.reply {
                let mut q = q.lock().unwrap_or_else(PoisonError::into_inner);
                if q.full && q.queued < REPLY_LOW_WATER {
                    q.full = false;
                    out.push_back(Piece::writable(s));
                }
            }
            finished(a)
        });
        for (s, mut a) in gone {
            if let (Some(loans), Some(ticket)) = (&mut self.loans, a.loan_ticket) {
                loans.cancel(ticket);
            }
            if let Some(key) = a.peer_key {
                if self
                    .policy_peer_parked
                    .get(&key)
                    .is_some_and(|(_, _, stream)| *stream == s)
                {
                    self.policy_peer_parked.remove(&key);
                }
            }
            untie_all(&mut self.ties, s, &a);
            let_held_go(&mut a.held);
        }
        self.out.append(out);
        drop(sh);
        self.bound_raw();
        self.arm_idle(now_ns);
    }

    /// Hand an unanswered upgrade request over as sent, or hand over only the leftover bytes
    /// after a completed `101` response. HTTP/2 connections never switch framing.
    pub fn detach(&mut self) -> Result<Option<&mut VecDeque<u8>>, Failure> {
        if self
            .raw
            .as_ref()
            .is_some_and(|raw| !raw.is_empty() && H2_PREFACE.starts_with(raw.as_slice()))
        {
            return Ok(None);
        }
        let switched = self
            .shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .switched
            .is_some();
        if self.leftover.is_none() && !switched {
            if let Some(mut raw) = self.raw.take() {
                #[cfg(test)]
                crate::wipe_probe::watch("detach leftover", &raw);
                if raw.starts_with(H2_PREFACE) {
                    wipe_bytes(&mut raw);
                    return Ok(None);
                }

                self.conn = None;
                self.leftover = Some(raw.into());
                self.ended = true;
            }
        }
        if self.leftover.is_none() {
            let owed = {
                let sh = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
                sh.switched
                    .and_then(|s| sh.streams.get(&s))
                    .is_some_and(|a| a.upgrade.is_some())
            };
            if !owed {
                return Ok(None);
            }
            let io = self.io.clone();
            let conn = &mut self.conn;
            let tasks = &self.tasks;
            let shared = &self.shared;
            let mut got = None;
            let _ = io.rounds(|cx| {
                tasks.run(cx);
                if let Some(c) = conn.as_mut() {
                    if c.as_mut().poll(cx).is_ready() {
                        *conn = None;
                    }
                }
                if got.is_none() {
                    let mut sh = shared.lock().unwrap_or_else(PoisonError::into_inner);
                    let switched = sh.switched;
                    if let Some(a) = switched.and_then(|s| sh.streams.get_mut(&s)) {
                        if let Some(up) = a.upgrade.as_mut() {
                            if let Poll::Ready(r) = Pin::new(up).poll(cx) {
                                a.upgrade = None;
                                got = Some(r);
                            }
                        }
                    }
                }
                Ok::<(), Failure>(())
            });
            let Some(upgraded) = got else {
                return Err(Failure("detach: the switch has not completed".into()));
            };
            let mut upgraded = upgraded
                .map_err(|e| Failure::formatted(format_args!("detach: the switch failed: {e}")))?;

            let mut rest = SecureVec::new();
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let mut buf = SecureVec::zeroed(16 * 1024);
            #[cfg(test)]
            crate::wipe_probe::watch("detach read", &buf);
            loop {
                let mut rb = hyper::rt::ReadBuf::new(&mut buf[..]);
                match hyper::rt::Read::poll_read(Pin::new(&mut upgraded), &mut cx, rb.unfilled()) {
                    Poll::Ready(Ok(())) if !rb.filled().is_empty() => {
                        rest.extend_from_slice(rb.filled());
                        #[cfg(test)]
                        crate::wipe_probe::watch("detach leftover", &rest);
                    }
                    _ => break,
                }
            }
            self.leftover = Some(rest.into_vec().into());
            self.ended = true;
        }
        Ok(self.leftover.as_mut())
    }
}

impl Owed for Accepted {
    fn wire_into(&mut self, into: &mut busbar_contract::abi::sdk::HostBuf<'_, u8>) {
        self.io.wire_into(into);
        let (first, second) = self.owed.as_slices();
        let mut n = into.stream(first);
        if n == first.len() {
            n += into.stream(second);
        }
        self.owed.drain(..n);
    }
    fn take_wire(&mut self, cap: usize) -> Vec<u8> {
        let mut wire = self.io.take_wire(cap);
        let room = cap.saturating_sub(wire.len()).min(self.owed.len());
        wire.extend(self.owed.drain(..room));
        wire
    }
    fn wire_pending(&self) -> bool {
        self.io.wire_pending() || !self.owed.is_empty()
    }
    fn pieces(&mut self) -> &mut VecDeque<Piece> {
        &mut self.out.q
    }
    fn next_deadline(&self) -> Option<u64> {
        self.io.next_deadline()
    }
    fn ended(&self) -> bool {
        self.ended
    }
}

/// One request, as hyper hands it to the service: it waits for [`Accepted::admit`] (its head goes
/// up once admitted, its body pumped up as it arrives), and the answer waits for the host's first
/// emit on its stream, or is the kernel's refusal.
fn serve(
    sh: &Mutex<Shared>,
    mut req: http::Request<Incoming>,
) -> BoxFut<Result<http::Response<Reply>, std::io::Error>> {
    let h1 = req.version() != http::Version::HTTP_2;
    let trailer_peer = req.method() != http::Method::HEAD
        && req.method() != http::Method::CONNECT
        && (!h1
            || (req.version() == http::Version::HTTP_11
                && req.headers().get_all(http::header::TE).iter().any(|value| {
                    value.to_str().is_ok_and(|line| {
                        line.split(',')
                            .any(|token| token.trim().eq_ignore_ascii_case("trailers"))
                    })
                })));
    let asks_upgrade = req.headers().contains_key(http::header::UPGRADE);
    let upgrade = asks_upgrade.then(|| hyper::upgrade::on(&mut req));
    let (parts, body) = req.into_parts();
    let bodiless = body.is_end_stream();
    let (tx, rx) = futures_channel::oneshot::channel();
    {
        let mut s = sh.lock().unwrap_or_else(PoisonError::into_inner);
        let id = s.next;
        s.next += 1;
        s.streams.insert(
            id,
            Answer {
                h1,
                head_method: parts.method == http::Method::HEAD,
                trailer_peer,
                respond: Some(tx),
                reply: None,
                upgrade,
                switched: false,
                body: Some(body),
                asked: false,
                parts: Some(parts),
                gate: Gate::Arrived,
                policy: None,
                loan_ticket: None,
                opened_on: None,
                held: Vec::new(),
                held_whole: false,
                held_over: false,
                clock: None,
                unit: UnitRef::NONE,
                parked: None,
                peer_key: None,
                head_seq: 0,
                up: false,
                told: false,
            },
        );
        s.waiting.push(id);

        if !asks_upgrade || !bodiless {
            s.no_hand_over = true;
        }
    }
    Box::pin(async move {
        rx.await.map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "the stream was given up before it was answered",
            )
        })
    })
}

/// Carry every ADMITTED request body up as far as it has arrived: data pieces, then the empty
/// piece that says the request is whole (or the failure piece of a body the far side broke off).
fn carry_bodies(sh: &mut Shared, lines: &[Line], bounds: &Bounds<'_>, cx: &mut Context<'_>) {
    let Shared { out, streams, .. } = sh;
    for (id, a) in streams.iter_mut() {
        if let Gate::Hold(n) = a.gate {
            let limit = a
                .policy
                .as_ref()
                .map_or_else(|| lines[n].body_limit, |p| p.lines[n].body_limit);
            hold_body(a, limit, bounds, cx);
            continue;
        }
        if a.gate != Gate::Admitted {
            continue;
        }
        while let Some(body) = a.body.as_mut() {
            let broke = match Pin::new(&mut *body).poll_frame(cx) {
                Poll::Pending => match bounds.polled(a, None) {
                    Some(why) => Cow::Borrowed(why),
                    None => break,
                },

                Poll::Ready(Some(Ok(f))) => {
                    let mut got = 0;
                    if let Ok(d) = f.into_data() {
                        got = d.len();
                        if !d.is_empty() {
                            out.push_back(Piece::data(*id, d));
                        }
                    }
                    match bounds.polled(a, Some(got)) {
                        Some(why) => Cow::Borrowed(why),
                        None => continue,
                    }
                }
                Poll::Ready(Some(Err(e))) => Failure::formatted(format_args!("{e}")).0,
                Poll::Ready(None) => {
                    out.push_back(Piece::end(*id));
                    a.body = None;
                    a.clock = None;
                    a.asked = true;
                    break;
                }
            };
            out.push_back(Piece::failure(*id, &broke));
            a.body = None;
            a.clock = None;
            a.asked = true;
            a.told = true;
        }
    }
}

/// Reject an over-limit frame before growing the pre-authentication body buffer.
fn hold_bounded(held: &mut Vec<u8>, bytes: &[u8], limit: u64) -> bool {
    if (held.len() as u64).saturating_add(bytes.len() as u64) > limit {
        return false;
    }
    extend_wiped(held, bytes);
    true
}

/// Hold a `HeadBody` request's body as it arrives, up to `limit` bytes (the size gate's limit;
/// over it is 413, answered before the verdict).
fn hold_body(a: &mut Answer, limit: u64, bounds: &Bounds<'_>, cx: &mut Context<'_>) {
    while let Some(body) = a.body.as_mut() {
        match Pin::new(&mut *body).poll_frame(cx) {
            Poll::Pending => {
                if bounds.polled(a, None).is_none() {
                    return;
                }
            }
            Poll::Ready(Some(Ok(f))) => {
                let mut got = 0;
                if let Ok(d) = f.into_data() {
                    got = d.len();
                    a.held_over = !hold_bounded(&mut a.held, &d, limit);
                }
                if a.held_over {
                    let_held_go(&mut a.held);
                    a.held_over = true;
                    a.body = None;
                    a.clock = None;
                    return;
                }
                if bounds.polled(a, Some(got)).is_none() {
                    continue;
                }
            }
            Poll::Ready(Some(Err(_))) => {}
            Poll::Ready(None) => {
                a.held_whole = true;
                a.body = None;
                a.clock = None;
                return;
            }
        }

        let_held_go(&mut a.held);
        a.body = None;
        a.clock = None;
        a.gate = Gate::Failed;
        a.respond = None;
        return;
    }
}

/// The request as the auth handle reads it (`HeadView`): the method, the target's path, the
/// authority (the target's own, else the `host` line, as HTTP/1.1 states it), the query, and the
/// head's field lines (names lowercased; a repeated name's lines grouped at its first position,
/// not in arrival order). Borrowed from `parts` and `fields`.
fn head_view<'a>(
    parts: &'a http::request::Parts,
    fields: &'a [(&'a str, &'a [u8])],
    scheme: u8,
) -> HeadViewArgs<'a> {
    let authority = parts.uri.authority().map_or_else(
        || {
            parts
                .headers
                .get(http::header::HOST)
                .and_then(|h| h.to_str().ok())
                .unwrap_or("")
        },
        http::uri::Authority::as_str,
    );
    HeadViewArgs {
        method: parts.method.as_str(),
        target: parts.uri.path(),
        authority,
        query: parts.uri.query(),
        fields,
        scheme,
    }
}

/// One field line as the auth handle is shown it: `(name, value)`.
type FieldLine<'a> = (&'a str, &'a [u8]);

/// An unused [`FieldLine`] place.
const NO_FIELD: FieldLine<'static> = ("", b"");

/// The most field lines hyper hands up for one request: 100 on HTTP/1.1 (its header-read limit),
/// and on HTTP/2 a 16 KiB header list at 32 octets of overhead a line (RFC 9113 6.5.2) is 512.
/// The head's view sits on the stack.
const FIELDS_MAX: usize = 512;

/// The head's field lines as `(name, value)` into `lines`: names lowercased, a repeated name's
/// lines grouped at its first position (the header map's order), not in arrival order. Answers
/// how many; `None` for a head of more lines than hyper hands up ([`FIELDS_MAX`]).
fn field_lines<'a>(
    parts: &'a http::request::Parts,
    lines: &mut [FieldLine<'a>; FIELDS_MAX],
) -> Option<usize> {
    let count = parts.headers.len();
    if count > FIELDS_MAX {
        return None;
    }
    for (line, (name, value)) in lines.iter_mut().zip(&parts.headers) {
        *line = (name.as_str(), value.as_bytes());
    }
    Some(count)
}

/// Strip from `parts` what the auth named: every field line it names (ASCII case-insensitively)
/// and every query key (case-sensitively), the target rewritten without those keys: spelled in
/// `target` (the framing's own text, its allocation kept from request to request), then copied
/// into the request's.
fn strip(
    parts: &mut http::request::Parts,
    names: &[(String, Place)],
    target: &mut String,
) -> Result<(), Failure> {
    guest::strip_fields(&mut parts.headers, names);
    if names.iter().any(|(_, p)| *p == Place::Query) {
        if let Some(q) = parts.uri.query() {
            target.clear();
            target.push_str(parts.uri.path());
            target.push('?');
            if !guest::stripped_query(q, names, target) {
                target.pop();
            }
            let mut up = parts.uri.clone().into_parts();
            up.path_and_query = Some(
                http::uri::PathAndQuery::try_from(target.as_str())
                    .map_err(|e| Failure::formatted(format_args!("strip: {e}")))?,
            );
            parts.uri = http::Uri::from_parts(up)
                .map_err(|e| Failure::formatted(format_args!("strip: {e}")))?;
        }
    }
    Ok(())
}

/// Frame the kernel's refusal on `a`'s stream, verbatim: its status, its fields in order, its
/// body at its stated size.
fn frame_refusal(a: &mut Answer, status: u32, fields: &[(String, Vec<u8>)], body: Bytes) -> bool {
    let Some(respond) = a.respond.take() else {
        return false;
    };
    let Some(status) = u16::try_from(status)
        .ok()
        .filter(|status| (200..=599).contains(status))
        .and_then(|status| http::StatusCode::from_u16(status).ok())
    else {
        return false;
    };
    let mut b = http::Response::builder().status(status);
    for (name, value) in fields {
        b = b.header(name.as_str(), value.as_slice());
    }
    let len = body.len() as u64;
    let mut reply = ReplyQ {
        ended: true,
        queued: body.len(),
        ..ReplyQ::default()
    };
    if !body.is_empty() {
        reply.chunks.push_back(body);
    }
    let q = Arc::new(Mutex::new(reply));
    let Ok(resp) = b.body(Reply(q.clone(), Some(len))) else {
        return false;
    };
    a.reply = Some(q);

    let _ = respond.send(resp);
    true
}

impl Accepted {
    /// Check the initial peer policy once, before any stream's admission. A pending peer call
    /// retains its completion identity until the opening operation resumes.
    pub fn admit_peer(&mut self, k: &mut dyn Kernel) -> Admitted {
        let mut did = Admitted::default();
        if self.ended && self.conn.is_none() {
            return did;
        }
        while self.peer_done < self.peer_auths.len() {
            if k.ticket().is_none() {
                return did;
            }

            let seq = match self.peer_parked {
                Some((t, seq)) if t == k.ticket() => seq,
                Some(_) => return did,
                None => self.next_seq(),
            };
            self.peer_parked = None;
            let auth = self.peer_auths[self.peer_done];
            match k.auth_call(
                seq,
                auth,
                UnitRef::NONE,
                POINT_PEER,
                0,
                &HeadViewArgs::default(),
                None,
            ) {
                Poll::Pending => {
                    self.peer_parked = Some((k.ticket(), seq));
                    did.parked = true;
                    return did;
                }
                Poll::Ready(Ok((FLOW_CONTINUE, ..))) => {
                    self.checked_peers.insert(auth_key(auth));
                    self.peer_done += 1;
                    did.moved = true;
                }

                Poll::Ready(result) => {
                    self.ended_by = Some(match result {
                        Err(error) => {
                            Failure::formatted(format_args!(
                                "the opening peer policy service failed: {error:?}"
                            ))
                            .0
                        }
                        Ok(_) => Cow::Borrowed("the opening peer policy was refused"),
                    });
                    self.conn = None;
                    self.ended = true;
                    did.moved = true;
                    return did;
                }
            }
        }
        did
    }

    /// Admit decoded requests, retaining each selected policy through its last body byte.
    pub fn admit(&mut self, k: &mut dyn Kernel) -> Admitted {
        let mut did = self.admit_peer(k);
        if did.parked
            || self.peer_done < self.peer_auths.len()
            || (self.ended && self.conn.is_none())
        {
            return did;
        }
        let shared = self.shared.clone();
        let mut sh = shared.lock().unwrap_or_else(PoisonError::into_inner);
        let mut waiting = std::mem::take(&mut sh.waiting);
        if let Some(at) = waiting.iter().position(|id| {
            sh.streams
                .get(id)
                .is_some_and(|a| a.loan_ticket == Some(k.ticket()))
        }) {
            waiting.swap(0, at);
        }
        let mut waiting = waiting.into_iter();
        while let Some(id) = waiting.next() {
            let Some(mut a) = sh.streams.remove(&id) else {
                continue;
            };
            let before = a.gate;
            if a.gate == Gate::Arrived && a.policy.is_none() && self.loans.is_some() {
                if a.loan_ticket.is_some_and(|ticket| ticket != k.ticket()) {
                    sh.streams.insert(id, a);
                    sh.waiting.push(id);
                    continue;
                }

                if did.parked || self.wire_pending() || !self.out.is_empty() || !sh.out.is_empty() {
                    did.more = true;
                    sh.streams.insert(id, a);
                    sh.waiting.push(id);
                    continue;
                }
                let Some(loans) = self.loans.as_mut() else {
                    unreachable!("checked above");
                };
                retie(&mut self.ties, id, &mut a.loan_ticket, Some(k.ticket()));
                match k.open_policy(loans, id) {
                    Ok(Some(loan)) => {
                        a.policy = Some(loan);
                        retie(&mut self.ties, id, &mut a.loan_ticket, None);
                        retie(&mut self.ties, id, &mut a.opened_on, Some(k.ticket()));
                    }
                    Ok(None) => {
                        self.policy_input.insert(k.ticket());
                        did.policy_requested = true;
                        sh.streams.insert(id, a);
                        sh.waiting.push(id);
                        sh.waiting.extend(waiting);
                        return did;
                    }
                    Err(_) => {
                        self.policy_input.remove(&k.ticket());
                        loans.cancel(k.ticket());
                        retie(&mut self.ties, id, &mut a.loan_ticket, None);
                        fail(&mut a, &mut did);
                        did.policy_failed = true;
                    }
                }
                if did.policy_failed {
                    sh.streams.insert(id, a);
                    sh.waiting.extend(waiting);
                    return did;
                }
            }

            self.admit_one(id, &mut a, &mut sh.out, k, &mut did);

            did.moved |= a.gate != before;
            let done = matches!(a.gate, Gate::Admitted | Gate::Refused | Gate::Failed);
            if a.gate == Gate::Admitted && before != Gate::Admitted && a.opened_on.is_some() {
                self.publishing.push_back((a.head_seq, id));
            }
            if a.gate == Gate::Refused {
                self.let_raw_go();
            }
            sh.streams.insert(id, a);
            if !done {
                sh.waiting.push(id);
            }
        }
        did
    }

    /// A completed operation no longer owns an unadmitted stream's cancellation.
    pub fn operation_done(&mut self, ticket: Ticket) {
        self.policy_input.remove(&ticket);
        if next_tied(&self.ties, ticket, 0).is_none() {
            return;
        }
        let mut sh = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        let mut from = 0;
        while let Some(id) = next_tied(&self.ties, ticket, from) {
            if let Some(a) = sh.streams.get_mut(&id) {
                if a.opened_on == Some(ticket) {
                    retie(&mut self.ties, id, &mut a.opened_on, None);
                }
            }
            let Some(next) = id.checked_add(1) else {
                break;
            };
            from = next;
        }
    }

    /// A whole head copied into READY is no longer owned by the opening operation's cancel.
    pub fn published(&mut self) {
        if self.publishing.is_empty() {
            return;
        }
        let mut sh = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        // Heads leave in the order they were queued: the oldest still queued ends the round.
        while let Some(&(seq, stream)) = self.publishing.front() {
            if self.out.holds_from(seq) || sh.out.holds_from(seq) {
                break;
            }
            self.publishing.pop_front();
            if let Some(a) = sh.streams.get_mut(&stream) {
                retie(&mut self.ties, stream, &mut a.opened_on, None);
            }
        }
    }

    /// Take request `id` as far through the guest list as it can go now.
    fn admit_one(
        &mut self,
        id: u64,
        a: &mut Answer,
        out: &mut Pieces,
        k: &mut dyn Kernel,
        did: &mut Admitted,
    ) {
        let policy = a.policy.clone();

        let default_lines = self.lines.clone();
        let lines = policy
            .as_ref()
            .map_or_else(|| &default_lines[..], |p| p.lines.as_slice());
        loop {
            let Some(parts) = a.parts.as_ref() else {
                return;
            };
            match a.gate {
                Gate::Arrived => {
                    // A `host` field that is not text names no authority (RFC 9112 3.2 refuses
                    // it): the request is left unanswered rather than shown as one with none.
                    if parts
                        .headers
                        .get_all(http::header::HOST)
                        .iter()
                        .any(|h| h.to_str().is_err())
                    {
                        return fail(a, did);
                    }
                    // An absolute-form target's userinfo is a credential riding the URL (RFC 9110
                    // 4.2.4: an error): never shown to the auth nor sent up, as the dialled side
                    // refuses it too.
                    if super::carries_userinfo(&parts.uri) {
                        return fail(a, did);
                    }
                    let mut field_buf = [NO_FIELD; FIELDS_MAX];
                    let Some(count) = field_lines(parts, &mut field_buf) else {
                        return fail(a, did);
                    };
                    let to = match guest::matched(
                        lines,
                        parts.method.as_str(),
                        parts.uri.path(),
                        &field_buf[..count],
                    ) {
                        Matched::NoRoute => {
                            return self.kernel_refuse(id, a, REFUSE_NO_ROUTE, LINE_NONE, k, did);
                        }
                        Matched::MethodMiss(n) => {
                            let line = lines[n].line;
                            return self.kernel_refuse(id, a, REFUSE_METHOD_MISS, line, k, did);
                        }
                        Matched::Line(n) => {
                            let points = lines[n].points;
                            if points & POINT_PEER != 0
                                && !self.checked_peers.contains(&auth_key(lines[n].auth))
                            {
                                Gate::Peer(n)
                            } else {
                                request_gate(points, n)
                            }
                        }
                    };
                    a.gate = to;
                }
                Gate::Peer(n) => {
                    let auth = lines[n].auth;
                    if self.checked_peers.contains(&auth_key(auth)) {
                        a.gate = request_gate(lines[n].points, n);
                        continue;
                    }
                    if k.ticket().is_none() {
                        return;
                    }
                    let pending = self.policy_peer_parked.get(&auth_key(auth)).copied();
                    let seq = match pending {
                        Some((ticket, seq, stream)) if ticket == k.ticket() && stream == id => seq,
                        Some(_) => return,
                        None => self.next_seq(),
                    };
                    retie(&mut self.ties, id, &mut a.opened_on, Some(k.ticket()));
                    repark(&mut self.ties, id, &mut a.parked, None);
                    let answer = k.auth_call(
                        seq,
                        auth,
                        UnitRef::NONE,
                        POINT_PEER,
                        id,
                        &HeadViewArgs::default(),
                        None,
                    );
                    self.policy_peer_parked.remove(&auth_key(auth));
                    match answer {
                        Poll::Pending => {
                            self.policy_peer_parked
                                .insert(auth_key(auth), (k.ticket(), seq, id));
                            a.peer_key = Some(auth_key(auth));
                            repark(&mut self.ties, id, &mut a.parked, Some((k.ticket(), seq)));
                            did.parked = true;
                            return;
                        }
                        Poll::Ready(Ok((FLOW_CONTINUE, ..))) => {
                            self.checked_peers.insert(auth_key(auth));
                            a.gate = request_gate(lines[n].points, n);
                        }
                        Poll::Ready(Ok(_)) => {
                            return self.kernel_refuse(
                                id,
                                a,
                                REFUSE_STOPPED,
                                lines[n].line,
                                k,
                                did,
                            );
                        }
                        Poll::Ready(Err(_)) => return fail(a, did),
                    }
                }
                Gate::Hold(n) => {
                    if a.held_over {
                        let line = lines[n].line;
                        return self.kernel_refuse(id, a, REFUSE_OVER_GATE, line, k, did);
                    }
                    if !a.held_whole {
                        return;
                    }
                    a.gate = Gate::Auth(n, AuthPoint::HeadBody);
                }
                Gate::Auth(n, point) => {
                    if k.ticket().is_none() {
                        return;
                    }
                    let l = &lines[n];
                    let (auth, line) = (l.auth, l.line);

                    let seq = match a.parked {
                        Some((t, seq)) if t == k.ticket() => seq,
                        Some(_) => return,
                        None => self.next_seq(),
                    };
                    repark(&mut self.ties, id, &mut a.parked, None);
                    if a.policy.is_some() {
                        retie(&mut self.ties, id, &mut a.opened_on, Some(k.ticket()));
                    }
                    let mut field_buf = [NO_FIELD; FIELDS_MAX];
                    let Some(count) = field_lines(parts, &mut field_buf) else {
                        return fail(a, did);
                    };
                    let view = head_view(parts, &field_buf[..count], self.scheme);
                    let body = (point == AuthPoint::HeadBody).then_some(a.held.as_slice());
                    let answered = k.auth_call(seq, auth, a.unit, point.bit(), id, &view, body);
                    match answered {
                        Poll::Pending => {
                            repark(&mut self.ties, id, &mut a.parked, Some((k.ticket(), seq)));
                            did.parked = true;
                            return;
                        }
                        Poll::Ready(Ok((flow, unit, names))) => {
                            a.unit = unit;
                            let stripped = a
                                .parts
                                .as_mut()
                                .map_or(Ok(()), |p| strip(p, &names, &mut self.strip_target));
                            if stripped.is_err() {
                                return fail(a, did);
                            }
                            if flow != FLOW_CONTINUE {
                                return self.kernel_refuse(id, a, REFUSE_STOPPED, line, k, did);
                            }
                            // A chain can aggregate distinct HEAD and HEAD_BODY providers.
                            // The host only runs providers registered for the point called.
                            a.gate = if point == AuthPoint::Head && l.points & POINT_HEAD_BODY != 0
                            {
                                Gate::Hold(n)
                            } else {
                                Gate::HandIn(n)
                            };
                        }
                        Poll::Ready(Err(_)) => return fail(a, did),
                    }
                }
                Gate::HandIn(n) => {
                    let (auth, line) = (lines[n].auth, lines[n].line);
                    let seq = self.next_seq();
                    let mut field_buf = [NO_FIELD; FIELDS_MAX];
                    let Some(count) = field_lines(parts, &mut field_buf) else {
                        return fail(a, did);
                    };
                    let view = head_view(parts, &field_buf[..count], self.scheme);
                    let handed = k.hand_in(seq, auth, a.unit, line, id, &view);
                    match handed {
                        Ok((flow, unit)) => {
                            a.unit = unit;
                            if flow != FLOW_CONTINUE {
                                return self.kernel_refuse(
                                    id,
                                    a,
                                    REFUSE_CHECK_FAILED,
                                    line,
                                    k,
                                    did,
                                );
                            }
                            go_up(id, a, out);
                            did.moved = true;
                        }
                        Err(_) => return fail(a, did),
                    }
                }
                Gate::Admitted | Gate::Refused | Gate::Failed => return,
            }
        }
    }

    /// Ask the kernel for request `id`'s refusal (`cause`, `line`) and frame it verbatim; nothing
    /// goes up.
    fn kernel_refuse(
        &mut self,
        id: u64,
        a: &mut Answer,
        cause: u32,
        line: u32,
        k: &mut dyn Kernel,
        did: &mut Admitted,
    ) {
        let seq = self.next_seq();
        let_held_go(&mut a.held);

        let unit = if line == LINE_NONE {
            UnitRef::NONE
        } else {
            a.unit
        };

        let mut field_buf = [NO_FIELD; FIELDS_MAX];
        let view = match a.parts.as_ref() {
            None => HeadViewArgs::default(),
            Some(p) => {
                let Some(count) = field_lines(p, &mut field_buf) else {
                    return fail(a, did);
                };
                head_view(p, &field_buf[..count], self.scheme)
            }
        };
        let answered = k.refuse(seq, unit, cause, line, id, &view);
        let framed =
            answered.is_ok_and(|r| frame_refusal(a, r.status, &r.fields, Bytes::from(r.body)));
        if !framed {
            return fail(a, did);
        }
        a.gate = Gate::Refused;
        a.parts = None;
        a.body = None;
        did.moved = true;
    }
}

/// THE REQUEST BODY AN ANSWER ENDED BEFORE: once the host's answer on `a`'s stream is whole and
/// its request body has not all arrived (the over-cap case: the host answers `413` while the body
/// is still coming), the body is let go unread, as 1.5.5's server let it go (axum's body limit
/// answered, and the handler dropped the request).
fn let_unread_body_go(a: &mut Answer) {
    if a.asked {
        return;
    }
    if a.body.take().is_some() {
        a.asked = true;
        a.told = true;
    }
}

/// `protocol`'s 1-based position in the door's accepting offer (`super::ACCEPT_OFFER`, the
/// handshake's ProtocolNameList encoding), `0` when the offer names none such.
fn offer_position(protocol: &[u8]) -> u32 {
    let offer = super::ACCEPT_OFFER;
    let (mut at, mut position) = (0usize, 0u32);
    while at < offer.len() {
        let n = usize::from(offer[at]);
        let Some(name) = offer.get(at + 1..at + 1 + n) else {
            return 0;
        };
        position += 1;
        if !protocol.is_empty() && name == protocol {
            return position;
        }
        at += 1 + n;
    }
    0
}

/// The status a final answer head can carry: 200 to 599, or 101 on a request that asked to
/// upgrade. hyper's HTTP/1 server will not send any other informational status as the final
/// response (it rewrites it to a 500 and errors the connection), so none is accepted here.
fn final_status(status: u32, upgrade_asked: bool) -> Option<http::StatusCode> {
    let code = u16::try_from(status).ok()?;
    let ok = (200..=599).contains(&code) || (code == SWITCHING_PROTOCOLS && upgrade_asked);
    ok.then(|| http::StatusCode::from_u16(code).ok()).flatten()
}

/// An auth handle as a set key: its id and its mac, the two words that name it.
const fn auth_key(auth: AuthRef) -> (u64, u64) {
    (auth.id, auth.mac)
}

/// Let a held body go: zeroised, and its allocation freed, not kept for a record that may outlive
/// it.
fn let_held_go(held: &mut Vec<u8>) {
    wipe_bytes(held);
    *held = Vec::new();
}

/// Whether request `a` is over on both sides and its record can go (retention bounds only settled
/// handles): its request side is done (refused, failed, or admitted and whole) and its answer is
/// done (no head owed, and any body hyper still had to take taken).
fn finished(a: &Answer) -> bool {
    let request_done = match a.gate {
        Gate::Refused | Gate::Failed => true,
        Gate::Admitted => a.body.is_none(),
        _ => false,
    };
    let answer_done = a.respond.is_none()
        && a.reply.as_ref().is_none_or(|q| {
            let q = q.lock().unwrap_or_else(PoisonError::into_inner);
            q.ended && q.chunks.is_empty()
        });
    request_done && answer_done && !a.switched
}

/// Whether the far side gave request `a`'s stream up while something was still owed on it: the
/// answer's head was never taken (hyper dropped the service's receiver), or hyper let the
/// answer's body go before it was whole.
fn given_up(a: &Answer) -> bool {
    let before_head = a
        .respond
        .as_ref()
        .is_some_and(futures_channel::oneshot::Sender::is_canceled);
    let mid_answer = a.reply.as_ref().is_some_and(|q| {
        let q = q.lock().unwrap_or_else(PoisonError::into_inner);
        q.gone && !q.broken && !(q.ended && q.chunks.is_empty()) && !wire_body_complete(&q)
    });
    !a.switched && (before_head || mid_answer)
}

/// A stream's failure `words`, followed by why hyper ended the connection, where it ended in an
/// error.
fn with_cause(words: &'static str, cause: Option<&str>) -> Cow<'static, str> {
    match cause {
        Some(cause) => Failure::formatted(format_args!("{words}: {cause}")).0,
        None => Cow::Borrowed(words),
    }
}

/// Leave request `a` unanswered: its answer's sender dropped, hyper ends the stream (HTTP/2) or
/// the connection (HTTP/1.1) with no bytes of this transport's own.
fn fail(a: &mut Answer, did: &mut Admitted) {
    a.respond = None;
    a.parts = None;
    a.body = None;
    let_held_go(&mut a.held);
    a.gate = Gate::Failed;
    did.moved = true;
}

/// Request `id` is admitted: its stripped head goes up, then any body held for its auth (whole),
/// and the rest of its body follows as it arrives.
fn go_up(id: u64, a: &mut Answer, out: &mut Pieces) {
    let Some(parts) = a.parts.take() else {
        return;
    };
    a.head_seq = out.push_back(head_piece(id, &parts));
    if !a.held.is_empty() {
        let body = std::mem::take(&mut a.held);
        #[cfg(test)]
        crate::wipe_probe::watch("admitted body", &body);
        out.push_back(Piece::data(
            id,
            super::engine::held_bytes(SecureVec::from(body)),
        ));
        let_held_go(&mut a.held);
    }
    if a.held_whole {
        out.push_back(Piece::end(id));
        a.asked = true;
    }
    a.up = true;
    a.gate = Gate::Admitted;
}

/// The accepted request keeps every decoded field left after the auth's declared stripping.
/// `unit.hand_in` accepted this exact head, and the host claims that same request before serving
/// it. Its field block, target and authority share ONE wiped buffer.
fn head_piece(stream: u64, parts: &http::request::Parts) -> Piece {
    let authority = head_view(
        parts,
        &[],
        busbar_contract::abi::host::service::SCHEME_UNDECLARED,
    )
    .authority;
    let mut block = SecureVec::new();
    for (name, value) in &parts.headers {
        block.extend_from_slice(name.as_str().as_bytes());
        block.extend_from_slice(fields::SEPARATOR);
        block.extend_from_slice(value.as_bytes());
        block.extend_from_slice(fields::LINE_END);
    }
    let fields_end = block.len();
    match parts.uri.path_and_query() {
        Some(p) => block.extend_from_slice(p.as_str().as_bytes()),
        None => {
            let _ = write!(Wiped(&mut block), "{}", parts.uri);
        }
    }
    let target_end = block.len();
    block.extend_from_slice(authority.as_bytes());
    let held = super::engine::held_bytes(block);
    Piece {
        head: Some(HeadWords {
            method: Bytes::copy_from_slice(parts.method.as_str().as_bytes()),
            target: held.slice(fields_end..target_end),
            authority: held.slice(target_end..),
            reason: Bytes::new(),
        }),
        ..Piece::fields(stream, held.slice(..fields_end))
    }
}

/// Text written onto the end of a wiping buffer ([`SecureVec`]).
struct Wiped<'a>(&'a mut SecureVec);

impl std::fmt::Write for Wiped<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// Hyper may finish a declared-length body before the host sends its empty logical End.
fn wire_body_complete(q: &ReplyQ) -> bool {
    (q.bodyless || q.declared == Some(q.delivered)) && q.chunks.is_empty() && q.trailers.is_none()
}

#[cfg(test)]
#[path = "tests/accept_tests.rs"]
mod tests;
