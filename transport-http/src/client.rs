// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ROLE_CLIENT: hyper's client (HTTP/1.1 or HTTP/2, as the dial's ALPN or the settings say) over a conn the
//! engine dialled, through `MemIo`. `emit(0, HEAD)` opens an exchange and answers STREAM_OPENED; the response
//! is STREAM_HEAD, STREAM_BODY*, STREAM_TRAILERS?, STREAM_END. The head arrives complete and signed: it is
//! written as handed, and the one line this side derives is `content-length` from H_BODY_LEN on HTTP/1.1.
//!
//! THE SESSION, AS THE ENGINE SEES IT (transport 2.0):
//!
//! ```text
//!  begin                 -> SESSION (S_MULTIPLEX and the two windows on HTTP/2), WIRE_PART(0, control)* (the
//!                           h2 preface and SETTINGS), WAKE_AT?
//!  emit(0, HEAD[|BODY][|TRAILERS][|END])
//!                        -> STREAM_BUSY and nothing else (HTTP/1.1 with an exchange in flight; a conn that
//!                           is over): no stream opened, nothing written, nothing of the head kept; or
//!                           STREAM_OPENED(s), then the request: WIRE_PART(s, control)* its head, one
//!                           WIRE_SEALED(s, slot, ..) per sealed header or query value in its place,
//!                           WIRE_PART(s, payload)* its body, WIRE_END(s, END_FLUSH) once END is in
//!  emit(s, BODY | TRAILERS | END) -> the same parts for an open stream; STREAM_FULL?
//!  emit(s, RESET | REFUSE) -> WIRE_PART* (an h2 RST_STREAM), WIRE_END(s, END_FAILED)
//!  emit(s, CONSUMED)     -> WIRE_PART(0, control)* (an h2 WINDOW_UPDATE), HTTP/2 only
//!  ingest(bytes)         -> STREAM_HEAD, STREAM_BODY*, STREAM_TRAILERS?, STREAM_END | STREAM_RESET (with
//!                           RESET_NOT_PROCESSED when the far end refused the stream or closed below it),
//!                           NO_NEW_STREAMS (GOAWAY; `connection: close`), WIRE_PART*, WAKE_AT?, CLOSE?
//!  emit(0, CLOSE)        -> WIRE_PART(0, control)* (an h2 GOAWAY), WIRE_END(END_FAILED) per open stream, CLOSE
//! ```
//!
//! A sealed value never enters this image: the engine states its name and length, the head handed to hyper
//! carries a filler of that length marked sensitive, and our hyper and h2 forks write no byte of a sensitive
//! value on a labelled connection: they mark its place, which leaves as WIRE_SEALED.

use std::future::Future;
use std::pin::{pin, Pin};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use busbar_plugin_sdk::fail::{failed::F_LIMIT, refused, Fail};
use busbar_plugin_sdk::memio::records::{piece, SessionRec, RESET_NOT_PROCESSED};
use busbar_plugin_sdk::memio::{MemIo, MemTimer};
use busbar_plugin_sdk::typed::transport::{close, piece::END_STREAM};
use bytes::Bytes;
use http::uri::{Authority, Parts, PathAndQuery, Scheme};
use http::{HeaderValue, Method, Request, Uri};
use hyper::body::Body as _;
use hyper::client::conn::{http1, http2};
use hyper::rt::Timer as _;
use hyper::serialization::{SealedSpan, SealedTarget};

use crate::dial::{Dial, Pieces};
use crate::hub::{
    finish, Call, Event, Hub, Live, OutBody, OutQueue, Sender, Sink, H2_SESSION, RESET_PROTOCOL,
    RESET_REFUSED, RESET_TIMEOUT,
};
use crate::server::{drain_credit, pump};
use crate::settings::Settings;
use crate::Put;
use crate::{invalid, target, wire};

/// HTTP/2 keep-alive ping interval and how long a ping may go unanswered.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// One dialled connection.
pub struct ClientSession {
    mio: MemIo,
    hub: Arc<Hub>,
    h2: bool,
    tls: bool,
    settings: Settings,
    /// hyper's client connection is up: HTTP/2 from `begin`; HTTP/1.1 once a request the fast path does
    /// not take needs it, and from then on for the conn's life.
    hyper: bool,
    /// The HTTP/1.1 keep-alive fast path (SR6): it serves the conn while no hyper connection is up.
    dial: Dial,
    /// HTTP/2 send credit and GOAWAY, observed as frames arrive.
    frames: crate::hub::Frames,
}

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// During handshake hyper spawns the h2 connection driver and returns
/// its request dispatcher. Keep those two together. All subsequent tasks
/// (body pipes and response futures) use the ordinary stream executor.
#[derive(Clone)]
struct DialExec {
    handshake: Weak<Mutex<Option<Task>>>,
    streams: crate::hub::H2Exec,
}

impl<F: Future<Output = ()> + Send + 'static> hyper::rt::Executor<F> for DialExec {
    fn execute(&self, task: F) {
        if let Some(slot) = self.handshake.upgrade() {
            *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::pin(task));
        } else {
            hyper::rt::Executor::execute(&self.streams, task);
        }
    }
}

struct H2Connection {
    dispatch: Option<Task>,
    driver: Option<Task>,
}

impl H2Connection {
    fn poll(&mut self, cx: &mut Context<'_>, hub: &Hub) -> Poll<()> {
        if let Some(dispatch) = &mut self.dispatch {
            if dispatch.as_mut().poll(cx).is_ready() {
                self.dispatch = None;
                handshaken(hub, None);
            }
        }
        if let Some(driver) = &mut self.driver {
            if driver.as_mut().poll(cx).is_ready() {
                // Dropping the driver signals EOF to the dispatcher.
                self.driver = None;
            }
        }
        if self.dispatch.is_none() && self.driver.is_none() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

#[derive(Clone)]
pub(crate) struct H2Sender {
    sender: http2::SendRequest<OutBody>,
    connection: Weak<Mutex<H2Connection>>,
    waker: Waker,
}

impl H2Sender {
    pub(crate) fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    /// Never yield to the engine between assigning a wire ID and writing
    /// HEADERS. A SETTINGS reduction in that gap can park the request in
    /// h2's pending-open queue, where even RESET preserves its HEADERS.
    /// Also flush sendable DATA at the end of a full run. MemIo writes
    /// synchronously. Use the connection's own waker so that later IO
    /// still wakes it after the exchange has gone away.
    pub(crate) fn dispatch(&self, hub: &Hub) {
        if let Some(connection) = self.connection.upgrade() {
            let mut conn = connection.lock().unwrap_or_else(PoisonError::into_inner);
            if conn
                .poll(&mut Context::from_waker(&self.waker), hub)
                .is_ready()
            {
                self.waker.wake_by_ref();
            }
        }
    }
}

/// Spawns hyper's HTTP/1.1 client connection for the conn: its handshake hands the sender to the hub.
fn spawn_h1(mio: &mut MemIo, hub: &Arc<Hub>) {
    let io = mio.io();
    let sink = Arc::new(Sink { hub: hub.clone() });
    let task_hub = hub.clone();
    #[cfg(test)]
    crate::hub::cost::spawned();
    mio.spawn(async move {
        let mut b = http1::Builder::new();
        b.labels(sink);
        if let Ok((sender, conn)) = b.handshake::<_, OutBody>(io).await {
            handshaken(&task_hub, Some(Sender::H1(sender)));
            let _ = conn.await;
        }
        handshaken(&task_hub, None);
    });
}

/// The handshake is over: `sender` (or, with none, the news that the conn ended or never came up) reaches the
/// exchanges waiting for it.
fn handshaken(hub: &Hub, sender: Option<Sender>) {
    let waiters = {
        let mut st = hub.lock();
        st.over |= sender.is_none();
        if st.over {
            st.wake_open();
        }
        st.sender = sender;
        std::mem::take(&mut st.waiters)
    };
    for w in waiters {
        w.wake();
    }
}

/// The conn's sender once its handshake is done (HTTP/1.1's is taken, one exchange at a time; HTTP/2's is
/// cloned), or `None` once the conn is over.
async fn sender(hub: &Hub) -> Option<Sender> {
    std::future::poll_fn(|cx| {
        let mut st = hub.lock();
        if st.over {
            return Poll::Ready(None);
        }
        match st.sender.take() {
            Some(Sender::H2(s)) => {
                st.sender = Some(Sender::H2(s.clone()));
                Poll::Ready(Some(Sender::H2(s)))
            }
            Some(h1) => Poll::Ready(Some(h1)),
            None => {
                st.waiters.push(cx.waker().clone());
                Poll::Pending
            }
        }
    })
    .await
}

/// `fut`, unless the engine cancels the stream or `sleep` ends first (then `None`).
async fn within<T>(
    hub: &Hub,
    id: u64,
    sleep: &mut std::pin::Pin<Box<dyn hyper::rt::Sleep>>,
    fut: impl Future<Output = T>,
) -> Option<T> {
    let mut fut = pin!(fut);
    std::future::poll_fn(|cx| {
        if !hub.exchange_alive(id, cx.waker()) {
            return Poll::Ready(None);
        }
        if let Poll::Ready(v) = fut.as_mut().poll(cx) {
            return Poll::Ready(Some(v));
        }
        if sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Poll::Pending
    })
    .await
}

/// How an exchange failed on the wire: the reset code, and RESET_NOT_PROCESSED when it is certain the far
/// end did not act on the stream (HTTP/2 REFUSED_STREAM; a GOAWAY that closed below the stream; a request
/// that was never written),
/// which lets the engine send the request again on another connection.
fn failure(err: &hyper::Error) -> (u32, u32) {
    // The request was never handed to the wire (the conn went before it was written): nothing acted on it.
    if err.is_canceled() {
        return (RESET_PROTOCOL, RESET_NOT_PROCESSED);
    }
    let h2 = std::error::Error::source(err).and_then(|s| s.downcast_ref::<h2::Error>());
    match h2 {
        Some(e) if e.reason() == Some(h2::Reason::REFUSED_STREAM) => {
            (RESET_REFUSED, RESET_NOT_PROCESSED)
        }
        Some(e) if e.is_go_away() && e.is_remote() => (
            e.reason().map_or(RESET_PROTOCOL, u32::from),
            RESET_NOT_PROCESSED,
        ),
        Some(e) => (e.reason().map_or(RESET_PROTOCOL, u32::from), 0),
        None => (RESET_PROTOCOL, 0),
    }
}

/// One exchange, from the request to the response body's end. `Err` = it failed on the wire.
///
/// `head_limit`: the request's body is open (the engine ends it later), so the instance's ceiling bounds the
/// response head only; the body and the answer's body are the engine's to bound.
async fn run(
    hub: &Hub,
    id: u64,
    req: Request<OutBody>,
    credit: bool,
    head_limit: Option<&mut std::pin::Pin<Box<dyn hyper::rt::Sleep>>>,
) -> Result<Option<(hyper::body::Incoming, u64)>, (u32, u32)> {
    // A request that never reached hyper's writer (the conn was over, or went before it was ready) was
    // not acted on by anyone; an answer whose head cannot be read was.
    let never = (RESET_PROTOCOL, RESET_NOT_PROCESSED);
    let unsent = (RESET_PROTOCOL, 0);
    let mut keep = H1Sender { hub, sender: None };
    let resp = match sender(hub).await.ok_or(never)? {
        Sender::H2(mut sender) => {
            // Handed to hyper in this order: the label sink is told the wire stream of each, in order.
            hub.lock().next_request(id);
            let sent = sender.sender.send_request(req);
            sender.dispatch(hub);
            match head_limit {
                Some(sleep) => within(hub, id, sleep, sent)
                    .await
                    .ok_or((RESET_TIMEOUT, 0))?,
                None => sent.await,
            }
        }
        Sender::H1(sender) => {
            let sender = keep.sender.insert(sender);
            sender.ready().await.map_err(|_| never)?;
            // The next message hyper encodes on this conn is this request.
            hub.lock().next_message(id);
            sender.send_request(req).await
        }
    };
    let (parts, body) = resp
        .map_err(|e| {
            // A far end that said GOAWAY takes no new stream on this conn: said once, with the next events,
            // so the engine opens its next request elsewhere instead of finding out one reset at a time.
            let h2 = std::error::Error::source(&e).and_then(|s| s.downcast_ref::<h2::Error>());
            if h2.is_some_and(|h2| h2.is_go_away() && h2.is_remote()) {
                hub.lock().no_new = true;
            }
            failure(&e)
        })?
        .into_parts();
    let end = body.is_end_stream();
    let head = wire::response_head(&parts).map_err(|_| unsent)?;
    // Two walks of the head: hyper parsed its bytes into parts, and the parts are written as records.
    #[cfg(test)]
    crate::hub::cost::walked_in(2);
    // An HTTP/1.1 answer that says `connection: close` is the far end taking no further request.
    let closing = keep.sender.is_some()
        && parts
            .headers
            .get_all(http::header::CONNECTION)
            .iter()
            .any(|v| crate::h1::has_token(v.as_bytes(), "close"));
    if closing {
        hub.lock().no_new = true;
    }
    hub.tell(Event::Head {
        stream: id,
        end,
        head,
    });
    let pending_credit = if !end {
        pump(hub, id, body, credit).await
    } else {
        None
    };
    match keep.sender.take() {
        Some(sender) if !sender.is_closed() => handshaken(hub, Some(Sender::H1(sender))),
        Some(_) => hub.lock().no_new = true,
        None => {}
    }
    Ok(pending_credit)
}

/// Taking the HTTP/1 sender reserves this connection. If canceled or failed before it can be returned,
/// retire the connection so a later request cannot wait forever for a sender that was dropped.
struct H1Sender<'a> {
    hub: &'a Hub,
    sender: Option<http1::SendRequest<OutBody>>,
}

impl Drop for H1Sender<'_> {
    fn drop(&mut self) {
        if self.sender.is_some() {
            self.hub.lock().no_new = true;
        }
    }
}

/// An exchange under the instance's request ceiling.
async fn exchange(
    live: Live,
    req: Request<OutBody>,
    timer: MemTimer,
    limit: Duration,
    h2: bool,
    open: bool,
) {
    let (hub, id) = (&*live.hub, live.id);
    let mut sleep = timer.sleep(limit);
    if h2 {
        // The head deadline includes time queued for a peer stream slot.
        // Check it before admission even if SETTINGS arrived on the same tick.
        let admitted = std::future::poll_fn(|cx| {
            if sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(RESET_TIMEOUT));
            }
            hub.lock().admit(id, cx.waker())
        })
        .await;
        if let Err(code) = admitted {
            hub.lock().exchanged(id, Some((code, RESET_NOT_PROCESSED)));
            return;
        }
    }
    let done = if open {
        Some(run(hub, id, req, h2, Some(&mut sleep)).await)
    } else {
        within(hub, id, &mut sleep, run(hub, id, req, h2, None)).await
    };
    let (reset, pending_credit) = match done {
        Some(Ok(pending)) => (None, pending),
        Some(Err(how)) => (Some(how), None),
        None => (Some((RESET_TIMEOUT, 0)), None),
    };
    hub.lock().exchanged(id, reset);
    if let Some((body, owed)) = pending_credit {
        drain_credit(hub, id, body, owed).await;
    }
}

impl ClientSession {
    /// `begin` for a conn the engine dialled. The answer is the SESSION record and the handshake's preface
    /// (an h2 SETTINGS frame) as parts on stream 0. `alpn` is what the dial's TLS negotiated (empty on a
    /// cleartext dial).
    ///
    /// An HTTP/1.1 dial makes no hyper connection here: the fast path serves it until a request needs
    /// one ([`ClientSession::make_hyper`]).
    pub(crate) fn begin(
        alpn: &str,
        tls: bool,
        settings: Settings,
        now: u64,
        out: &mut impl Put,
    ) -> Result<ClientSession, Fail> {
        Self::begin_with(alpn, tls, settings, now, out, false)
    }

    fn begin_with(
        alpn: &str,
        tls: bool,
        settings: Settings,
        now: u64,
        out: &mut impl Put,
        hyper_only: bool,
    ) -> Result<ClientSession, Fail> {
        let h2 = match alpn {
            "h2" => true,
            "http/1.1" => false,
            "" => settings.prior_knowledge && !settings.http1_only,
            _ => {
                return Err(invalid(
                    "the dial negotiated an ALPN protocol this transport does not speak",
                ))
            }
        };
        let mut mio = MemIo::new();
        let hub = Hub::new(mio.executor(), mio.labels());
        hub.lock().h2 = h2;
        let dial = Dial::new(mio.io(), mio.labels());
        if h2 {
            let io = crate::hub::DialIo::new(mio.io(), hub.clone());
            let timer = mio.timer();
            let driver = Arc::new(Mutex::new(None));
            let exec = DialExec {
                handshake: Arc::downgrade(&driver),
                streams: crate::hub::H2Exec(hub.clone()),
            };
            let sink = Arc::new(Sink { hub: hub.clone() });
            let task_hub = hub.clone();
            // hyper labels an HTTP/2 request by its wire stream, which is not the number the engine knows.
            hub.translates();
            #[cfg(test)]
            crate::hub::cost::spawned();
            mio.spawn(async move {
                let mut b = http2::Builder::new(exec);
                // `adaptive_window(false)` first: `adaptive_window(true)` after the sizes would reset both.
                b.timer(timer)
                    .initial_max_send_streams(crate::hub::INITIAL_STREAMS)
                    .labels(sink)
                    .adaptive_window(false)
                    .initial_stream_window_size(H2_SESSION.stream_window)
                    .initial_connection_window_size(H2_SESSION.conn_window)
                    .keep_alive_interval(KEEP_ALIVE_INTERVAL)
                    .keep_alive_timeout(KEEP_ALIVE_TIMEOUT);
                if let Ok((sender, conn)) = b.handshake::<_, OutBody>(io).await {
                    let io = driver.lock().unwrap_or_else(PoisonError::into_inner).take();
                    drop(driver);
                    let connection = Arc::new(Mutex::new(H2Connection {
                        dispatch: Some(Box::pin(async move {
                            let _ = conn.await;
                        })),
                        driver: io,
                    }));
                    let mut sender = Some(sender);
                    std::future::poll_fn(|cx| {
                        if let Some(sender) = sender.take() {
                            let sender = H2Sender {
                                sender,
                                connection: Arc::downgrade(&connection),
                                waker: cx.waker().clone(),
                            };
                            handshaken(&task_hub, Some(Sender::H2(sender)));
                        }
                        connection
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .poll(cx, &task_hub)
                    })
                    .await;
                } else {
                    handshaken(&task_hub, None);
                }
            });
        } else if hyper_only {
            spawn_h1(&mut mio, &hub);
        }
        let session = if h2 {
            H2_SESSION
        } else {
            SessionRec::default()
        };
        finish(&mut mio, &hub, out, now, Call::Begin(session))?;
        Ok(ClientSession {
            mio,
            hub,
            h2,
            tls,
            settings,
            hyper: h2 || hyper_only,
            dial,
            frames: crate::hub::Frames::default(),
        })
    }

    /// hyper's HTTP/1.1 client connection takes the conn from the fast path, as `begin` made it before the
    /// fast path: numbered after the fast path's streams, with what the fast path still owes the engine
    /// handed to the hub. It serves the conn from here on.
    fn make_hyper(&mut self) {
        self.hyper = true;
        let (events, ends, wires) = self.dial.hand_over();
        self.hub.lock().adopt_dial(
            self.dial.highest,
            self.dial.no_new,
            self.dial.notice,
            events,
            ends,
            wires,
        );
        spawn_h1(&mut self.mio, &self.hub);
    }

    /// Test knob: a dial served by hyper alone, as every dial was before the fast path (the SR6 goldens).
    #[cfg(test)]
    pub(crate) fn begin_hyper_only(
        alpn: &str,
        tls: bool,
        settings: Settings,
        now: u64,
        out: &mut impl Put,
    ) -> Result<ClientSession, Fail> {
        Self::begin_with(alpn, tls, settings, now, out, true)
    }

    /// Bytes from the conn (empty = EOF). Row 18: TAKEN is stated by the trait method (lib.rs), not here.
    pub(crate) fn ingest(
        &mut self,
        now: u64,
        bytes: &[u8],
        out: &mut impl Put,
    ) -> Result<(), Fail> {
        if !self.hyper {
            return self.dial.ingest(now, bytes, &mut self.mio, out);
        }
        self.mio.feed(bytes);
        if self.h2 {
            let _ = self.frames.feed(bytes, &mut self.hub.lock(), true);
        }
        finish(&mut self.mio, &self.hub, out, now, Call::Ingest)
    }

    /// The conn's own timer.
    pub(crate) fn timer(&mut self, now: u64, out: &mut impl Put) -> Result<(), Fail> {
        if !self.hyper {
            return self.dial.timer(now, &mut self.mio, out);
        }
        finish(&mut self.mio, &self.hub, out, now, Call::Ingest)
    }

    /// The engine's pieces (see `ServerSession::emit` for the set's grammar). HEAD comes on stream 0 and
    /// opens an exchange; the other pieces of the same set are for the stream it opened.
    pub(crate) fn emit(
        &mut self,
        now: u64,
        stream: u64,
        pieces: u32,
        (arg, credit): (u32, u64),
        blobs: &[&[u8]],
        out: &mut impl Put,
    ) -> Result<(), Fail> {
        if pieces == 0 {
            return Err(invalid("an emit names no piece"));
        }
        if !self.hyper {
            let settings = self.settings;
            let set = Pieces {
                stream,
                pieces,
                arg,
                blobs,
            };
            if self.dial.emit(now, set, &settings, &mut self.mio, out)? {
                return Ok(());
            }
            // A request the fast path does not take: hyper's client takes the set, and the conn.
            self.make_hyper();
        }
        if pieces & piece::TOGETHER != 0 {
            if pieces & !piece::TOGETHER != 0 {
                return Err(invalid("RESET, REFUSE, CONSUMED and CLOSE each come alone"));
            }
            let mut blobs = blobs.iter().copied();
            let mut next = || {
                blobs
                    .next()
                    .ok_or_else(|| invalid("a piece that carries bytes has no entry"))
            };
            if pieces & piece::HEAD != 0 {
                if stream != 0 {
                    return Err(invalid(
                        "a request head opens a stream: it comes on stream 0",
                    ));
                }
                // A busy dial declines the whole set without inspecting the request or its trailers.
                let st = self.hub.lock();
                if st.over || st.no_new || (!self.h2 && st.active > 0) {
                    out.busy()?;
                    return Ok(());
                }
            }
            let head = (pieces & piece::HEAD != 0).then(&mut next).transpose()?;
            // Resolve every remaining blob and validate trailers before opening or queuing bytes.
            let body = (pieces & piece::BODY != 0).then(&mut next).transpose()?;
            if head.is_some() && body.is_some_and(|b| b.len() as u64 > self.settings.body_max) {
                return Err(Fail::failed_because(
                    F_LIMIT,
                    "the request body is over limits.request_body_max_bytes",
                ));
            }
            let trailers = (pieces & piece::TRAILERS != 0)
                .then(|| wire::read_pairs(next()?))
                .transpose()?;
            let mut stream = stream;
            // A head that travels with END and nothing between, or alone under END_STREAM, is the whole
            // request: the engine stating the end with the head (its END piece said the older way).
            let whole = pieces == (piece::HEAD | piece::END)
                || (pieces == piece::HEAD && arg & END_STREAM != 0);
            if let Some(head) = head {
                let ended = pieces & piece::END != 0;
                stream = self.open(whole, ended, head)?;
                out.opened(stream)?;
            }
            if let Some(body) = body {
                if self.hub.queue(stream, body, self.settings.body_max)? {
                    out.full(stream)?;
                }
            }
            if let Some(trailers) = trailers {
                self.hub.trailers(stream, trailers)?;
            }
            if pieces & piece::END != 0 || whole {
                self.hub.end(stream)?;
            }
            return finish(&mut self.mio, &self.hub, out, now, Call::Emit);
        }
        match pieces {
            // Dropping the sender ends the conn when its streams do: an h2 conn says GOAWAY, an HTTP/1.1
            // conn has nothing to say.
            piece::CLOSE => {
                // close::REVOKED: nothing in flight may finish; any other reason lets the exchanges end.
                if arg == close::REVOKED {
                    self.hub.abort_all();
                }
                self.hub.lock().sender = None;
                return finish(&mut self.mio, &self.hub, out, now, Call::Goodbye);
            }
            piece::RESET => self.hub.reset(stream, arg)?,
            // A dial has no response to write for a refusal. End the request body instead.
            piece::REFUSE => self.hub.abort_refused(stream, arg)?,
            piece::CONSUMED => {
                if !self.h2 {
                    return Err(invalid(
                        "this session stated no S_MULTIPLEX: it takes no CONSUMED",
                    ));
                }
                self.hub.consumed(stream, credit)?;
            }
            // The idle notice is for server sessions only: a dial is never sent it.
            p if p & piece::IDLE != 0 => {
                return Err(invalid("a dialled conn takes no idle notice"));
            }
            _ => return Err(Fail::unsupported()),
        }
        finish(&mut self.mio, &self.hub, out, now, Call::Emit)
    }

    /// The URI hyper writes: the encoded target alone on HTTP/1.1; with the scheme (lowercased) and the
    /// authority on HTTP/2. No part is copied through a string and parsed back. `target` is the encoded
    /// path and query, the fillers of its sealed query values included.
    fn uri(&self, head: &wire::RequestHead<'_>, target: Vec<u8>) -> Result<Uri, Fail> {
        let not_a_uri = |_| invalid("the request target is not a URI");
        let mut parts = Parts::default();
        parts.path_and_query =
            Some(PathAndQuery::from_maybe_shared(Bytes::from(target)).map_err(not_a_uri)?);
        if self.h2 {
            let authority = head
                .authority
                .or_else(|| head.host.as_ref()?.to_str().ok())
                .ok_or_else(|| invalid("an HTTP/2 request needs an authority"))?;
            parts.authority = Some(Authority::try_from(authority).map_err(not_a_uri)?);
            parts.scheme = Some(match head.scheme {
                None if self.tls => Scheme::HTTPS,
                None => Scheme::HTTP,
                Some(s) if s.eq_ignore_ascii_case("https") => Scheme::HTTPS,
                Some(s) if s.eq_ignore_ascii_case("http") => Scheme::HTTP,
                Some(s) => Scheme::try_from(s.to_ascii_lowercase().as_str()).map_err(not_a_uri)?,
            });
        }
        Uri::from_parts(parts).map_err(|_| invalid("the request target is not a URI"))
    }

    /// Opens an exchange after the busy check. `whole`: the head is the whole request.
    /// `ended`: END came with the head.
    ///
    /// A head with no H_BODY_LEN and no END on an HTTP/2 session opens a body of unknown length: its
    /// pieces are DATA frames, the ceiling holds per piece, and the request ceiling bounds only the answer's
    /// head. HTTP/1.1 keeps the whole-exchange ceiling and a chunked body (the engine refuses an open body
    /// on a session without S_MULTIPLEX).
    fn open(&mut self, whole: bool, ended: bool, bytes: &[u8]) -> Result<u64, Fail> {
        let mut head = wire::read_request_head(bytes, self.h2)?;
        // 1.6.0 refuses a sealed query value on an HTTP/2 dial, before anything of it reaches hyper: the
        // HTTP/2 client loses the target's sealed places (h2 clears a request's extensions before it
        // encodes the head), so the filler would leave in `:path` and the header slots would be numbered
        // as if no query slot existed. No silent move to HTTP/1.1: the protocol is the operator's. Full
        // support arrives with the I/O-layer framer (W-FORK-LABELS).
        if self.h2 && !head.sealed_queries.is_empty() {
            return Err(Fail::refused_because(
                refused::R_UNSUPPORTED,
                "a sealed query value is not supported on an HTTP/2 dial in this release",
            ));
        }
        // Two walks of the head: its records read into a map, and the map encoded by hyper.
        #[cfg(test)]
        crate::hub::cost::walked_out(2);
        if head.body_len.is_some_and(|n| n > self.settings.body_max) {
            return Err(Fail::failed_because(
                F_LIMIT,
                "the request body is over limits.request_body_max_bytes",
            ));
        }
        // Sealed query values: `name=` and a filler in the target, their places stated to the serializer.
        let mut target = target::encode_target(head.path)
            .map_err(|e| Fail::refused_because(refused::R_INVALID, e))?;
        let sealed = wire::seal_target(&mut target, head.sealed_queries.iter().copied());
        let uri = self.uri(&head, target)?;
        // HTTP/2 states the authority itself: a `host` line was kept aside when the head was read.
        if !self.h2 {
            if !head.headers.contains_key(http::header::HOST) {
                if let Some(host) = head.authority.and_then(|a| HeaderValue::from_str(a).ok()) {
                    head.headers
                        .try_insert(http::header::HOST, host)
                        .map_err(|_| invalid("too many HTTP header fields"))?;
                }
            }
            if let Some(n) = head.body_len {
                if !head.headers.contains_key(http::header::CONTENT_LENGTH) {
                    head.headers
                        .try_insert(http::header::CONTENT_LENGTH, HeaderValue::from(n))
                        .map_err(|_| invalid("too many HTTP header fields"))?;
                }
            } else if whole
                && matches!(head.method, Method::POST | Method::PUT | Method::PATCH)
                && !head.headers.contains_key(http::header::CONTENT_LENGTH)
            {
                // A whole request has no body, and hyper writes no length for a body-less POST, PUT or
                // PATCH: state the empty one, as 1.5.5 did.
                head.headers
                    .try_insert(http::header::CONTENT_LENGTH, HeaderValue::from(0u64))
                    .map_err(|_| invalid("too many HTTP header fields"))?;
            }
        }

        // Hyper learns the peer version from each response. Seed the first request after
        // handover with the version and keep-alive decision the fast path already learned.
        let v10 = self.dial.v10;
        if v10
            && !head
                .headers
                .get_all(http::header::CONNECTION)
                .iter()
                .any(|v| {
                    crate::h1::has_token(v.as_bytes(), "keep-alive")
                        || crate::h1::has_token(v.as_bytes(), "close")
                })
        {
            head.headers
                .try_append(
                    http::header::CONNECTION,
                    HeaderValue::from_static("keep-alive"),
                )
                .map_err(|_| invalid("too many HTTP header fields"))?;
        }
        let open = self.h2 && !whole && !ended && head.body_len.is_none();
        let id = {
            let mut st = self.hub.lock();
            st.active += 1;
            let queue = if whole {
                OutQueue::empty()
            } else if open {
                OutQueue::streaming()
            } else {
                OutQueue::new(head.body_len)
            };
            // Two speakers: the exchange and the request body hyper drains.
            let id = st.open(Some(queue), None, 2);
            // STREAM_OPENED is written in this same answer, ahead of every part: the engine knows it.
            st.told(id);
            id
        };
        let mut req = Request::new(OutBody::new(self.hub.clone(), id, false));
        *req.method_mut() = head.method;
        *req.uri_mut() = uri;
        *req.headers_mut() = head.headers;
        if !sealed.is_empty() {
            req.extensions_mut().insert(SealedTarget(
                sealed
                    .into_iter()
                    .map(|(offset, len)| SealedSpan { offset, len })
                    .collect(),
            ));
        }
        if self.h2 {
            *req.version_mut() = http::Version::HTTP_2;
        } else if v10 {
            *req.version_mut() = http::Version::HTTP_10;
            self.dial.v10 = false;
        }
        #[cfg(test)]
        crate::hub::cost::spawned();
        self.mio.spawn(exchange(
            self.hub.live(id),
            req,
            self.mio.timer(),
            self.settings.request_timeout,
            self.h2,
            open,
        ));
        Ok(id)
    }
}
