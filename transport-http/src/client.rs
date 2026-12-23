// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `ROLE_CLIENT` HTTP/1.1 and HTTP/2 session framing over `MemIo`.
//! Uses a fast path for simple HTTP/1.1 exchanges and hands off to hyper when full framing is needed.

use std::future::Future;
use std::pin::{pin, Pin};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll};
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

const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Dialled HTTP client connection session.
pub struct ClientSession {
    mio: MemIo,
    hub: Arc<Hub>,
    h2: bool,
    tls: bool,
    settings: Settings,
    // True once hyper owns the connection (always for HTTP/2; lazily on HTTP/1.1 handover).
    hyper: bool,
    dial: Dial,
    frames: crate::hub::Frames,
}

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

// Capture the h2 connection driver spawned during handshake so it stays paired with the dispatcher.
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

impl crate::hub::H2Driver for H2Connection {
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

async fn while_alive<T>(hub: &Hub, id: u64, fut: impl Future<Output = T>) -> Option<T> {
    let mut fut = pin!(fut);
    std::future::poll_fn(|cx| {
        if !hub.exchange_alive(id, cx.waker()) {
            return Poll::Ready(None);
        }
        fut.as_mut().poll(cx).map(Some)
    })
    .await
}

// Map hyper/h2 errors to `(code, flags)`, setting `RESET_NOT_PROCESSED` only when the peer
// provably never acted on the stream (canceled pre-write, REFUSED_STREAM, or remote GOAWAY).
fn failure(err: &hyper::Error) -> (u32, u32) {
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

// Bounds only the wait for the response head; response body streaming runs unbounded once headers arrive.
async fn run(
    hub: &Hub,
    id: u64,
    req: Request<OutBody>,
    credit: bool,
    mut sleep: Pin<Box<dyn hyper::rt::Sleep>>,
) -> Result<Option<(hyper::body::Incoming, u64)>, (u32, u32)> {
    let never = (RESET_PROTOCOL, RESET_NOT_PROCESSED);
    let unsent = (RESET_PROTOCOL, 0);
    let mut keep = H1Sender { hub, sender: None };
    let resp = match within(hub, id, &mut sleep, sender(hub))
        .await
        .ok_or((RESET_TIMEOUT, 0))?
        .ok_or(never)?
    {
        Sender::H2(mut sender) => {
            hub.lock().next_request(id);
            let sent = sender.send_request(req);
            // Drive h2 immediately: a SETTINGS reduction between ID assignment and HEADERS write
            // can otherwise park the request where RESET still preserves its HEADERS.
            hub.dispatch_h2();
            within(hub, id, &mut sleep, sent)
                .await
                .ok_or((RESET_TIMEOUT, 0))?
        }
        Sender::H1(sender) => {
            let sender = keep.sender.insert(sender);
            within(hub, id, &mut sleep, sender.ready())
                .await
                .ok_or((RESET_TIMEOUT, 0))?
                .map_err(|_| never)?;
            hub.lock().next_message(id);
            within(hub, id, &mut sleep, sender.send_request(req))
                .await
                .ok_or((RESET_TIMEOUT, 0))?
        }
    };
    drop(sleep);
    let (parts, body) = resp
        .map_err(|e| {
            let h2 = std::error::Error::source(&e).and_then(|s| s.downcast_ref::<h2::Error>());
            if h2.is_some_and(|h2| h2.is_go_away() && h2.is_remote()) {
                hub.lock().no_new = true;
            }
            failure(&e)
        })?
        .into_parts();
    let end = body.is_end_stream();
    let head = wire::response_head(&parts).map_err(|_| unsent)?;
    #[cfg(test)]
    crate::hub::cost::walked_in(2);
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
        match while_alive(hub, id, pump(hub, id, body, credit)).await {
            Some(pending) => pending,
            None => return Err((RESET_PROTOCOL, 0)),
        }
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

// Retire the HTTP/1 connection if the checked-out sender is dropped before being returned.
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

async fn exchange(live: Live, req: Request<OutBody>, timer: MemTimer, limit: Duration, h2: bool) {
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
    let (reset, pending_credit) = match run(hub, id, req, h2, sleep).await {
        Ok(pending) => (None, pending),
        Err(how) => (Some(how), None),
    };
    hub.lock().exchanged(id, reset);
    if let Some((body, owed)) = pending_credit {
        drain_credit(hub, id, body, owed).await;
    }
}

impl ClientSession {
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
            // Translate hyper's wire stream IDs back to engine stream IDs.
            hub.translates();
            #[cfg(test)]
            crate::hub::cost::spawned();
            mio.spawn(async move {
                let mut b = http2::Builder::new(exec);
                // Set `adaptive_window(false)` before window sizes; setting it true afterward resets both.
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
                    let connection = H2Connection {
                        dispatch: Some(Box::pin(async move {
                            let _ = conn.await;
                        })),
                        driver: io,
                    };
                    task_hub
                        .drive_h2(connection, |_| {
                            handshaken(&task_hub, Some(Sender::H2(sender)))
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

    #[cfg(feature = "answer-slab")]
    pub(crate) fn try_ingest_slab(&mut self, now: u64, bytes: &[u8], out: &mut impl Put) -> bool {
        !self.hyper && self.dial.try_ingest_slab(now, bytes, out)
    }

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

    pub(crate) fn timer(&mut self, now: u64, out: &mut impl Put) -> Result<(), Fail> {
        if !self.hyper {
            return self.dial.timer(now, &mut self.mio, out);
        }
        finish(&mut self.mio, &self.hub, out, now, Call::Ingest)
    }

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
                if st.over || st.no_new || (!self.h2 && (st.active > 0 || st.uploading())) {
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
            let whole = pieces == (piece::HEAD | piece::END)
                || (pieces == piece::HEAD && arg & END_STREAM != 0);
            if let Some(head) = head {
                let complete_len =
                    (whole || pieces & piece::END != 0).then(|| body.map_or(0, |b| b.len() as u64));
                stream = self.open(whole, complete_len, head)?;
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
            piece::CLOSE => {
                // Dropping the sender triggers h2 GOAWAY; REVOKED aborts in-flight exchanges immediately.
                if arg == close::REVOKED {
                    self.hub.abort_all();
                }
                self.hub.lock().sender = None;
                return finish(&mut self.mio, &self.hub, out, now, Call::Goodbye);
            }
            piece::RESET => self.hub.reset(stream, arg)?,
            piece::REFUSE => self.hub.abort_refused(stream, arg)?,
            piece::CONSUMED => {
                if !self.h2 {
                    return Err(invalid(
                        "this session stated no S_MULTIPLEX: it takes no CONSUMED",
                    ));
                }
                self.hub.consumed(stream, credit)?;
            }
            p if p & piece::IDLE != 0 => {
                return Err(invalid("a dialled conn takes no idle notice"));
            }
            _ => return Err(Fail::unsupported()),
        }
        finish(&mut self.mio, &self.hub, out, now, Call::Emit)
    }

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

    fn open(&mut self, whole: bool, complete_len: Option<u64>, bytes: &[u8]) -> Result<u64, Fail> {
        let mut head = wire::read_request_head(bytes, self.h2)?;
        // Refuse sealed query values on HTTP/2: h2 clears request extensions before encoding,
        // which would leak fillers in `:path` and misnumber subsequent header slots.
        if self.h2 && !head.sealed_queries.is_empty() {
            return Err(Fail::refused_because(
                refused::R_UNSUPPORTED,
                "a sealed query value is not supported on an HTTP/2 dial in this release",
            ));
        }
        #[cfg(test)]
        crate::hub::cost::walked_out(2);
        if head.body_len.is_some_and(|n| n > self.settings.body_max) {
            return Err(Fail::failed_because(
                F_LIMIT,
                "the request body is over limits.request_body_max_bytes",
            ));
        }
        if let (Some(declared), Some(actual)) = (head.body_len, complete_len) {
            if declared != actual {
                return Err(invalid(
                    "H_BODY_LEN differs from the complete request body length",
                ));
            }
        }
        let mut target = target::encode_target(head.path)
            .map_err(|e| Fail::refused_because(refused::R_INVALID, e))?;
        let sealed = wire::try_seal_target(&mut target, head.sealed_queries.iter().copied())
            .ok_or_else(|| invalid("the request target is not a URI"))?;
        let uri = self.uri(&head, target)?;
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
                // Hyper omits content-length on body-less POST/PUT/PATCH; emit explicit 0.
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
        let open = self.h2 && complete_len.is_none() && head.body_len.is_none();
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
            // Two speakers: the exchange task and the request body drained by hyper.
            let id = st.open(Some(queue), None, 2);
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
        ));
        Ok(id)
    }
}
