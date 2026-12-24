// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `ROLE_SERVER` HTTP/1.1 and HTTP/2 session framing over `MemIo`.
//! Selects protocol per connection (ALPN or cleartext preface) and uses a fast path for simple HTTP/1.1 keep-alive.

use std::future::Future;
use std::pin::{pin, Pin};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use busbar_plugin_sdk::fail::{failed::F_LIMIT, refused, Fail};
use busbar_plugin_sdk::memio::records::{piece, SessionRec};
use busbar_plugin_sdk::memio::{MemIo, MemStream};
use busbar_plugin_sdk::typed::transport::{close, piece::REFUSE_HEAD_SENT};
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use hyper::body::{Body as _, Incoming};
use hyper::rt::{Read as _, Timer as _, Write as _};
use zeroize::Zeroize;

use crate::fast::{append_protected, Fast, HEAD_TIMEOUT_NS, HOLD_MAX};
use crate::hub::{
    finish, is_whole, put_taken, Aborted, Call, Event, Hub, OutBody, OutQueue, Served, Sink,
    FIRST_STREAM, H2_SESSION, RESET_PROTOCOL, RUN_BUDGET,
};
use crate::{h1, invalid, wire, Put};

pub(crate) const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const CONCURRENT_STREAMS: u32 = 200;
const RAW_MAX: usize = 64 * 1024;
// RFC 9113 §3.4 HTTP/2 client connection preface.
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
// Prefix committing a cleartext peer to HTTP/2; diverging after this is a connection error (RFC 9113 §3.4).
const H2_PRI_LINE: usize = b"PRI * HTTP/2.0".len();

/// Accepted inbound HTTP connection session.
pub struct ServerSession {
    mio: MemIo,
    hub: Arc<Hub>,
    tls: bool,
    multiplex: bool,
    http1_only: bool,
    raw: Option<UpgradeCapture>,
    raw_overflow: bool,
    // Last 4 ingested bytes (big-endian) used to confirm message boundaries before retiring idle hyper tasks.
    tail: Option<u32>,
    retired: Option<Retired>,
    fast: Fast,
    framing: Framing,
    #[cfg(test)]
    force_hyper: bool,
}

// Upgrade leftover bytes after the first request head; bounded by RAW_MAX and zeroized on drop.
struct Leftover(Vec<u8>);

impl Leftover {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Fail> {
        if self.0.len().saturating_add(bytes.len()) > RAW_MAX {
            return Err(Fail::failed_because(
                F_LIMIT,
                "upgrade leftover exceeds 64 KiB",
            ));
        }
        append_protected(&mut self.0, bytes);
        Ok(())
    }
}

impl Drop for Leftover {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Finds the first head's empty line without retaining or reparsing its bytes. Hyper owns admission.
struct UpgradeCapture {
    leftover: Leftover,
    started: bool,
    line_nonempty: bool,
    complete: bool,
    preface: Option<usize>,
}

impl UpgradeCapture {
    fn new() -> Option<Self> {
        Some(Self {
            leftover: Leftover(Vec::new()),
            started: false,
            line_nonempty: false,
            complete: false,
            preface: Some(0),
        })
    }

    // Returns `Ok(false)` on a cleartext HTTP/2 preface (valid or invalid after `PRI * HTTP/2.0`)
    // to discard upgrade capture immediately.
    fn put(&mut self, bytes: &[u8]) -> Result<bool, Fail> {
        let mut at = 0;
        while at < bytes.len() && (!self.complete || self.preface.is_some()) {
            let byte = bytes[at];
            if let Some(index) = self.preface {
                if byte != H2_PREFACE[index] {
                    if index >= H2_PRI_LINE {
                        return Ok(false);
                    }
                    self.preface = None;
                } else if index + 1 == H2_PREFACE.len() {
                    return Ok(false);
                } else {
                    self.preface = Some(index + 1);
                }
            }
            if !self.complete {
                if byte == b'\n' {
                    if self.started && !self.line_nonempty {
                        self.complete = true;
                    }
                    self.line_nonempty = false;
                } else if byte != b'\r' {
                    self.started = true;
                    self.line_nonempty = true;
                }
            }
            at += 1;
        }
        if self.complete && self.preface.is_none() {
            self.leftover.put(&bytes[at..])?;
        }
        Ok(true)
    }
}

// Counts what hyper was fed of one message: the bytes after the blank line that ends its head.
// When that equals the length hyper decoded from the head, hyper's read buffer holds nothing more.
#[derive(Default)]
struct Framing {
    // The stream this message must become; 0 never matches one.
    stream: u64,
    started: bool,
    line_nonempty: bool,
    past: Option<u64>,
}

impl Framing {
    fn of(stream: u64) -> Self {
        Framing {
            stream,
            started: false,
            line_nonempty: false,
            past: None,
        }
    }

    fn put(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while self.past.is_none() {
            let Some((&byte, after)) = rest.split_first() else {
                return;
            };
            rest = after;
            match byte {
                b'\n' if self.started && !self.line_nonempty => self.past = Some(0),
                b'\n' => self.line_nonempty = false,
                b'\r' => {}
                _ => {
                    self.started = true;
                    self.line_nonempty = true;
                }
            }
        }
        if let Some(past) = self.past.as_mut() {
            *past = past.saturating_add(rest.len() as u64);
        }
    }

    fn whole(&self, framed: Option<(u64, u64)>) -> bool {
        self.past
            .is_some_and(|past| framed == Some((self.stream, past)))
    }
}

#[derive(Clone, Copy)]
struct Retired {
    since: Option<u64>,
    http1: bool,
}

const HEAD_END: u32 = u32::from_be_bytes(*b"\r\n\r\n");

fn tail_after(tail: u32, bytes: &[u8]) -> u32 {
    match bytes.last_chunk::<4>() {
        Some(last) => u32::from_be_bytes(*last),
        None => bytes
            .iter()
            .fold(tail, |kept, byte| (kept << 8) | u32::from(*byte)),
    }
}

// Spawn hyper's HTTP/1.1 or HTTP/2 connection task after selecting protocol once per connection.
fn serve(mio: &mut MemIo, hub: &Arc<Hub>, tls: bool, multiplex: bool, http1_only: bool) {
    let (io, exec, timer) = (mio.io(), crate::hub::H2Exec(hub.clone()), mio.timer());
    // Separate pipe handle so we can force shutdown on any hyper exit path.
    let mut pipe = mio.io();
    let sink = Arc::new(Sink { hub: hub.clone() });
    let task_hub = hub.clone();
    #[cfg(test)]
    crate::hub::cost::spawned();
    mio.spawn(async move {
        let accept = Accept {
            hub: task_hub.clone(),
            tls,
            multiplex,
        };
        let mut io = Replayed::new(io);
        let mut known = false;
        'served: {
            let protocol = if multiplex {
                Protocol::Http2
            } else if http1_only {
                Protocol::Http1
            } else {
                // Bound ambiguous preface prefixes with HEADER_READ_TIMEOUT once at least one byte arrives.
                let mut deadline: Option<Pin<Box<dyn hyper::rt::Sleep>>> = None;
                let read = std::future::poll_fn(|cx| {
                    if !known {
                        known = true;
                        task_hub.conn(cx.waker());
                    }
                    if task_hub.closing.load(Ordering::Acquire) {
                        return Poll::Ready(None);
                    }
                    if let Poll::Ready(said) = io.poll_protocol(cx) {
                        return Poll::Ready(said.ok());
                    }
                    if io.len == 0 {
                        return Poll::Pending;
                    }
                    deadline
                        .get_or_insert_with(|| timer.sleep(HEADER_READ_TIMEOUT))
                        .as_mut()
                        .poll(cx)
                        .map(|()| None)
                })
                .await;
                match read {
                    Some(protocol) => protocol,
                    None => break 'served,
                }
            };
            match protocol {
                Protocol::Http1 => {
                    let mut builder = hyper::server::conn::http1::Builder::new();
                    builder
                        .labels(sink)
                        // Preserve responses and pending admission when the peer closes only its write side.
                        // Hyper still rejects EOF before a declared request body is complete.
                        .half_close(true)
                        .timer(timer)
                        .header_read_timeout(HEADER_READ_TIMEOUT);
                    let mut conn = pin!(builder.serve_connection(io, accept));
                    let mut asked = false;
                    std::future::poll_fn(|cx| {
                        if !known {
                            known = true;
                            task_hub.conn(cx.waker());
                        }
                        if !asked && task_hub.closing.load(Ordering::Acquire) {
                            asked = true;
                            conn.as_mut().graceful_shutdown();
                        }
                        conn.as_mut().poll(cx).map(drop)
                    })
                    .await;
                }
                // RFC 9113 §3.4 allows closing without GOAWAY on an invalid client preface.
                Protocol::BadPreface => break 'served,
                Protocol::Http2 => {
                    io.h2 = Some(H2Read {
                        hub: task_hub.clone(),
                        preface: H2_PREFACE.len() - io.len,
                        frames: crate::hub::Frames::default(),
                        bytes: vec![0; 8192].into_boxed_slice(),
                        unread: 0..0,
                        yield_head: false,
                        calm: None,
                    });
                    let mut builder = hyper::server::conn::http2::Builder::new(exec);
                    builder
                        .labels(sink)
                        .timer(timer)
                        .adaptive_window(false)
                        .initial_stream_window_size(H2_SESSION.stream_window)
                        .initial_connection_window_size(H2_SESSION.conn_window)
                        .max_concurrent_streams(CONCURRENT_STREAMS);
                    let driver = H2Server {
                        conn: Some(builder.serve_connection(io, accept)),
                        asked: false,
                    };
                    task_hub
                        .drive_h2(driver, |waker| task_hub.conn(waker))
                        .await;
                }
            }
        }
        task_hub.lock().over = true;
        let _ = std::future::poll_fn(|cx| Pin::new(&mut pipe).poll_shutdown(cx)).await;
    });
}

struct H2Server {
    conn: Option<hyper::server::conn::http2::Connection<Replayed, Accept, crate::hub::H2Exec>>,
    asked: bool,
}

impl crate::hub::H2Driver for H2Server {
    fn poll(&mut self, cx: &mut Context<'_>, hub: &Hub) -> Poll<()> {
        let Some(conn) = &mut self.conn else {
            return Poll::Ready(());
        };
        if !self.asked && hub.closing.load(Ordering::Acquire) {
            self.asked = true;
            Pin::new(&mut *conn).graceful_shutdown();
        }
        let _ = std::task::ready!(Pin::new(conn).poll(cx));
        self.conn = None;
        Poll::Ready(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Protocol {
    Http1,
    Http2,
    BadPreface,
}

// Feed h2 one new header block at a time so Accept sees exact wire stream IDs even for CONNECT
// (whose RecvStream hyper moves out of Incoming); zeroize lookahead bytes as they leave.
struct H2Read {
    hub: Arc<Hub>,
    preface: usize,
    frames: crate::hub::Frames,
    bytes: Box<[u8]>,
    unread: std::ops::Range<usize>,
    yield_head: bool,
    // How much of `CALM` h2 was given, once the peer has reset too many unanswered requests.
    calm: Option<usize>,
}

// h2 closes with GOAWAY `ENHANCE_YOUR_CALM` when a header block spans too many CONTINUATION frames,
// and hyper has no call that sends that GOAWAY. This block never ends: h2 reads it in place of the
// peer's next bytes and closes the conn itself, with the right last stream ID and wire labels.
const CALM_FRAMES: usize = 32;
const CALM: [u8; 9 * CALM_FRAMES] = {
    const HEADERS: u8 = 1;
    const CONTINUATION: u8 = 9;
    let mut bytes = [0; 9 * CALM_FRAMES];
    let mut frame = 0;
    while frame < CALM_FRAMES {
        bytes[frame * 9 + 3] = if frame == 0 { HEADERS } else { CONTINUATION };
        // Stream 1: h2 only checks that every frame of the block names the same stream.
        bytes[frame * 9 + 8] = 1;
        frame += 1;
    }
    bytes
};

impl H2Read {
    fn poll_read(
        &mut self,
        io: &mut MemStream,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(given) = self.calm {
            let rest = &CALM[given..];
            if rest.is_empty() {
                return Poll::Ready(Err(std::io::ErrorKind::ConnectionAborted.into()));
            }
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            self.calm = Some(given + n);
            return Poll::Ready(Ok(()));
        }
        if std::mem::take(&mut self.yield_head) {
            // poll_accept drains input until Pending before calling the service.
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if self.unread.is_empty() {
            let mut read = hyper::rt::ReadBuf::new(&mut self.bytes);
            std::task::ready!(Pin::new(io).poll_read(cx, read.unfilled()))?;
            self.unread = 0..read.filled().len();
        }
        let start = self.unread.start;
        let n = self.unread.len().min(buf.remaining());
        let skip = self.preface.min(n);
        self.preface -= skip;
        let frames = &self.bytes[start + skip..start + n];
        let (stop, calm) = {
            let mut st = self.hub.lock();
            (
                self.frames.feed(frames, &mut st, false),
                st.reset_too_often(),
            )
        };
        if calm {
            self.calm = Some(0);
        }
        let take = match stop {
            Some(end) => {
                self.yield_head = !calm;
                skip + end
            }
            None => n,
        };
        let bytes = &mut self.bytes[start..start + take];
        buf.put_slice(bytes);
        bytes.zeroize();
        self.unread.start += take;
        Poll::Ready(Ok(()))
    }
}

impl Drop for H2Read {
    fn drop(&mut self) {
        self.bytes[self.unread.clone()].zeroize();
    }
}

// Replays bytes peeked during protocol detection back to hyper, then zeroizes the fixed buffer.
struct Replayed {
    io: MemStream,
    h2: Option<H2Read>,
    first: Option<Box<[u8; H2_PREFACE.len()]>>,
    at: usize,
    len: usize,
}

impl Replayed {
    fn new(io: MemStream) -> Replayed {
        Replayed {
            io,
            h2: None,
            first: None,
            at: 0,
            len: 0,
        }
    }

    // Detects HTTP/2 preface vs HTTP/1.1 (RFC 9113 §3.4); diverging after `PRI * HTTP/2.0` is BadPreface.
    fn poll_protocol(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<Protocol>> {
        let first = self
            .first
            .get_or_insert_with(|| Box::new([0; H2_PREFACE.len()]));
        while self.len < H2_PREFACE.len() {
            let read = {
                let mut buf = hyper::rt::ReadBuf::new(&mut first[self.len..]);
                std::task::ready!(Pin::new(&mut self.io).poll_read(cx, buf.unfilled()))?;
                buf.filled().len()
            };
            let (from, to) = (self.len, self.len + read);
            self.len = to;
            let off = if read == 0 {
                Some(from)
            } else {
                first[from..to]
                    .iter()
                    .zip(&H2_PREFACE[from..to])
                    .position(|(got, want)| got != want)
                    .map(|at| from + at)
            };
            if let Some(off) = off {
                return Poll::Ready(Ok(if off >= H2_PRI_LINE {
                    Protocol::BadPreface
                } else {
                    Protocol::Http1
                }));
            }
        }
        Poll::Ready(Ok(Protocol::Http2))
    }

    fn wipe(&mut self) {
        if let Some(first) = self.first.as_mut() {
            first.as_mut_slice().zeroize();
        }
    }
}

impl Drop for Replayed {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl hyper::rt::Read for Replayed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if this.at < this.len {
            if let Some(first) = this.first.as_ref() {
                let n = (this.len - this.at).min(buf.remaining());
                buf.put_slice(&first[this.at..this.at + n]);
                this.at += n;
                if this.at == this.len {
                    this.wipe();
                }
                return Poll::Ready(Ok(()));
            }
        }
        if let Some(h2) = &mut this.h2 {
            return h2.poll_read(&mut this.io, cx, buf);
        }
        Pin::new(&mut this.io).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for Replayed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }
}

fn upgrade_protocols(headers: &http::HeaderMap) -> Vec<String> {
    headers
        .get_all(http::header::UPGRADE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|text| text.as_bytes().split(|&b| b == b','))
        .filter_map(|item| {
            let token = match item.iter().position(|&b| b == b'/') {
                Some(i) => &item[..i],
                None => item,
            }
            .trim_ascii();
            let text = std::str::from_utf8(token).ok()?;
            (!text.is_empty()).then(|| text.to_ascii_lowercase())
        })
        .collect()
}

struct Accept {
    hub: Arc<Hub>,
    tls: bool,
    multiplex: bool,
}

enum Answered {
    Pending {
        hub: Arc<Hub>,
        stream: u64,
        over: bool,
    },
    // Framer-generated 400 with `Connection: close` for RFC 9112 §3.2 Host violations (no engine stream).
    BadRequest(Arc<Hub>),
}

impl Future for Answered {
    type Output = Result<Response<OutBody>, Aborted>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut *self {
            Answered::Pending { hub, stream, over } => {
                let polled = hub.lock().take_answer(*stream, cx.waker());
                if polled.is_ready() {
                    *over = true;
                }
                polled
            }
            Answered::BadRequest(hub) => {
                let mut resp = Response::new(OutBody::empty(hub.clone()));
                *resp.status_mut() = StatusCode::BAD_REQUEST;
                resp.headers_mut()
                    .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
                Poll::Ready(Ok(resp))
            }
        }
    }
}

impl Drop for Answered {
    fn drop(&mut self) {
        if let Answered::Pending { hub, stream, over } = self {
            if !*over {
                hub.abandon(*stream);
            }
        }
    }
}

impl hyper::service::Service<Request<Incoming>> for Accept {
    type Response = Response<OutBody>;
    type Error = Aborted;
    type Future = Answered;

    fn call(&self, req: Request<Incoming>) -> Answered {
        let (parts, body) = req.into_parts();
        if !wire::valid_request_host(&parts) {
            self.hub.lock().recording = false;
            return Answered::BadRequest(self.hub.clone());
        }
        let end = body.is_end_stream();
        // Disallow upgrade when a request carries a body so body bytes are not duplicated as LEFTOVER.
        // RFC 9110 §7.8: servers must ignore Upgrade on HTTP/1.0 requests (and HTTP/2 forbids 101).
        let upgrade = if end && parts.version == http::Version::HTTP_11 {
            upgrade_protocols(&parts.headers)
        } else {
            Vec::new()
        };
        let served = Served {
            upgrade,
            head_method: parts.method == Method::HEAD,
        };
        #[cfg(test)]
        crate::hub::cost::walked_in(2);
        let parts = Box::new(parts);
        let wire_stream = body.wire_stream();
        let length = body.size_hint().exact();
        let id = {
            let mut st = self.hub.lock();
            let asks = !served.upgrade.is_empty();
            let id = match parts.version {
                http::Version::HTTP_2 => {
                    let wire = wire_stream.unwrap_or(st.request_wire);
                    st.h2 = true;
                    st.h2_server = true;
                    let id = u64::from(wire);
                    st.open_at(id, None, Some(served), u32::from(!end));
                    id
                }
                _ => {
                    let id = st.open(None, Some(served), u32::from(!end));
                    st.framed = length.map(|n| (id, n));
                    id
                }
            };
            if !asks || id != FIRST_STREAM {
                st.recording = false;
            }
            st.tell(Event::Request {
                stream: id,
                end,
                parts,
                tls: self.tls,
            });
            id
        };
        if !end {
            let live = self.hub.live(id);
            let credit = self.multiplex && wire_stream.is_some();
            #[cfg(test)]
            crate::hub::cost::spawned();
            hyper::rt::Executor::execute(&self.hub.exec, async move {
                if let Some((body, owed)) = pump(&live.hub, live.id, body, credit).await {
                    drain_credit(&live.hub, live.id, body, owed).await;
                }
            });
        }
        Answered::Pending {
            hub: self.hub.clone(),
            stream: id,
            over: false,
        }
    }
}

fn tell_trailers(hub: &Hub, id: u64, trailers: &http::HeaderMap) -> bool {
    match wire::pairs(trailers) {
        Ok(pairs) => {
            hub.tell(Event::Trailers { stream: id, pairs });
            true
        }
        Err(_) => {
            hub.tell(Event::Reset {
                stream: id,
                code: RESET_PROTOCOL,
                flags: 0,
            });
            false
        }
    }
}

// Stream an inbound body frame by frame; when `credit` is true, release HTTP/2 flow-control
// capacity only as `emit(CONSUMED)` credits arrive.
pub(crate) async fn pump(
    hub: &Hub,
    id: u64,
    mut body: Incoming,
    credit: bool,
) -> Option<(Incoming, u64)> {
    if credit {
        body.manual_flow_control();
    }
    // Cleartext HTTP/2 has no engine-managed credit, but its reader still owns a
    // stream handle that must be released promptly for a local cancellation.
    let watch_reset = !credit && body.wire_stream().is_some();
    let mut owed: u64 = 0;
    loop {
        let next = std::future::poll_fn(|cx| {
            if credit {
                match hub.take_credit(id, cx.waker()) {
                    None => return Poll::Ready(None),
                    Some(n) => {
                        let n = n.min(owed);
                        if n > 0 {
                            owed -= n;
                            body.release_capacity(usize::try_from(n).unwrap_or(usize::MAX));
                        }
                    }
                }
            }
            if watch_reset && !hub.exchange_alive(id, cx.waker()) {
                return Poll::Ready(None);
            }
            Pin::new(&mut body).poll_frame(cx).map(Some)
        })
        .await;
        let frame = next?;
        match frame {
            Some(Ok(frame)) => match frame.into_data() {
                Ok(bytes) => {
                    if !bytes.is_empty() {
                        owed = owed.saturating_add(bytes.len() as u64);
                        hub.tell(Event::Body { stream: id, bytes });
                    }
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        if !tell_trailers(hub, id, &trailers) {
                            return None;
                        }
                    }
                }
            },
            Some(Err(error)) => {
                let code = std::error::Error::source(&error)
                    .and_then(|source| source.downcast_ref::<h2::Error>())
                    .and_then(h2::Error::reason)
                    .map_or(RESET_PROTOCOL, u32::from);
                hub.tell(Event::Reset {
                    stream: id,
                    code,
                    flags: 0,
                });
                return None;
            }
            // Hyper reads a peer `RST_STREAM(NO_ERROR)` as the end of the body. Without END_STREAM the
            // body is cut short (RFC 9113 section 8.1) and must not look complete.
            None if body.wire_stream().is_some() && !body.is_end_stream() => {
                hub.tell(Event::Reset {
                    stream: id,
                    code: RESET_PROTOCOL,
                    flags: 0,
                });
                return None;
            }
            None => {
                hub.tell(Event::End(id));
                return (credit && owed != 0).then_some((body, owed));
            }
        }
    }
}

/// Keep HTTP/2 capacity withheld until the engine consumes the body, after its wire EOF.
pub(crate) async fn drain_credit(hub: &Hub, id: u64, mut body: Incoming, mut owed: u64) {
    std::future::poll_fn(|cx| {
        let Some(n) = hub.take_credit(id, cx.waker()) else {
            return Poll::Ready(());
        };
        let n = n.min(owed);
        owed -= n;
        if n != 0 {
            body.release_capacity(usize::try_from(n).unwrap_or(usize::MAX));
        }
        if owed == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

fn refusal_status(arg: u32) -> Result<StatusCode, Fail> {
    u16::try_from(arg & 0xFFFF)
        .ok()
        .filter(|s| (400..=599).contains(s))
        .and_then(|s| StatusCode::from_u16(s).ok())
        .ok_or_else(|| invalid("a refusal's status is outside 400..=599"))
}

pub(crate) fn bodiless(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
    )
}

impl ServerSession {
    // Only ALPN `h2` spawns hyper immediately; non-multiplex connections start retired on the fast path.
    pub(crate) fn begin(
        alpn: &str,
        tls: bool,
        now: u64,
        out: &mut impl Put,
    ) -> Result<ServerSession, Fail> {
        let (multiplex, http1_only) = match alpn {
            "h2" => (true, false),
            "http/1.1" => (false, true),
            "" => (false, false),
            _ => {
                return Err(invalid(
                    "the listener negotiated an ALPN protocol this transport does not speak",
                ))
            }
        };
        let mut mio = MemIo::new();
        let hub = Hub::new(mio.executor(), mio.labels());
        let fast = Fast::new(mio.io(), mio.labels());
        let retired = if multiplex {
            serve(&mut mio, &hub, tls, multiplex, false);
            None
        } else {
            Some(Retired {
                since: None,
                http1: http1_only,
            })
        };
        let session = if multiplex {
            H2_SESSION
        } else {
            SessionRec::default()
        };
        finish(&mut mio, &hub, out, now, Call::Begin(session))?;
        Ok(ServerSession {
            mio,
            hub,
            tls,
            multiplex,
            http1_only,
            raw: if multiplex {
                None
            } else {
                UpgradeCapture::new()
            },
            raw_overflow: false,
            tail: None,
            retired,
            fast,
            framing: Framing::default(),
            #[cfg(test)]
            force_hyper: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn hyper_only(mut self) -> Self {
        self.force_hyper = true;
        self
    }

    pub(crate) fn wall(&mut self, second: u64) {
        self.fast.wall = second;
    }

    fn idle(&mut self) {
        if self.fast_mode() {
            self.fast.idle();
            return;
        }
        if self.retire() {
            self.fast.idle();
        }
    }

    fn fast_mode(&self) -> bool {
        self.retired.is_some() && !self.multiplex && !self.forced_hyper()
    }

    #[cfg(test)]
    fn forced_hyper(&self) -> bool {
        self.force_hyper
    }

    #[cfg(not(test))]
    fn forced_hyper(&self) -> bool {
        false
    }

    // Whether a live HTTP/1.1 hyper task holds no byte of the conn. A partial head inside hyper's own
    // read buffer is invisible to `MemIo` and the hub, so the fed bytes must prove there is none:
    // they end in a blank line (hyper would have parsed the head it ends), or they fill exactly the
    // length hyper decoded.
    fn between_messages(&self) -> bool {
        if self.retired.is_some()
            || self.multiplex
            || self.hub.closing.load(Ordering::Acquire)
            || !self.mio.is_settled()
        {
            return false;
        }
        let st = self.hub.lock();
        let whole = if st.carried() {
            self.tail == Some(HEAD_END) || self.framing.whole(st.framed)
        } else {
            self.tail.is_none()
        };
        whole && !st.h2_server && st.quiet()
    }

    // Drop hyper's task and its buffers, and hand the conn back to the fast path.
    fn retire(&mut self) -> bool {
        if !self.between_messages() {
            return false;
        }
        let (http1, highest) = {
            let mut st = self.hub.lock();
            st.shrink();
            (st.carried(), st.highest())
        };
        let since = self
            .mio
            .next_wake()
            .map(|at| at.saturating_sub(HEAD_TIMEOUT_NS));
        if http1 {
            self.raw = None;
        }
        self.mio.retire_tasks();
        self.retired = Some(Retired {
            since,
            http1: http1 || self.http1_only,
        });
        self.fast.take_over(highest, since);
        true
    }

    // Re-spawn hyper and poll once at `retired.since` so its header-read deadline does not drift.
    fn again(&mut self, retired: Retired) {
        debug_assert!(retired.since.is_none() || retired.http1);
        self.framing = Framing::of(self.hub.lock().highest() + 1);
        serve(
            &mut self.mio,
            &self.hub,
            self.tls,
            self.multiplex,
            retired.http1,
        );
        if let Some(since) = retired.since {
            let _ = self.mio.run(since, RUN_BUDGET);
        }
    }

    #[cfg(test)]
    pub(crate) fn streams(&self) -> usize {
        self.hub.lock().streams() + self.fast.open_count()
    }

    #[cfg(test)]
    pub(crate) fn fast_held(&self) -> usize {
        self.fast.held_len()
    }

    #[cfg(test)]
    pub(crate) fn holders(&self) -> usize {
        Arc::strong_count(&self.hub)
    }

    // Input bytes this session may take now. HTTP/2 is bounded by its own flow control.
    fn room(&self) -> usize {
        if self.fast_mode() {
            return self.fast.room();
        }
        if self.multiplex || self.hub.lock().h2_server {
            return usize::MAX;
        }
        HOLD_MAX.saturating_sub(self.mio.held())
    }

    // States TAKEN first, then ingests that much of `rx`; the rest stays with the host.
    pub(crate) fn ingest_bounded(
        &mut self,
        now: u64,
        rx: &[u8],
        out: &mut impl Put,
    ) -> Result<(), Fail> {
        let taken = rx.len().min(self.room());
        #[cfg(feature = "answer-slab")]
        if self.fast_mode() && taken > 0 && self.fast.can_take_slab() {
            let slice = &rx[..taken];
            match h1::parse_request_into(slice, &mut self.fast.req_lines) {
                Some(req) => {
                    if self
                        .fast
                        .try_emit_request_slab(slice, &req, taken, self.tls, out)
                    {
                        self.read_tail(slice);
                        self.raw = None;
                        self.raw_overflow = false;
                        return Ok(());
                    }
                    put_taken(out, taken)?;
                    self.read_tail(slice);
                    return self.fast_take(now, slice, &req, out, Call::Ingest);
                }
                None => {
                    put_taken(out, taken)?;
                    self.read_tail(slice);
                    return self.fall_back(now, slice, false, false, Call::Ingest, out);
                }
            }
        }
        put_taken(out, taken)?;
        if taken == 0 && !rx.is_empty() {
            // An empty ingest means EOF, so a call that takes nothing only drives the session.
            return self.timer(now, out);
        }
        self.ingest(now, &rx[..taken], out)
    }

    pub(crate) fn ingest(
        &mut self,
        now: u64,
        bytes: &[u8],
        out: &mut impl Put,
    ) -> Result<(), Fail> {
        if self.fast_mode() {
            return self.fast_ingest(now, bytes, out);
        }
        if self.between_messages() {
            if !self.forced_hyper() {
                if let Some(req) = h1::parse_request_into(bytes, &mut self.fast.req_lines) {
                    if self.retire() {
                        self.read_tail(bytes);
                        return self.fast_take(now, bytes, &req, out, Call::Ingest);
                    }
                }
            }
            self.framing = Framing::of(self.hub.lock().highest() + 1);
        }
        self.read_tail(bytes);
        self.hyper_ingest(now, bytes, false, false, Call::Ingest, out)
    }

    fn read_tail(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.tail = Some(tail_after(self.tail.unwrap_or(0), bytes));
        }
    }

    fn fast_ingest(&mut self, now: u64, bytes: &[u8], out: &mut impl Put) -> Result<(), Fail> {
        self.read_tail(bytes);
        if self.fast.over {
            return self.fast.finish(&mut self.mio, out, now, Call::Ingest);
        }
        if self.fast.in_message() || self.fast.has_pending() {
            if bytes.is_empty() {
                self.fast.hold_eof(&mut self.mio);
            } else {
                self.fast.hold(&mut self.mio, bytes);
            }
            if self.fast.in_message() {
                return self.fast.finish(&mut self.mio, out, now, Call::Ingest);
            }
            return self.fast_next(now, out, Call::Ingest);
        }
        let f = &mut self.fast;
        if bytes.is_empty() {
            f.eof = true;
            f.over = true;
            return f.finish(&mut self.mio, out, now, Call::Ingest);
        }
        match h1::parse_request_into(bytes, &mut self.fast.req_lines) {
            Some(req) => self.fast_take(now, bytes, &req, out, Call::Ingest),
            None => self.fall_back(now, bytes, false, false, Call::Ingest, out),
        }
    }

    fn fast_take(
        &mut self,
        now: u64,
        bytes: &[u8],
        req: &h1::Request<'_>,
        out: &mut impl Put,
        call: Call,
    ) -> Result<(), Fail> {
        self.raw = None;
        self.raw_overflow = false;
        let mio_pending = self.fast.has_mio_pending();
        self.fast
            .take(bytes, req, self.tls, call != Call::Ingest, mio_pending, out)?;
        // `take` already attempted fresh records; retry any suffix on the next call.
        self.fast
            .finish_output(&mut self.mio, out, now, call, false)
    }

    fn fast_emitted(&mut self, now: u64, out: &mut impl Put) -> Result<(), Fail> {
        if self.fast.ready_for_next() {
            return self.fast_next(now, out, Call::Emit);
        }
        self.fast.finish(&mut self.mio, out, now, Call::Emit)
    }

    fn fast_next(&mut self, now: u64, out: &mut impl Put, call: Call) -> Result<(), Fail> {
        let eof = self.fast.eof;
        if self.fast.take_piped() {
            return self.fall_back(now, &[], eof, true, call, out);
        }
        let read = self.fast.take_pending();
        let answer = match h1::parse_request_into(&read, &mut self.fast.req_lines) {
            Some(req) => self.fast_take(now, &read, &req, out, call),
            None => match self.fast.drained(&mut self.mio, out, call == Call::Ingest) {
                Ok(true) => self.give_to_hyper(now, &read, eof, false, call, out),
                Ok(false) => {
                    // Output is still blocked: the held bytes go back as they are, uncopied.
                    self.fast.put_back(read);
                    return self.fast.finish(&mut self.mio, out, now, call);
                }
                Err(fail) => Err(fail),
            },
        };
        self.fast.wipe_pending(read);
        answer
    }

    fn fall_back(
        &mut self,
        now: u64,
        bytes: &[u8],
        eof: bool,
        fed: bool,
        call: Call,
        out: &mut impl Put,
    ) -> Result<(), Fail> {
        if !self
            .fast
            .drained(&mut self.mio, out, call == Call::Ingest)?
        {
            if fed {
                self.fast.keep_piped();
            } else {
                self.fast.hold(&mut self.mio, bytes);
                if eof {
                    self.fast.hold_eof(&mut self.mio);
                }
            }
            return self.fast.finish(&mut self.mio, out, now, call);
        }
        self.give_to_hyper(now, bytes, eof, fed, call, out)
    }

    // Hand the conn and `bytes` to hyper once the fast path owes no output.
    fn give_to_hyper(
        &mut self,
        now: u64,
        bytes: &[u8],
        eof: bool,
        fed: bool,
        call: Call,
        out: &mut impl Put,
    ) -> Result<(), Fail> {
        let highest = self.fast.highest;
        if let Some(retired) = self.retired.as_mut() {
            retired.since = self.fast.since;
            retired.http1 |= highest > 0;
        }
        let (events, wires) = self.fast.owed();
        self.hub.lock().adopt(highest, events, Vec::new(), wires);
        self.fast.hand_over();
        self.hyper_ingest(now, bytes, eof, fed, call, out)
    }

    fn hyper_ingest(
        &mut self,
        now: u64,
        bytes: &[u8],
        eof: bool,
        fed: bool,
        call: Call,
        out: &mut impl Put,
    ) -> Result<(), Fail> {
        if let Some(retired) = self.retired.take() {
            self.again(retired);
        }
        if fed {
            // Spilled bytes were never counted, so only a blank line can prove the next boundary.
            self.framing = Framing::default();
        } else {
            if !self.multiplex {
                self.framing.put(bytes);
            }
            self.mio.feed(bytes);
            if eof && !bytes.is_empty() {
                self.mio.feed(&[]);
            }
        }
        let answer = finish(&mut self.mio, &self.hub, out, now, call);
        if self.raw.is_some() || self.raw_overflow {
            // Ordinary requests need no capture, including bytes delivered in this very call.
            if !self.hub.lock().recording {
                self.raw = None;
                self.raw_overflow = false;
            } else if let Some(raw) = self.raw.as_mut() {
                match raw.put(bytes) {
                    Ok(true) => {}
                    Ok(false) => self.raw = None,
                    Err(_) => {
                        self.raw = None;
                        self.raw_overflow = true;
                    }
                }
            }
        }
        answer
    }

    pub(crate) fn timer(&mut self, now: u64, out: &mut impl Put) -> Result<(), Fail> {
        if self.fast_mode() {
            let http1 = self.retired.is_some_and(|r| r.http1);
            let f = &mut self.fast;
            if f.ready_for_next() {
                return self.fast_next(now, out, Call::Ingest);
            }
            f.arm(now, http1 || f.highest > 0);
            f.overdue(now);
            return f.finish(&mut self.mio, out, now, Call::Ingest);
        }
        if let Some(retired) = self.retired.take() {
            self.again(retired);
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
        if pieces & piece::TOGETHER != 0 {
            if pieces & !piece::TOGETHER != 0 {
                return Err(invalid("RESET, REFUSE, CONSUMED and CLOSE each come alone"));
            }
            if self.fast_mode() {
                return self.fast_together(now, stream, pieces, arg, blobs, out);
            }
            let mut blobs = blobs.iter().copied();
            let mut next = || {
                blobs
                    .next()
                    .ok_or_else(|| invalid("a piece that carries bytes has no entry"))
            };
            let head = (pieces & piece::HEAD != 0).then(&mut next).transpose()?;
            let body = (pieces & piece::BODY != 0).then(&mut next).transpose()?;
            let trailers = (pieces & piece::TRAILERS != 0)
                .then(|| wire::read_pairs(next()?))
                .transpose()?;
            let whole = is_whole(pieces, arg);
            if let Some(head) = head {
                if let Some(protocol) = self.head(stream, whole, head)? {
                    return self.hand_over(&protocol, out);
                }
            }
            if let Some(body) = body {
                if self.hub.queue(stream, body, u64::MAX)? {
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
                if self.fast_mode() {
                    return self
                        .fast
                        .close(&mut self.mio, out, now, arg == close::REVOKED);
                }
                // REVOKED aborts in-flight responses immediately; other reasons drain gracefully.
                if arg == close::REVOKED {
                    self.hub.revoke();
                } else {
                    self.hub.close();
                }
                return finish(&mut self.mio, &self.hub, out, now, Call::Goodbye);
            }
            piece::RESET if self.fast_mode() => self.fast.abort(stream)?,
            piece::RESET => self.hub.reset(stream, arg)?,
            piece::REFUSE if self.fast_mode() => {
                let text = blobs.first().copied().unwrap_or_default();
                let status = refusal_status(arg)?;
                self.fast.refuse(stream, arg, status)?;
                if self.fast.drive(now, stream, (&[], None, text), true, out) {
                    return Ok(());
                }
            }
            piece::REFUSE => {
                self.refuse(stream, arg, blobs.first().copied().unwrap_or_default())?
            }
            piece::CONSUMED => {
                if !self.multiplex {
                    return Err(invalid(
                        "this session stated no S_MULTIPLEX: it takes no CONSUMED",
                    ));
                }
                self.hub.consumed(stream, credit)?;
            }
            piece::IDLE => {
                if stream != 0 || arg != 0 || credit != 0 || !blobs.is_empty() {
                    return Err(invalid(
                        "the idle notice is stream 0 with no argument, no credit and no entry",
                    ));
                }
                self.idle();
                return Ok(());
            }
            p if p & piece::IDLE != 0 => return Err(invalid("the idle notice comes alone")),
            _ => return Err(Fail::unsupported()),
        }
        if self.fast_mode() {
            return self.fast_emitted(now, out);
        }
        finish(&mut self.mio, &self.hub, out, now, Call::Emit)
    }

    fn fast_together(
        &mut self,
        now: u64,
        stream: u64,
        pieces: u32,
        arg: u32,
        blobs: &[&[u8]],
        out: &mut impl Put,
    ) -> Result<(), Fail> {
        let mut blobs = blobs.iter().copied();
        let mut next = || {
            blobs
                .next()
                .ok_or_else(|| invalid("a piece that carries bytes has no entry"))
        };
        let head_bytes = (pieces & piece::HEAD != 0).then(&mut next).transpose()?;
        let body_bytes = (pieces & piece::BODY != 0).then(&mut next).transpose()?;
        let trailers = (pieces & piece::TRAILERS != 0)
            .then(|| wire::read_pairs(next()?))
            .transpose()?;
        let whole = is_whole(pieces, arg);
        let mut head: &[u8] = &[];
        if let Some(bytes) = head_bytes {
            if self.fast.head(stream, whole, bytes)? {
                head = bytes;
            }
        }
        let mut body = None;
        let mut wrote_full = false;
        if let Some(bytes) = body_bytes {
            let (full, taken) = self.fast.queue(stream, bytes)?;
            if full {
                out.full(stream)?;
                wrote_full = true;
            }
            if taken {
                body = Some(bytes);
            }
        }
        if let Some(trailers) = trailers {
            self.fast.trailers(stream, trailers)?;
        }
        if pieces & piece::END != 0 || whole {
            self.fast.end(stream)?;
        }
        if self
            .fast
            .drive(now, stream, (head, body, &[]), !wrote_full, out)
        {
            return Ok(());
        }
        self.fast_emitted(now, out)
    }

    fn refuse(&mut self, stream: u64, arg: u32, text: &[u8]) -> Result<(), Fail> {
        // Validate status before stream lookup so invalid statuses always return R_INVALID.
        let status = refusal_status(arg)?;
        let mut st = self.hub.lock();
        st.known(stream)?;
        let unanswered = (arg & REFUSE_HEAD_SENT == 0)
            .then(|| st.served(stream).and_then(Option::take))
            .flatten();
        let Some(served) = unanswered else {
            drop(st);
            return self.hub.abort_refused(stream, arg);
        };
        // RFC 9113 §8.1.1: HTTP/2 responses to HEAD send HEADERS+END_STREAM with no DATA.
        let body = if st.h2_server && served.head_method {
            OutQueue::empty()
        } else {
            OutQueue::whole(Bytes::copy_from_slice(text))
        };
        st.body(stream, body);
        let mut resp = Response::new(OutBody::new(self.hub.clone(), stream, true));
        *resp.status_mut() = status;
        resp.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        if st.h2_server {
            st.handed(stream);
        } else {
            st.next_message(stream);
        }
        let held = st.engine_end(stream, true);
        let given = st.answer(stream, resp);
        drop(st);
        // Drop outside the hub lock so abandoned-response cleanup can re-lock safely.
        drop((held, given));
        Ok(())
    }

    // Hold bodiless responses (204/304/HEAD, or HTTP/1.1 content-length: 0) until END so callers
    // cannot observe completion before the engine sends END. On HTTP/2, content-length: 0 still allows trailers.
    fn head(&mut self, stream: u64, whole: bool, bytes: &[u8]) -> Result<Option<String>, Fail> {
        let mut st = self.hub.lock();
        st.known(stream)?;
        let mut head = wire::read_response_head(bytes)?;
        #[cfg(test)]
        crate::hub::cost::walked_out(2);
        if head.status == 101 {
            // Leftover capture begins after stream 1's head; later streams cannot safely upgrade.
            if stream != FIRST_STREAM {
                return Err(invalid(
                    "an upgrade is taken only on a conn's first request",
                ));
            }
            let offered = st
                .served(stream)
                .and_then(|s| s.as_ref())
                .filter(|s| !s.upgrade.is_empty())
                .ok_or_else(|| invalid("a 101 answers only a request that asked to upgrade"))?;
            let selected = upgrade_protocols(&head.headers);
            let protocol = if selected.is_empty() {
                offered.upgrade[0].clone()
            } else {
                selected
                    .into_iter()
                    .find(|p| offered.upgrade.contains(p))
                    .ok_or_else(|| invalid("a 101 must select a protocol offered by the request"))?
            };
            return Ok(Some(protocol));
        }
        let status = StatusCode::from_u16(head.status)
            .ok()
            .filter(|_| (200..=599).contains(&head.status))
            .ok_or_else(|| {
                invalid(
                    "a response head's status is outside 200..=599 (101 only answers an upgrade)",
                )
            })?;
        // Hyper 1.13 leaks its implicit chunked suffix into later Connection/Trailer groups; append explicitly.
        let te = http::header::TRANSFER_ENCODING;
        if !st.h2_server
            && head
                .headers
                .get_all(&te)
                .iter()
                .next_back()
                .is_some_and(|v| !h1::is_chunked(v.as_bytes()))
        {
            head.headers
                .try_append(te, HeaderValue::from_static("chunked"))
                .map_err(|_| invalid("too many HTTP header fields"))?;
        }
        let Some(slot) = st.served(stream) else {
            return Ok(None);
        };
        let Some(served) = slot.take() else {
            return Err(Fail::refused_because(
                refused::R_CONFLICT,
                "this stream's head was already sent",
            ));
        };
        let h2 = st.h2_server;
        let empty = head
            .headers
            .get(http::header::CONTENT_LENGTH)
            .is_some_and(|v| {
                let bytes = v.as_bytes();
                !bytes.is_empty() && bytes.iter().all(|byte| *byte == b'0')
            });
        let complete_alone = bodiless(status) || served.head_method || (!h2 && empty);
        let mut resp = Response::new(OutBody::new(self.hub.clone(), stream, true));
        *resp.status_mut() = status;
        *resp.headers_mut() = head.headers;
        if whole {
            st.body(stream, OutQueue::empty());
        } else if complete_alone {
            st.body(stream, OutQueue::empty());
            st.hold(stream, resp);
            return Ok(None);
        } else {
            st.body(stream, OutQueue::new(None));
        }
        if h2 {
            st.handed(stream);
        } else {
            st.next_message(stream);
        }
        let given = st.answer(stream, resp);
        drop(st);
        // Drop outside the hub lock so abandoned-response cleanup can re-lock safely.
        drop(given);
        Ok(None)
    }

    fn hand_over(&mut self, protocol: &str, out: &mut impl Put) -> Result<(), Fail> {
        if self.raw_overflow {
            return Err(Fail::failed_because(
                F_LIMIT,
                "upgrade leftover exceeds 64 KiB",
            ));
        }
        let raw = self
            .raw
            .take()
            .ok_or_else(|| invalid("an upgrade is taken only on a conn's first request"))?;
        if !raw.complete {
            return Err(invalid("the upgrade request's head is incomplete"));
        }
        out.upgrade(protocol)?;
        let leftover = &raw.leftover.0[..];
        if !leftover.is_empty() {
            out.leftover(leftover)?;
        }
        Ok(())
    }
}

#[cfg(test)]
impl ServerSession {
    pub(crate) fn fast_kept(&self) -> usize {
        self.fast.kept()
    }

    pub(crate) fn fast_held_at(&self) -> *const u8 {
        self.fast.held_at()
    }
}

#[cfg(test)]
#[path = "tests/abandonment_tests.rs"]
mod abandonment_tests;
