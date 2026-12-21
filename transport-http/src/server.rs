// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ROLE_SERVER: hyper's HTTP/2 server (ALPN `h2`, or a cleartext conn that opens with the preface) or its
//! HTTP/1.1 server (otherwise), chosen per conn by `serve`, run over a conn the engine accepted,
//! through `MemIo`. A request is a stream: its head is STREAM_HEAD, its body STREAM_BODY, its end STREAM_END;
//! the engine's `emit` pieces are the response. Routing, auth and every refusal decision are the engine's:
//! this side frames and unframes.
//!
//! THE SESSION, AS THE ENGINE SEES IT (transport 2.0):
//!
//! ```text
//!  begin                 -> SESSION, WIRE_PART(0, control)* (an h2 preface), WAKE_AT?
//!  ingest(bytes)         -> STREAM_HEAD, STREAM_BODY*, STREAM_TRAILERS?, STREAM_END | STREAM_RESET   (per request)
//!                           WIRE_PART*, WIRE_END*, STREAM_WRITABLE*, WAKE_AT?, CLOSE?
//!  emit(s, HEAD[|BODY][|TRAILERS][|END])
//!                        -> WIRE_PART(s, control)* the head, WIRE_PART(s, payload)* the body,
//!                           WIRE_END(s, END_FLUSH | END_SHUTDOWN, 0 | END_NO_BODY) once END is in and the
//!                           last unit has left; STREAM_FULL?; or UPGRADE, LEFTOVER? for a 101
//!  emit(s, RESET)        -> WIRE_PART* (an h2 RST_STREAM), WIRE_END(s, END_FAILED)
//!  emit(s, REFUSE)       -> a status response with the text (all control), WIRE_END(s, END_FLUSH);
//!                           head already sent: as RESET
//!  emit(s, CONSUMED)     -> WIRE_PART(0, control)* (an h2 WINDOW_UPDATE), multiplexing sessions only
//!  emit(0, CLOSE)        -> WIRE_PART(0, control)* (an h2 GOAWAY), WIRE_END(END_FAILED) per open stream, CLOSE
//! ```
//!
//! Stream numbers: an HTTP/1.1 request is numbered by this session from 1; an HTTP/2 request's number is its
//! wire stream identifier. Both only grow.

use std::future::Future;
use std::pin::{pin, Pin};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use busbar_plugin_sdk::fail::{failed::F_LIMIT, refused, Fail};
use busbar_plugin_sdk::memio::records::{piece, SessionRec};
use busbar_plugin_sdk::memio::{MemIo, MemStream};
use busbar_plugin_sdk::typed::transport::{close, piece::END_STREAM, piece::REFUSE_HEAD_SENT};
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use hyper::body::{Body as _, Incoming};
use hyper::rt::{Read as _, Timer as _, Write as _};
use zeroize::Zeroize;

use crate::fast::{grow_wiped, Fast};
use crate::hub::{
    finish, Aborted, Call, Event, Hub, OutBody, OutQueue, Served, Sink, FIRST_STREAM, H2_SESSION,
    RESET_PROTOCOL, RUN_BUDGET,
};
use crate::{h1, invalid, wire, Put};

/// v1.5.5's HTTP/1 header-read bound (`hardened_conn_builder`).
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// The streams an HTTP/2 conn may have open at once: hyper's own server default, stated here once.
pub(crate) const CONCURRENT_STREAMS: u32 = 200;
/// The most unread bytes kept for an upgrade, excluding the request head.
const RAW_MAX: usize = 64 * 1024;
/// What an HTTP/2 connection opens with (RFC 9113 §3.4).
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// The preface's request line, `PRI * HTTP/2.0`: only an HTTP/2 client sends it, so a conn whose first bytes are
/// this line and then go off the preface sent an invalid HTTP/2 connection preface (RFC 9113 §3.4), not HTTP/1.1.
const H2_PRI_LINE: usize = b"PRI * HTTP/2.0".len();

/// One accepted connection.
pub struct ServerSession {
    mio: MemIo,
    hub: Arc<Hub>,
    /// The listener's TLS carried the conn (its requests' scheme is https).
    tls: bool,
    /// The session stated S_MULTIPLEX: inbound windows reopen only by the engine's CONSUMED credit.
    multiplex: bool,
    /// TLS selected HTTP/1.1, including before the first request arrives.
    http1_only: bool,
    /// Only bytes after the first head are kept, while it might ask to upgrade.
    raw: Option<UpgradeCapture>,
    /// Capture overflow remains a limit failure until capture is no longer relevant.
    raw_overflow: bool,
    /// The last four bytes read, the latest lowest (`None`: none yet): whether what was read is whole
    /// messages, for the idle notice.
    tail: Option<u32>,
    /// The idle notice let go of hyper's connection, or a plain conn's `begin` made none: it is made by the
    /// next `ingest` or `timer`.
    retired: Option<Retired>,
    /// The HTTP/1.1 keep-alive fast path (SR6): it serves the conn while no hyper connection is up.
    fast: Fast,
    /// hyper's connection may have grown its read size (a read that filled it: an input of `FIRST_READ`
    /// bytes or more, or bytes that waited while a stream was open). Such a connection is let go only by
    /// the idle notice, as on hyper's path: one made again reads `FIRST_READ` first, and would split the
    /// next big request where the grown one does not.
    hyper_grows: bool,
    /// Test knob: every request goes to hyper (the golden every other path is compared with).
    #[cfg(test)]
    force_hyper: bool,
}

/// The bytes read after the upgrade request's head, bounded by RAW_MAX and wiped when freed.
struct Leftover(Vec<u8>);

impl Leftover {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Fail> {
        if self.0.len().saturating_add(bytes.len()) > RAW_MAX {
            return Err(Fail::failed_because(
                F_LIMIT,
                "upgrade leftover exceeds 64 KiB",
            ));
        }
        grow_wiped(&mut self.0, bytes.len());
        self.0.extend_from_slice(bytes);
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

    /// `false` means this is the cleartext HTTP/2 preface, or an invalid one after its `PRI * HTTP/2.0` line
    /// (no upgrade can follow either): discard capture immediately. Where the protocol is still to be chosen
    /// that conn is closed ([`Replayed::poll_protocol`]); on an `http1_only` conn hyper's HTTP/1.1 answers
    /// the `HTTP/2.0` request line with an error itself.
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

/// What making hyper's connection again needs ([`ServerSession::again`]).
#[derive(Clone, Copy)]
struct Retired {
    /// When hyper began waiting for the next head (its deadline less HEADER_READ_TIMEOUT); `None`: it waited
    /// for none (the conn had read no byte).
    since: Option<u64>,
    /// The conn has carried an HTTP/1.1 request: it speaks HTTP/1.1 only.
    http1: bool,
}

/// The four bytes that end a message head (`\r\n\r\n`), as [`tail_after`] keeps them.
const HEAD_END: u32 = u32::from_be_bytes(*b"\r\n\r\n");

/// The last four bytes of what was read, after `bytes` (not empty) followed `tail`.
fn tail_after(tail: u32, bytes: &[u8]) -> u32 {
    match bytes.last_chunk::<4>() {
        Some(last) => u32::from_be_bytes(*last),
        None => bytes
            .iter()
            .fold(tail, |kept, byte| (kept << 8) | u32::from(*byte)),
    }
}

/// Spawns hyper's connection. HTTP/1.1 lives in the task itself. HTTP/2 also
/// lets the hub poll the connection when stream tasks use up the run budget.
///
/// THE PROTOCOL is chosen here, once per connection, and only hyper's own HTTP/1.1 or HTTP/2 connection
/// serves it. `multiplex` (the listener's TLS negotiated `h2`): HTTP/2 from the first byte, so its SETTINGS
/// leave at `begin` and a peer that then speaks anything else is refused by HTTP/2 rather than served as
/// HTTP/1.1 on a session that stated multiplexing. `http1_only`: the conn already speaks HTTP/1.1 (hyper's
/// connection made again after the idle notice reads no protocol preface). Otherwise the first bytes say:
/// the HTTP/2 preface whole is HTTP/2, a byte off it (or the end of the conn) is HTTP/1.1, except after the
/// preface's whole `PRI * HTTP/2.0` line: that is an invalid HTTP/2 preface, and the conn is closed with nothing
/// written ([`Replayed::poll_protocol`]). First bytes that are still the preface's start when HEADER_READ_TIMEOUT
/// has passed close the conn the same way.
fn serve(mio: &mut MemIo, hub: &Arc<Hub>, tls: bool, multiplex: bool, http1_only: bool) {
    let (io, exec, timer) = (mio.io(), crate::hub::H2Exec(hub.clone()), mio.timer());
    // The conn's own end of the pipe, to shut it however hyper ended (CLOSE then follows the last byte).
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
                // Until its first bytes say the protocol, neither hyper's header timer nor HTTP/2 bounds the
                // conn: once it has read a byte that says none yet (a start of the HTTP/2 preface), it has
                // HEADER_READ_TIMEOUT to say it, then it is closed with nothing written. A conn that has read
                // nothing has no deadline, as before hyper's connection is made. The bound is this phase's own:
                // once the bytes say HTTP/1.1, hyper's header timer starts afresh for the head (so a head has
                // at most twice it).
                let mut deadline: Option<Pin<Box<dyn hyper::rt::Sleep>>> = None;
                let read = std::future::poll_fn(|cx| {
                    if !known {
                        known = true;
                        task_hub.conn(cx.waker());
                    }
                    // The CLOSE piece before the conn has said its protocol: no connection to end politely.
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
                    // The CLOSE piece: HTTP/1.1 closes once idle.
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
                // An invalid HTTP/2 connection preface is a connection error (RFC 9113 §3.4); before the
                // server's own preface the conn is closed without a GOAWAY, which §3.4 allows.
                Protocol::BadPreface => break 'served,
                Protocol::Http2 => {
                    io.h2 = Some(H2Read {
                        hub: task_hub.clone(),
                        preface: H2_PREFACE.len() - io.len,
                        frames: crate::hub::Frames::default(),
                        bytes: vec![0; 8192].into_boxed_slice(),
                        unread: 0..0,
                        yield_head: false,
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
        // However hyper ended (a timed-out head and a protocol error end it without a shutdown), nothing
        // reads or writes this conn again: the conn is shut, and the answer that carries its last
        // byte says CLOSE.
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

/// The protocol an accepted conn speaks, chosen once ([`serve`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Protocol {
    Http1,
    Http2,
    /// `PRI * HTTP/2.0`, then off the preface: an invalid HTTP/2 connection preface.
    BadPreface,
}

/// Hyper moves a CONNECT's RecvStream into its upgrade machinery, leaving
/// no wire ID on Incoming. Give h2 one new header block at a time so the
/// service always sees the exact ID, including skipped and rejected streams.
/// The bounded lookahead is wiped as it leaves, just like the MemIo pipe.
struct H2Read {
    hub: Arc<Hub>,
    preface: usize,
    frames: crate::hub::Frames,
    bytes: Box<[u8]>,
    unread: std::ops::Range<usize>,
    yield_head: bool,
}

impl H2Read {
    fn poll_read(
        &mut self,
        io: &mut MemStream,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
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
        let take = match self.frames.feed(frames, &mut self.hub.lock(), false) {
            Some(end) => {
                self.yield_head = true;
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

/// The conn's byte pipe for hyper, with the bytes read to choose its protocol put back in front of it. Those
/// bytes (a request line's start may carry a credential) sit in one block of their own that never moves, and
/// are wiped once hyper has read them and when the pipe goes.
struct Replayed {
    io: MemStream,
    h2: Option<H2Read>,
    /// The first bytes, read by [`Replayed::poll_protocol`] only (`None`: none were read to choose).
    first: Option<Box<[u8; H2_PREFACE.len()]>>,
    /// How many of `first` hyper has read back.
    at: usize,
    /// How many of `first` were read.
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

    /// Reads the conn's first bytes until they say its protocol: the HTTP/2 preface whole (RFC 9113 §3.4) is
    /// HTTP/2; a byte off the preface, or the end of the conn, is HTTP/1.1, unless the preface's whole
    /// `PRI * HTTP/2.0` line came first: that is an invalid HTTP/2 preface ([`Protocol::BadPreface`]). Every
    /// byte read is given to hyper first, as if unread.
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
            // Where the bytes went off the preface (the end of the conn is off it at `from`).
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

/// The first token of an `upgrade:` value, lowercased (`websocket`).
fn upgrade_protocol(value: &HeaderValue) -> Option<String> {
    let text = value.to_str().ok()?;
    let token = text.split(',').next()?.split('/').next()?.trim();
    (!token.is_empty()).then(|| token.to_ascii_lowercase())
}

/// hyper's service for the conn: every request becomes a stream told to the engine, and waits for its answer.
struct Accept {
    hub: Arc<Hub>,
    tls: bool,
    multiplex: bool,
}

/// The engine's answer to one request, taken from the stream's own record ([`State::take_answer`]): no
/// channel is made per request. Dropped before it took the answer (hyper gave the request up), it says so,
/// and an answer given later is dropped, which tells the engine.
///
/// [`State::take_answer`]: crate::hub::State::take_answer
enum Answered {
    /// The request was announced to the engine and waits for its answer.
    Pending {
        hub: Arc<Hub>,
        stream: u64,
        /// The answer was taken, or the stream ended without one: nothing is left to give up.
        over: bool,
    },
    /// A framer-generated `400 Bad Request` (`Connection: close`), answered directly without
    /// opening an engine stream (RFC 9112 §3.2 `Host` cardinality violations).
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
        // A request with a body asks no upgrade: the bytes kept after its head start with that body, which
        // hyper decodes for the engine, so a 101 would hand the same bytes on again as LEFTOVER.
        let upgrade = if end {
            parts
                .headers
                .get(http::header::UPGRADE)
                .and_then(upgrade_protocol)
        } else {
            None
        };
        let served = Served {
            upgrade,
            head_method: parts.method == Method::HEAD,
        };
        // Two walks of the head: hyper parsed its bytes into parts, and the parts are written as records.
        #[cfg(test)]
        crate::hub::cost::walked_in(2);
        let parts = Box::new(parts);
        let wire_stream = body.wire_stream();
        let id = {
            let mut st = self.hub.lock();
            let asks = served.upgrade.is_some();
            // One speaker when a body follows: the task that reads it.
            let id = match parts.version {
                http::Version::HTTP_2 => {
                    let wire = wire_stream.unwrap_or(st.request_wire);
                    st.h2 = true;
                    st.h2_server = true;
                    let id = u64::from(wire);
                    st.open_at(id, None, Some(served), u32::from(!end));
                    id
                }
                _ => st.open(None, Some(served), u32::from(!end)),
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

/// An inbound body, frame by frame, as events (a request's on the accepted side, a response's on a dial).
///
/// `credit`: the session multiplexes. The far end's window for this stream is then reopened only by the
/// credit the engine gives (`emit(CONSUMED)`), never by handing the engine a piece: what the engine can be
/// made to hold of this stream is bounded by the stream window the session stated. The task stays until the
/// engine has taken every byte it was handed (or ended the stream), so the connection's window is exact too.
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
    // Bytes handed to the engine and not yet credited back.
    let mut owed: u64 = 0;
    loop {
        let next = std::future::poll_fn(|cx| {
            if credit {
                match hub.take_credit(id, cx.waker()) {
                    // The engine ended the stream: nothing more is owed.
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
                        if let Ok(pairs) = wire::pairs(&trailers) {
                            hub.tell(Event::Trailers { stream: id, pairs });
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

/// A refusal's status (the low 16 bits of its argument), checked before the stream is looked up.
fn refusal_status(arg: u32) -> Result<StatusCode, Fail> {
    u16::try_from(arg & 0xFFFF)
        .ok()
        .filter(|s| (400..=599).contains(s))
        .and_then(|s| StatusCode::from_u16(s).ok())
        .ok_or_else(|| invalid("a refusal's status is outside 400..=599"))
}

/// A status that never carries a body: its head is a whole message.
fn bodiless(status: StatusCode) -> bool {
    status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED
}

impl ServerSession {
    /// `begin` for a conn the engine accepted: serve it. The answer is the SESSION record and hyper's
    /// preface (an h2 SETTINGS frame) as parts on stream 0.
    ///
    /// `alpn` is what the listener's TLS negotiated. The session multiplexes only when that is `h2`: a
    /// cleartext conn that then opens with the HTTP/2 preface is served, and the engine bounds it by not
    /// reading the socket (exact for the conn as a whole), since no window was stated for it at `begin`.
    ///
    /// Only a multiplexing conn is served at once (its preface leaves with this answer, and its connection
    /// is never let go). Any other conn holds no hyper connection until its first byte: it begins as the idle
    /// notice leaves a conn that has read nothing, and `ingest` (or `timer`) makes the connection.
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
            hyper_grows: false,
            #[cfg(test)]
            force_hyper: false,
        })
    }

    /// Test knob: this session serves every request with hyper, as every session did before the fast path.
    #[cfg(test)]
    pub(crate) fn hyper_only(mut self) -> Self {
        self.force_hyper = true;
        self
    }

    /// The host's wall clock for the call about to run (`HostExt::now_s`, Unix seconds): the `date` the fast
    /// path writes on an answer head that states none, where hyper (whose own `date` stays on for its
    /// connections) would write it. Never the OS clock: the plugin reads no clock itself.
    pub(crate) fn wall(&mut self, second: u64) {
        self.fast.wall = second;
    }

    /// The idle notice (E_IDLE): an HTTP/1.1 conn between messages lets go of hyper's connection (the
    /// builder, hyper's h1 connection with its read and write buffers, the service and the serving task:
    /// [`MemIo::retire_tasks`]) and of the bytes it kept for an upgrade, wiped, and makes it again when
    /// bytes next arrive ([`ServerSession::again`]). Nothing is answered.
    ///
    /// Anything else keeps what it has: an HTTP/2 conn (its settings and header tables live in the
    /// connection), a stream still open or owed a record, a byte not yet read or written, a goodbye under
    /// way, and any conn whose bytes so far may not be whole messages. They are whole when none has
    /// arrived, or when the conn has carried a request and the last four bytes read end a head (a
    /// request's own, or a chunked body's last chunk and trailers): a head hyper has read part of never
    /// ends so, and one it has read whole is a stream. A conn whose last message ended in a body of stated
    /// length keeps its connection, since whether hyper read past that body cannot be told from here.
    fn idle(&mut self) {
        if self.fast_mode() {
            self.fast.idle();
            return;
        }
        self.retire();
    }

    /// The fast path serves this conn now (SR6): no hyper connection is up and the conn is not HTTP/2.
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

    /// Lets go of hyper's connection between messages, on the idle notice's conditions ([`Self::idle`]):
    /// `true` when it was let go. The fast path then serves the conn, its numbering and the next head's
    /// deadline where hyper's stood.
    fn retire(&mut self) -> bool {
        if self.retired.is_some() || self.multiplex {
            return false;
        }
        let (since, http1, highest) = {
            let mut st = self.hub.lock();
            let carried = st.carried();
            let whole = if carried {
                self.tail == Some(HEAD_END)
            } else {
                self.tail.is_none()
            };
            if st.h2_server
                || !st.quiet()
                || !whole
                || self.hub.closing.load(Ordering::Acquire)
                || !self.mio.is_settled()
            {
                return false;
            }
            // Between messages hyper's one sleep is the next head's deadline (HEADER_READ_TIMEOUT after it
            // began waiting); a conn that has read no byte has none.
            let timeout = u64::try_from(HEADER_READ_TIMEOUT.as_nanos()).unwrap_or(u64::MAX);
            let since = self.mio.next_wake().map(|at| at.saturating_sub(timeout));
            st.shrink();
            (since, carried, st.highest())
        };
        if http1 {
            // An upgrade is taken only on the first request, which is over.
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

    /// Makes hyper's connection again after the idle notice let it go, as it was: HTTP/1.1 only when ALPN
    /// selected it or the conn has carried an HTTP/1.1 request, and waiting
    /// for the next head since the time hyper began to. hyper states that deadline from its timer's now at
    /// its first poll, so that poll is run at that time: the notice moves no deadline.
    fn again(&mut self, retired: Retired) {
        // Only a conn that speaks HTTP/1.1 was waiting for a head: protocol detection (and its deadline)
        // never starts at a past `since`.
        debug_assert!(retired.since.is_none() || retired.http1);
        self.hyper_grows = false;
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

    /// The streams this conn still holds a record for.
    #[cfg(test)]
    pub(crate) fn streams(&self) -> usize {
        self.hub.lock().streams() + self.fast.open_count()
    }

    /// The bytes the fast path holds, unread, while a stream is open (test probe).
    #[cfg(test)]
    pub(crate) fn fast_held(&self) -> usize {
        self.fast.held_len()
    }

    /// Who holds the conn's shared state: the session itself, and while hyper's connection is up its serving
    /// task, its service and its label sink.
    #[cfg(test)]
    pub(crate) fn holders(&self) -> usize {
        Arc::strong_count(&self.hub)
    }

    /// Bytes from the conn (empty = EOF). Row 18: TAKEN is stated by the trait method (lib.rs), not here.
    pub(crate) fn ingest(
        &mut self,
        now: u64,
        bytes: &[u8],
        out: &mut impl Put,
    ) -> Result<(), Fail> {
        if !self.multiplex && !self.forced_hyper() {
            if self.retired.is_some() {
                return self.fast_ingest(now, bytes, out);
            }
            // hyper serves the conn. Between messages, a request the fast path takes whole lets hyper's
            // connection go first, on the idle notice's conditions, and is served without it.
            if !self.hyper_grows && self.tail.is_none_or(|t| t == HEAD_END) {
                if let Some(req) = h1::parse_request(bytes) {
                    if self.retire() {
                        self.read_tail(bytes);
                        return self.fast_take(now, bytes, &req, out, Call::Ingest);
                    }
                }
            }
        }
        self.read_tail(bytes);
        self.hyper_ingest(now, bytes, false, false, Call::Ingest, out)
    }

    /// The last four bytes read, after `bytes`.
    fn read_tail(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.tail = Some(tail_after(self.tail.unwrap_or(0), bytes));
        }
    }

    /// The fast path's `ingest`: one message at a time ([`crate::fast`]).
    fn fast_ingest(&mut self, now: u64, bytes: &[u8], out: &mut impl Put) -> Result<(), Fail> {
        self.read_tail(bytes);
        if self.fast.over {
            return self.fast.finish(&mut self.mio, out, now, Call::Ingest);
        }
        if self.fast.in_message() || self.fast.has_pending() {
            // Read once the message in flight is whole.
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
            // The far end shut between messages: hyper reads the end, and the conn is over.
            f.eof = true;
            f.over = true;
            return f.finish(&mut self.mio, out, now, Call::Ingest);
        }
        match h1::parse_request(bytes) {
            Some(req) => self.fast_take(now, bytes, &req, out, Call::Ingest),
            None => self.fall_back(now, bytes, false, false, Call::Ingest, out),
        }
    }

    /// Serves `req`, read whole from `bytes`, as the conn's next stream, in the answer to `call`.
    fn fast_take(
        &mut self,
        now: u64,
        bytes: &[u8],
        req: &h1::Request,
        out: &mut impl Put,
        call: Call,
    ) -> Result<(), Fail> {
        // A request the fast path takes asks no upgrade: nothing is kept for one.
        self.raw = None;
        self.raw_overflow = false;
        self.fast.take(
            bytes,
            req,
            self.tls,
            call != Call::Ingest,
            !self.mio.is_settled(),
            out,
        )?;
        // take already attempted the fresh records. Retry the suffix on the next call.
        self.fast
            .finish_output(&mut self.mio, out, now, call, false)
    }

    /// The end of a fast `emit`: when its message became whole and bytes wait, they are read in this call,
    /// as hyper's dispatcher reads them the moment it is between messages.
    fn fast_emitted(&mut self, now: u64, out: &mut impl Put) -> Result<(), Fail> {
        if self.fast.ready_for_next() {
            return self.fast_next(now, out, Call::Emit);
        }
        self.fast.finish(&mut self.mio, out, now, Call::Emit)
    }

    /// Reads what arrived while the last message was in flight: a request the fast path takes, or hyper's.
    fn fast_next(&mut self, now: u64, out: &mut impl Put, call: Call) -> Result<(), Fail> {
        let eof = self.fast.eof;
        if self.fast.take_piped() {
            // Past hyper's read bound: the bytes (and the end, if it came) are in the pipe, for hyper.
            return self.fall_back(now, &[], eof, true, call, out);
        }
        let read = self.fast.take_pending();
        let answer = match h1::parse_request(&read) {
            Some(req) => self.fast_take(now, &read, &req, out, call),
            None => self.fall_back(now, &read, eof, false, call, out),
        };
        self.fast.wipe_pending(read);
        answer
    }

    /// The conn goes to hyper, made as the idle notice's next byte makes it: numbered after the fast
    /// path's streams, waiting for its next head since the fast path began to, and holding each stream
    /// whose end mark has not left. `fed`: the bytes (and the end, if it came) are in the conn's byte pipe
    /// already ([`Fast::hold`] past hyper's bound).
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
            // What the fast path owes has no room in this answer: the bytes are read once it has left.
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
        let highest = self.fast.highest;
        if let Some(retired) = self.retired.as_mut() {
            retired.since = self.fast.since;
            retired.http1 |= highest > 0;
        }
        let (events, wires) = self.fast.owed();
        self.hub.lock().adopt(highest, events, Vec::new(), wires);
        self.fast.hand_over();
        // The bytes were counted into the tail as they arrived.
        self.hyper_ingest(now, bytes, eof, fed, call, out)
    }

    /// hyper's `ingest`: `eof` follows `bytes`; `fed`: they are in the conn's byte pipe already; `call`:
    /// the call whose answer this is (an `emit` whose message became whole hands the conn over too).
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
        if fed || bytes.len() >= h1::FIRST_READ || !self.hub.lock().quiet() {
            self.hyper_grows = true;
        }
        if !fed {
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

    /// The conn's own timer. A conn the idle notice let go of makes hyper's connection again first: the
    /// call is the next head's deadline, which that connection then reaches as hyper would have.
    pub(crate) fn timer(&mut self, now: u64, out: &mut impl Put) -> Result<(), Fail> {
        if self.fast_mode() {
            let http1 = self.retired.is_some_and(|r| r.http1);
            let f = &mut self.fast;
            if f.ready_for_next() {
                return self.fast_next(now, out, Call::Ingest);
            }
            // As hyper's connection made again by this call: its header timer runs, and may be due.
            f.arm(now, http1 || f.highest > 0);
            f.overdue(now);
            return f.finish(&mut self.mio, out, now, Call::Ingest);
        }
        if let Some(retired) = self.retired.take() {
            self.again(retired);
        }
        finish(&mut self.mio, &self.hub, out, now, Call::Ingest)
    }

    /// The engine's pieces for one stream: a set in the fixed order HEAD, BODY, TRAILERS, END with one entry
    /// of `blobs` per piece present that carries bytes (HEAD, BODY, TRAILERS); or RESET, REFUSE (one blob:
    /// the text), CONSUMED or CLOSE alone. `arg`: HEAD's flags when HEAD is present, else the lone piece's
    /// argument (RESET's code, REFUSE's status, CLOSE's reason). `credit`: CONSUMED's byte count. The END
    /// piece's own (empty) entry, when the engine sends one, is not read.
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
            // `arg` is the head's flags only when no BODY travels with it (then it is the body's
            // message flags). A head is the whole message when it travels with END and nothing
            // between, or alone under END_STREAM: the engine stating the end with the head, which is
            // its END piece said the older way.
            let whole = pieces == (piece::HEAD | piece::END)
                || (pieces == piece::HEAD && arg & END_STREAM != 0);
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
                    // As on hyper's path: close::REVOKED ends the conn at once, any other reason lets the
                    // message in flight finish.
                    return self
                        .fast
                        .close(&mut self.mio, out, now, arg == close::REVOKED);
                }
                // close::REVOKED: the conn's credential or grant is gone, so nothing in flight may finish.
                // Any other reason (CR_DRAIN) lets an answer being written finish.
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
                self.fast.drive(now, stream, &[], None, text);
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
                // Answered with no record.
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

    /// A set of pieces on the fast path, in the order and with the checks of the set on hyper's ([`Self::emit`]),
    /// then framed as hyper's run at the end of the call frames it ([`Fast::drive`]).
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
        let whole = pieces == (piece::HEAD | piece::END)
            || (pieces == piece::HEAD && arg & END_STREAM != 0);
        let mut head: &[u8] = &[];
        if let Some(bytes) = head_bytes {
            if self.fast.head(stream, whole, bytes)? {
                head = bytes;
            }
        }
        let mut body = None;
        if let Some(bytes) = body_bytes {
            let (full, taken) = self.fast.queue(stream, bytes)?;
            if full {
                out.full(stream)?;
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
        self.fast.drive(now, stream, head, body, &[]);
        self.fast_emitted(now, out)
    }

    /// REFUSE: a status response with the text as its body when no head has gone out, else an abort. The
    /// refusal is the engine's whole input for the response: no END follows, and its text is not a body the
    /// engine gave (every byte of it is control).
    fn refuse(&mut self, stream: u64, arg: u32, text: &[u8]) -> Result<(), Fail> {
        // The argument is checked before the stream is looked up (a status outside 400..=599 is R_INVALID
        // whatever the stream).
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
        // HTTP/2 writes no DATA for an answer to HEAD (RFC 9113 §8.1.1): the refusal leaves as HEADERS with
        // END_STREAM. HTTP/1.1's serializer drops the body of an answer to HEAD itself.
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
        // A request hyper already gave up on takes no answer: the response drops here, with the lock
        // released, which tells the engine.
        drop((held, given));
        Ok(())
    }

    /// HEAD: send the response head to hyper. `Some(protocol)` = a 101 on the conn's first request, which
    /// asked to upgrade: nothing is sent, the conn is handed over. `whole`: the head is the whole message.
    ///
    /// RULE L8. A head that is complete by itself (204, 304, an answer to HEAD, a stated length
    /// of 0) would let the caller treat the answer as complete before the engine's END piece. Unless the
    /// engine said the head is the whole message, such a head is kept until END. On HTTP/2 a length of zero alone
    /// still permits trailers, but HEAD, 204 and 304 complete with the headers.
    fn head(&mut self, stream: u64, whole: bool, bytes: &[u8]) -> Result<Option<String>, Fail> {
        let mut st = self.hub.lock();
        st.known(stream)?;
        let mut head = wire::read_response_head(bytes)?;
        // Two walks of the head: its records read into a map, and the map encoded by hyper.
        #[cfg(test)]
        crate::hub::cost::walked_out(2);
        if head.status == 101 {
            // The kept bytes start at the first request's head: a later request's 101 would hand the
            // next owner that request itself as LEFTOVER.
            if stream != FIRST_STREAM {
                return Err(invalid(
                    "an upgrade is taken only on a conn's first request",
                ));
            }
            return st
                .served(stream)
                .and_then(|s| s.as_ref()?.upgrade.clone())
                .map(Some)
                .ok_or_else(|| invalid("a 101 answers only a request that asked to upgrade"));
        }
        let status = StatusCode::from_u16(head.status)
            .ok()
            .filter(|_| (200..=599).contains(&head.status))
            .ok_or_else(|| {
                invalid(
                    "a response head's status is outside 200..=599 (101 only answers an upgrade)",
                )
            })?;
        // Hyper 1.13 carries its implicit chunked suffix into later Connection and Trailer
        // groups. Make the final coding explicit so only Transfer-Encoding gets the suffix.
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
            // Kept until END; the body pieces of such a message are counted and dropped in `Hub::queue`.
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
        // A request hyper already gave up on takes no answer: the response drops here, with the lock
        // released, which tells the engine.
        drop(given);
        Ok(None)
    }

    /// Answers UPGRADE and LEFTOVER: the bytes read after the upgrade request's head. The conn's next owner is
    /// another transport, which serves the upgraded exchange as its stream 1 and writes the 101; this session
    /// writes nothing for it and states no end (the stream's delivery entry moves with the conn).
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
#[path = "tests/abandonment_tests.rs"]
mod abandonment_tests;
