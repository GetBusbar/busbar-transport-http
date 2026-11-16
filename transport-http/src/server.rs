// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ROLE_SERVER: hyper's auto server (h2 by preface, HTTP/1.1 otherwise) run over a conn core accepted, through
//! `MemIo`. A request is a stream: its head is STREAM_HEAD, its body STREAM_BODY, its end STREAM_END; core's
//! `emit` pieces are the response. Routing, auth and every refusal decision are core's (IF §8.7, §12.27): this
//! side frames and unframes.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::kinds::transport::transport::{tag, E_REFUSE_HEAD_SENT, SH_END_STREAM};
use busbar_plugin_abi::memio::MemIo;
use busbar_plugin_abi::records::{Out, Writer};
use bytes::Bytes;
use http::{HeaderValue, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body as _, Incoming};
use hyper_util::server::conn::auto;
use zeroize::Zeroize;

use crate::hub::{finish, Call, Event, Hub, OutBody, OutQueue, Served, RESET_PROTOCOL};
use crate::wire;

/// v1.5.5's HTTP/1 header-read bound (`hardened_conn_builder`).
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// The most bytes kept to hand an upgrade's unread bytes over (a head is far smaller).
const RAW_MAX: usize = 64 * 1024;
/// What an HTTP/2 connection opens with (RFC 9113 §3.4).
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

type ConnResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

/// hyper's served connection, which can be asked to close gracefully.
trait Conn: Future<Output = ConnResult> + Send {
    /// hyper-util's `graceful_shutdown`: HTTP/1.1 closes once idle; HTTP/2 says GOAWAY.
    fn shut(self: Pin<&mut Self>);
}

struct Wrapped<C> {
    c: Pin<Box<C>>,
    shut: fn(Pin<&mut C>),
}

impl<C: Future<Output = ConnResult> + Send> Future for Wrapped<C> {
    type Output = ConnResult;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<ConnResult> {
        self.get_mut().c.as_mut().poll(cx)
    }
}

impl<C: Future<Output = ConnResult> + Send> Conn for Wrapped<C> {
    fn shut(self: Pin<&mut Self>) {
        let this = self.get_mut();
        (this.shut)(this.c.as_mut());
    }
}

type SharedConn = Arc<Mutex<Option<Pin<Box<dyn Conn>>>>>;

/// One accepted connection.
pub struct ServerSession {
    mio: MemIo,
    hub: Arc<Hub>,
    conn: SharedConn,
    /// The bytes read since the conn opened, kept only while the first request might ask to upgrade.
    raw: Option<Vec<u8>>,
}

/// The first token of an `upgrade:` value, lowercased (`websocket`).
fn upgrade_protocol(value: &HeaderValue) -> Option<String> {
    let text = value.to_str().ok()?;
    let token = text.split(',').next()?.split('/').next()?.trim();
    (!token.is_empty()).then(|| token.to_ascii_lowercase())
}

/// One request, from its arrival to core's answer.
async fn serve(
    hub: Arc<Hub>,
    tls: bool,
    req: http::Request<Incoming>,
) -> Result<Response<OutBody>, crate::hub::Aborted> {
    let (parts, body) = req.into_parts();
    let end = body.is_end_stream();
    let head = wire::request_head(&parts, tls).map_err(|_| crate::hub::Aborted)?;
    let upgrade = parts
        .headers
        .get(http::header::UPGRADE)
        .and_then(upgrade_protocol);
    let (tx, rx) = futures_channel::oneshot::channel();
    let id = {
        let mut st = hub.lock();
        let id = st.next;
        st.next += 1;
        if upgrade.is_none() {
            st.recording = false;
        }
        st.served.insert(
            id,
            Served {
                respond: Some(tx),
                upgrade,
            },
        );
        st.events.push_back(Event::Head {
            stream: id,
            end,
            head: head.as_bytes().to_vec(),
        });
        id
    };
    if !end {
        let pump_hub = hub.clone();
        hyper::rt::Executor::execute(&hub.exec, pump(pump_hub, id, body));
    }
    rx.await.map_err(|_| crate::hub::Aborted)
}

/// The request body, frame by frame, as events.
pub(crate) async fn pump(hub: Arc<Hub>, id: u64, mut body: Incoming) {
    loop {
        match body.frame().await {
            Some(Ok(frame)) => match frame.into_data() {
                Ok(bytes) => {
                    if !bytes.is_empty() {
                        hub.push(Event::Body { stream: id, bytes });
                    }
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        if let Ok(pairs) = wire::pairs(&trailers) {
                            hub.push(Event::Trailers {
                                stream: id,
                                pairs: pairs.as_bytes().to_vec(),
                            });
                        }
                    }
                }
            },
            Some(Err(_)) => {
                hub.push(Event::Reset {
                    stream: id,
                    code: RESET_PROTOCOL,
                });
                return;
            }
            None => {
                hub.push(Event::End(id));
                return;
            }
        }
    }
}

impl ServerSession {
    /// `begin` for a conn core accepted: serve it, writing hyper's preface (an h2 SETTINGS frame) as WRITE.
    pub fn begin(tls: bool, now: u64, out: &mut Out<'_>) -> Result<ServerSession, Fail> {
        let mut mio = MemIo::new();
        let hub = Hub::new(mio.executor());
        let service_hub = hub.clone();
        let service = hyper::service::service_fn(move |req: http::Request<Incoming>| {
            serve(service_hub.clone(), tls, req)
        });
        let timer = mio.timer();
        let mut builder = auto::Builder::new(mio.executor());
        builder
            .http1()
            // Preserve responses and pending admission when the peer closes only its write side. Hyper still
            // rejects EOF before a declared request body is complete.
            .half_close(true)
            .timer(timer.clone())
            .header_read_timeout(HEADER_READ_TIMEOUT);
        builder.http2().timer(timer);
        let served = builder.serve_connection(mio.io(), service).into_owned();
        let conn: SharedConn = Arc::new(Mutex::new(Some(Box::pin(Wrapped {
            c: Box::pin(served),
            shut: |c| c.graceful_shutdown(),
        }))));
        let task_conn = conn.clone();
        mio.spawn(async move {
            std::future::poll_fn(move |cx| {
                let mut slot = task_conn.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(c) = slot.as_mut() else {
                    return Poll::Ready(());
                };
                match c.as_mut().poll(cx) {
                    Poll::Ready(_) => {
                        *slot = None;
                        Poll::Ready(())
                    }
                    Poll::Pending => Poll::Pending,
                }
            })
            .await;
        });
        finish(&mut mio, &hub, out, now, Call::Begin)?;
        Ok(ServerSession {
            mio,
            hub,
            conn,
            raw: Some(Vec::new()),
        })
    }

    /// Bytes from the conn (empty = EOF).
    pub fn ingest(&mut self, now: u64, bytes: &[u8], out: &mut Out<'_>) -> Result<(), Fail> {
        self.record(bytes);
        self.mio.feed(bytes);
        finish(&mut self.mio, &self.hub, out, now, Call::Ingest)
    }

    /// The conn's own timer.
    pub fn timer(&mut self, now: u64, out: &mut Out<'_>) -> Result<(), Fail> {
        finish(&mut self.mio, &self.hub, out, now, Call::Ingest)
    }

    fn record(&mut self, bytes: &[u8]) {
        if !self.hub.lock().recording {
            if let Some(mut raw) = self.raw.take() {
                raw.zeroize();
            }
            return;
        }
        if let Some(raw) = self.raw.as_mut() {
            raw.extend_from_slice(bytes);
            if raw.len() > RAW_MAX || raw.starts_with(H2_PREFACE) {
                raw.zeroize();
                self.raw = None;
            }
        }
    }

    /// One of core's pieces of a response (or `E_CLOSE`, the goodbye).
    pub fn emit(
        &mut self,
        now: u64,
        stream: u64,
        piece: u32,
        arg: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        use busbar_plugin_abi::kinds::transport::transport::{
            E_BODY, E_CLOSE, E_END, E_HEAD, E_REFUSE, E_RESET, E_TRAILERS,
        };
        match piece {
            E_CLOSE => {
                let mut slot = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(c) = slot.as_mut() {
                    c.as_mut().shut();
                }
            }
            E_HEAD => {
                if let Some(upgraded) = self.head(stream, arg, bytes)? {
                    return self.hand_over(upgraded, out);
                }
            }
            E_BODY => {
                self.known(stream)?;
                if self.hub.queue(stream, bytes, u64::MAX)? {
                    out.put_pod(
                        tag::STREAM_FULL,
                        &busbar_plugin_abi::kinds::transport::transport::StreamFlow { stream },
                    )?;
                }
            }
            E_TRAILERS => {
                self.known(stream)?;
                self.hub.trailers(stream, wire::read_pairs(bytes)?);
            }
            E_END => {
                self.known(stream)?;
                self.hub.end(stream);
            }
            E_RESET => {
                self.known(stream)?;
                self.reset(stream);
            }
            E_REFUSE => {
                // The argument is checked before the stream is looked up (C-TRANSPORT-REFUSE: a status outside
                // 400..=599 is R_INVALID whatever the stream).
                if !(400..=599).contains(&(arg & 0xFFFF)) {
                    return Err(Fail::refused_because(
                        refused::R_INVALID,
                        "a refusal's status is outside 400..=599",
                    ));
                }
                self.known(stream)?;
                self.refuse(stream, arg, bytes)?;
            }
            _ => return Err(Fail::unsupported()),
        }
        let call = if piece == E_CLOSE {
            Call::Goodbye
        } else {
            Call::Emit
        };
        finish(&mut self.mio, &self.hub, out, now, call)
    }

    fn known(&self, stream: u64) -> Result<(), Fail> {
        if self.hub.known(stream) {
            Ok(())
        } else {
            Err(Fail::refused_because(
                refused::R_NOT_FOUND,
                "no such stream on this conn",
            ))
        }
    }

    /// Core ended the stream: a response in flight is aborted on the wire, one not begun is dropped (hyper
    /// resets or closes).
    fn reset(&mut self, stream: u64) {
        let mut st = self.hub.lock();
        if let Some(served) = st.served.get_mut(&stream) {
            served.respond = None;
        }
        drop(st);
        self.hub.abort(stream);
    }

    /// `E_REFUSE`: a status response with the text as its body when no head has gone out, else an abort.
    fn refuse(&mut self, stream: u64, arg: u32, text: &[u8]) -> Result<(), Fail> {
        let status = arg & 0xFFFF;
        let head_sent = arg & E_REFUSE_HEAD_SENT != 0;
        if !(400..=599).contains(&status) {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "a refusal's status is outside 400..=599",
            ));
        }
        let respond = {
            let mut st = self.hub.lock();
            st.served.get_mut(&stream).and_then(|s| s.respond.take())
        };
        match respond {
            Some(respond) if !head_sent => {
                let code = StatusCode::from_u16(u16::try_from(status).unwrap_or(500))
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                self.hub
                    .lock()
                    .outs
                    .insert(stream, OutQueue::whole(Bytes::copy_from_slice(text)));
                let mut resp = Response::new(OutBody::new(self.hub.clone(), stream, true));
                *resp.status_mut() = code;
                resp.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                let _ = respond.send(resp);
            }
            _ => self.hub.abort(stream),
        }
        Ok(())
    }

    /// `E_HEAD`: send the response head to hyper. `Some(protocol)` = a 101 on a stream whose request asked to
    /// upgrade: nothing is sent, the conn is handed over.
    fn head(&mut self, stream: u64, arg: u32, bytes: &[u8]) -> Result<Option<String>, Fail> {
        self.known(stream)?;
        let head = wire::read_response_head(bytes)?;
        if head.status == 101 {
            let st = self.hub.lock();
            let protocol = st.served.get(&stream).and_then(|s| s.upgrade.clone());
            drop(st);
            return protocol.map(Some).ok_or_else(|| {
                Fail::refused_because(
                    refused::R_INVALID,
                    "a 101 answers only a request that asked to upgrade",
                )
            });
        }
        if !(200..=599).contains(&head.status) {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "a response head's status is outside 200..=599 (101 only answers an upgrade)",
            ));
        }
        let respond = {
            let mut st = self.hub.lock();
            let Some(served) = st.served.get_mut(&stream) else {
                return Ok(None);
            };
            let Some(respond) = served.respond.take() else {
                return Err(Fail::refused_because(
                    refused::R_CONFLICT,
                    "this stream's head was already sent",
                ));
            };
            let queue = if arg & SH_END_STREAM != 0 {
                OutQueue::empty()
            } else {
                OutQueue::new(None)
            };
            st.outs.insert(stream, queue);
            respond
        };
        let mut resp = Response::new(OutBody::new(self.hub.clone(), stream, true));
        *resp.status_mut() = StatusCode::from_u16(head.status).map_err(|_| {
            Fail::refused_because(refused::R_INVALID, "a response head's status is not valid")
        })?;
        *resp.headers_mut() = head.headers;
        let _ = respond.send(resp);
        Ok(None)
    }

    /// Answers UPGRADE and LEFTOVER: the bytes read after the upgrade request's head. The conn's next owner is
    /// another transport; this session writes nothing for the 101.
    fn hand_over(&mut self, protocol: String, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(mut raw) = self.raw.take() else {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "an upgrade is taken only on a conn's first request",
            ));
        };
        let mut headers = [httparse::EMPTY_HEADER; 256];
        let mut request = httparse::Request::new(&mut headers);
        let head_len = match request.parse(&raw) {
            Ok(httparse::Status::Complete(n)) => n,
            _ => {
                raw.zeroize();
                return Err(Fail::refused_because(
                    refused::R_INVALID,
                    "the upgrade request's head cannot be found again",
                ));
            }
        };
        out.put_text(tag::UPGRADE, &protocol)?;
        let leftover = &raw[head_len..];
        if !leftover.is_empty() {
            out.put(tag::LEFTOVER, leftover)?;
        }
        raw.zeroize();
        Ok(())
    }
}
