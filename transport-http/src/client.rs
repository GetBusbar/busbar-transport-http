// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ROLE_CLIENT: hyper's client (HTTP/1.1 or HTTP/2, as the dial's ALPN or the settings say) over a conn core
//! dialled, through `MemIo`. `emit(0, E_HEAD)` opens an exchange and answers STREAM_OPENED; the response is
//! STREAM_HEAD, STREAM_BODY*, STREAM_TRAILERS?, STREAM_END. The head arrives complete and signed (IF §8.7, round
//! 22): it is written as handed, and the one line this side derives is `content-length` from H_BODY_LEN on
//! HTTP/1.1.

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::kinds::transport::transport::{tag, StreamFlow, SH_END_STREAM};
use busbar_plugin_abi::memio::{MemIo, MemTimer};
use busbar_plugin_abi::records::{Out, Writer};
use http::{HeaderValue, Request};
use hyper::body::Body as _;
use hyper::client::conn::{http1, http2};
use hyper::rt::Timer as _;

use crate::hub::{finish, Call, Event, Hub, OutBody, OutQueue, RESET_PROTOCOL, RESET_TIMEOUT};
use crate::settings::Settings;
use crate::{target, wire};

/// HTTP/2 flow-control windows a dial declares, in bytes: `SETTINGS_INITIAL_WINDOW_SIZE` per stream and the
/// connection window (1.5.5's egress client).
const H2_STREAM_WINDOW: u32 = 1 << 20;
const H2_CONN_WINDOW: u32 = 4 << 20;
/// HTTP/2 keep-alive ping interval and how long a ping may go unanswered.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Which HTTP a dial speaks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Proto {
    H1,
    H2,
}

/// One dialled connection.
pub struct ClientSession {
    mio: MemIo,
    hub: Arc<Hub>,
    proto: Proto,
    tls: bool,
    settings: Settings,
}

fn refuse(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, text)
}

/// A sender the handshake produced is now available to the exchanges waiting for it.
fn sender_up(
    hub: &Hub,
    h1: Option<http1::SendRequest<OutBody>>,
    h2: Option<http2::SendRequest<OutBody>>,
) {
    let waiters = {
        let mut st = hub.lock();
        st.senders.h1 = h1;
        st.senders.h2 = h2;
        std::mem::take(&mut st.senders.waiters)
    };
    for w in waiters {
        w.wake();
    }
}

/// The connection ended (or never came up): no exchange will get a sender.
fn sender_down(hub: &Hub) {
    let waiters = {
        let mut st = hub.lock();
        st.senders.dead = true;
        st.senders.h1 = None;
        st.senders.h2 = None;
        std::mem::take(&mut st.senders.waiters)
    };
    for w in waiters {
        w.wake();
    }
}

enum Got {
    H1(http1::SendRequest<OutBody>),
    H2(http2::SendRequest<OutBody>),
    Dead,
}

/// The conn's sender once its handshake is done: HTTP/1.1's is taken (one exchange at a time), HTTP/2's cloned.
async fn wait_sender(hub: &Hub, proto: Proto) -> Got {
    std::future::poll_fn(|cx| {
        let mut st = hub.lock();
        if st.senders.dead {
            return Poll::Ready(Got::Dead);
        }
        match proto {
            Proto::H1 => {
                if let Some(s) = st.senders.h1.take() {
                    return Poll::Ready(Got::H1(s));
                }
            }
            Proto::H2 => {
                if let Some(s) = st.senders.h2.as_ref() {
                    return Poll::Ready(Got::H2(s.clone()));
                }
            }
        }
        st.senders.waiters.push(cx.waker().clone());
        Poll::Pending
    })
    .await
}

/// `fut`, unless `sleep` ends first (then `None`).
async fn within<T>(
    sleep: &mut std::pin::Pin<Box<dyn hyper::rt::Sleep>>,
    fut: impl Future<Output = T>,
) -> Option<T> {
    let mut fut = pin!(fut);
    std::future::poll_fn(|cx| {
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

fn reset(hub: &Hub, stream: u64, code: u32) {
    hub.push(Event::Reset { stream, code });
}

/// One exchange, from the request to the response body's end.
async fn run(hub: &Arc<Hub>, id: u64, proto: Proto, req: Request<OutBody>) {
    let mut keep: Option<http1::SendRequest<OutBody>> = None;
    let resp = match wait_sender(hub, proto).await {
        Got::Dead => {
            reset(hub, id, RESET_PROTOCOL);
            return;
        }
        Got::H2(mut sender) => sender.send_request(req).await,
        Got::H1(mut sender) => {
            if sender.ready().await.is_err() {
                reset(hub, id, RESET_PROTOCOL);
                return;
            }
            let resp = sender.send_request(req).await;
            keep = Some(sender);
            resp
        }
    };
    let Ok(resp) = resp else {
        reset(hub, id, RESET_PROTOCOL);
        return;
    };
    let (parts, body) = resp.into_parts();
    let end = body.is_end_stream();
    let Ok(head) = wire::response_head(&parts) else {
        reset(hub, id, RESET_PROTOCOL);
        return;
    };
    hub.push(Event::Head {
        stream: id,
        end,
        head: head.as_bytes().to_vec(),
    });
    if !end {
        crate::server::pump(hub.clone(), id, body).await;
    }
    if let Some(sender) = keep {
        if !sender.is_closed() {
            sender_up(hub, Some(sender), None);
        }
    }
}

/// An exchange under the instance's request ceiling.
async fn exchange(
    hub: Arc<Hub>,
    id: u64,
    proto: Proto,
    req: Request<OutBody>,
    timer: MemTimer,
    limit: Duration,
) {
    let mut sleep = timer.sleep(limit);
    if within(&mut sleep, run(&hub, id, proto, req))
        .await
        .is_none()
    {
        reset(&hub, id, RESET_TIMEOUT);
    }
    hub.lock().senders.active -= 1;
    hub.forget(id);
}

impl ClientSession {
    /// `begin` for a conn core dialled: the handshake writes the preface (an h2 SETTINGS frame) as WRITE.
    /// `alpn` is what the dial's TLS negotiated (empty on a cleartext dial).
    pub fn begin(
        alpn: &str,
        tls: bool,
        settings: Settings,
        now: u64,
        out: &mut Out<'_>,
    ) -> Result<ClientSession, Fail> {
        let proto = match alpn {
            "h2" => Proto::H2,
            "http/1.1" => Proto::H1,
            "" if settings.prior_knowledge && !settings.http1_only => Proto::H2,
            "" => Proto::H1,
            _ => {
                return Err(Fail::refused_because(
                    refused::R_INVALID,
                    "the dial negotiated an ALPN protocol this transport does not speak",
                ))
            }
        };
        let mut mio = MemIo::new();
        let hub = Hub::new(mio.executor());
        let (io, exec, timer) = (mio.io(), mio.executor(), mio.timer());
        let task_hub = hub.clone();
        match proto {
            Proto::H2 => mio.spawn(async move {
                let mut b = http2::Builder::new(exec);
                // `adaptive_window(false)` first: `adaptive_window(true)` after the sizes would reset both.
                b.timer(timer)
                    .adaptive_window(false)
                    .initial_stream_window_size(H2_STREAM_WINDOW)
                    .initial_connection_window_size(H2_CONN_WINDOW)
                    .keep_alive_interval(KEEP_ALIVE_INTERVAL)
                    .keep_alive_timeout(KEEP_ALIVE_TIMEOUT);
                match b.handshake::<_, OutBody>(io).await {
                    Ok((sender, conn)) => {
                        sender_up(&task_hub, None, Some(sender));
                        let _ = conn.await;
                        sender_down(&task_hub);
                    }
                    Err(_) => sender_down(&task_hub),
                }
            }),
            Proto::H1 => mio.spawn(async move {
                match http1::Builder::new().handshake::<_, OutBody>(io).await {
                    Ok((sender, conn)) => {
                        sender_up(&task_hub, Some(sender), None);
                        let _ = conn.await;
                        sender_down(&task_hub);
                    }
                    Err(_) => sender_down(&task_hub),
                }
            }),
        }
        finish(&mut mio, &hub, out, now, Call::Begin)?;
        Ok(ClientSession {
            mio,
            hub,
            proto,
            tls,
            settings,
        })
    }

    /// Bytes from the conn (empty = EOF).
    pub fn ingest(&mut self, now: u64, bytes: &[u8], out: &mut Out<'_>) -> Result<(), Fail> {
        self.mio.feed(bytes);
        finish(&mut self.mio, &self.hub, out, now, Call::Ingest)
    }

    /// The conn's own timer.
    pub fn timer(&mut self, now: u64, out: &mut Out<'_>) -> Result<(), Fail> {
        finish(&mut self.mio, &self.hub, out, now, Call::Ingest)
    }

    /// One of core's pieces (or `E_CLOSE`, the goodbye).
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
            E_HEAD if stream == 0 => {
                let id = self.open(arg, bytes)?;
                out.put_pod(tag::STREAM_OPENED, &StreamFlow { stream: id })?;
            }
            E_CLOSE => {
                // Dropping the senders ends the conn when its streams do: an h2 conn says GOAWAY, an
                // HTTP/1.1 conn has nothing to say.
                let mut st = self.hub.lock();
                st.senders.h1 = None;
                st.senders.h2 = None;
            }
            E_BODY => {
                self.known(stream)?;
                if self.hub.queue(stream, bytes, self.settings.body_max)? {
                    out.put_pod(tag::STREAM_FULL, &StreamFlow { stream })?;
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
            // A dial states no refusal of its own: core ending the exchange refused is a reset on this wire.
            E_RESET | E_REFUSE => {
                self.known(stream)?;
                self.hub.abort(stream);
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

    /// Opens an exchange from core's request head. Returns its stream id.
    fn open(&mut self, arg: u32, bytes: &[u8]) -> Result<u64, Fail> {
        let head = wire::read_request_head(bytes)?;
        let h2 = self.proto == Proto::H2;
        if head.body_len.is_some_and(|n| n > self.settings.body_max) {
            return Err(Fail::failed_because(
                busbar_plugin_abi::fail::failed::F_LIMIT,
                "the request body is over limits.request_body_max_bytes",
            ));
        }
        let target = target::encode_target(&head.path)
            .map_err(|e| Fail::refused_because(refused::R_INVALID, e))?;
        let target = String::from_utf8(target)
            .map_err(|_| refuse("the request target is not valid text"))?;
        let scheme = head
            .scheme
            .as_deref()
            .unwrap_or(if self.tls { "https" } else { "http" });
        let authority = head.authority.clone().or_else(|| {
            head.headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        });
        let uri = if h2 {
            let authority = authority
                .as_deref()
                .ok_or_else(|| refuse("an HTTP/2 request needs an authority"))?;
            format!("{scheme}://{authority}{target}")
        } else {
            target
        };
        let uri: http::Uri = uri
            .parse()
            .map_err(|_| refuse("the request target is not a URI"))?;
        let mut headers = head.headers;
        if h2 {
            headers.remove(http::header::HOST);
        } else {
            if !headers.contains_key(http::header::HOST) {
                if let Some(value) = authority
                    .as_deref()
                    .and_then(|a| HeaderValue::from_str(a).ok())
                {
                    headers.insert(http::header::HOST, value);
                }
            }
            if let Some(n) = head.body_len {
                if !headers.contains_key(http::header::CONTENT_LENGTH) {
                    headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from(n));
                }
            }
        }

        let id = {
            let mut st = self.hub.lock();
            if !h2 && st.senders.active > 0 {
                return Err(Fail::refused_because(
                    refused::R_CONFLICT,
                    "an HTTP/1.1 conn carries one exchange at a time",
                ));
            }
            if st.senders.dead {
                return Err(Fail::refused_because(
                    refused::R_CONFLICT,
                    "the conn is closed",
                ));
            }
            st.senders.active += 1;
            let id = st.next;
            st.next += 1;
            st.outs.insert(
                id,
                if arg & SH_END_STREAM != 0 {
                    OutQueue::empty()
                } else {
                    OutQueue::new(head.body_len)
                },
            );
            id
        };
        let mut req = Request::new(OutBody::new(self.hub.clone(), id, false));
        *req.method_mut() = head.method;
        *req.uri_mut() = uri;
        *req.headers_mut() = headers;
        if h2 {
            *req.version_mut() = http::Version::HTTP_2;
        }
        self.mio.spawn(exchange(
            self.hub.clone(),
            id,
            self.proto,
            req,
            self.mio.timer(),
            self.settings.request_timeout,
        ));
        Ok(id)
    }
}
