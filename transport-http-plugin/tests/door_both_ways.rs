// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `http` DOOR'S CONFORMANCE: the same door, compiled in and dropped in, driven the same way.
//! The test is the far end's peer: it opens each image through the plugin test facade's host
//! (core's real admission and dispatcher, SDK-SAFE-TEST-HOST 3.2), crosses every op through the
//! dispatcher with no `unsafe`, and hands the far end's bytes in and the framer's bytes out.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::mem::size_of;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use busbar_contract::abi::host::service::SCHEME_PLAIN;
use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::sdk::door::blank_out;
use busbar_contract::abi::transport::check::{check_framer, check_framer_fields, check_head_slots};
use busbar_contract::abi::transport::{
    slot, BeginIn, ConnFacts, EmitIn, EncodeIn, FramePiece, FramerOut, FramerSink, FramingIn,
    HeadSlots, IngestIn, PIECE_CONTINUED, PIECE_END, PIECE_END_OF_FRAME, PIECE_FIELDS,
    PIECE_HAS_CODE, PIECE_HAS_DECLARED_LEN, PIECE_STREAM_FAILED, SIDE_DIAL, YIELD_HAS_DEADLINE,
    YIELD_MORE,
};
use busbar_contract::abi::transport::{FAULT_NONE, STATUS_CALLER_FAULT, STATUS_SUCCESS};
use busbar_plugin_test::{both, Buf, Called, Host, Image, Loans, Opened, Transport};
use bytes::Bytes;
use hyper::body::{Body, Frame, Incoming};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// The cdylib this crate builds (the dropped-in image).
const LIB: &str = "busbar_transport_http_plugin";

/// The sink's capacities: wire bytes, frame bytes, pieces.
#[derive(Clone, Copy)]
struct Caps(usize, usize, usize);
const ROOMY: Caps = Caps(64 * 1024, 64 * 1024, 64);
/// Small enough that every answer overflows, so every op is re-called with `YIELD_MORE`.
const TIGHT: Caps = Caps(7, 5, 1);
const SEC: u64 = 1_000_000_000;

/// A response body the test releases: the first chunk at once, the rest when told.
struct ChanBody(mpsc::Receiver<Bytes>);
impl Body for ChanBody {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|o| o.map(|b| Ok(Frame::data(b))))
    }
}

/// The socket the host holds: what the server wrote and the host has not ingested, and a switch
/// that drops the server's bytes on the floor (a far end gone silent).
struct Socket {
    rx: Mutex<(VecDeque<u8>, bool)>,
    silent: AtomicBool,
    to_server: mpsc::UnboundedSender<Vec<u8>>,
    release: mpsc::Sender<()>,
}

fn serve(rt: &tokio::runtime::Runtime, h2: bool) -> Arc<Socket> {
    let (cli, srv) = tokio::io::duplex(1 << 20);
    let (rel_tx, rel_rx) = mpsc::channel::<()>(4);
    let rel_rx = Arc::new(tokio::sync::Mutex::new(rel_rx));
    rt.spawn(async move {
        let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
            let rel = rel_rx.clone();
            async move {
                if req.uri().path() == "/hang" {
                    std::future::pending::<()>().await;
                }
                let req_path = req.uri().path().to_owned();
                let got = http_body_util::BodyExt::collect(req.into_body())
                    .await
                    .expect("request body")
                    .to_bytes();
                let (tx, rx) = mpsc::channel(4);
                if req_path == "/limited" {
                    let mut r = hyper::Response::new(ChanBody(rx));
                    *r.status_mut() = hyper::StatusCode::TOO_MANY_REQUESTS;
                    r.headers_mut()
                        .insert("retry-after", hyper::header::HeaderValue::from_static("7"));
                    return Ok::<_, Infallible>(r);
                }
                tokio::spawn(async move {
                    let _ = tx.send(Bytes::from(format!("got={};a", got.len()))).await;
                    rel.lock().await.recv().await;
                    let _ = tx.send(Bytes::from_static(b"b")).await;
                    let _ = tx.send(Bytes::from_static(b"c")).await;
                });
                Ok::<_, Infallible>(hyper::Response::new(ChanBody(rx)))
            }
        });
        let io = hyper_util::rt::TokioIo::new(srv);
        if h2 {
            let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        } else {
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
                .await;
        }
    });
    let (to_tx, mut to_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let sock = Arc::new(Socket {
        rx: Mutex::new((VecDeque::new(), false)),
        silent: AtomicBool::new(false),
        to_server: to_tx,
        release: rel_tx,
    });
    let (mut rd, mut wr) = tokio::io::split(cli);
    let s2 = sock.clone();
    rt.spawn(async move {
        let mut buf = vec![0_u8; 16384];
        loop {
            let n = rd.read(&mut buf).await.unwrap_or(0);
            if !s2.silent.load(Ordering::SeqCst) || n == 0 {
                let mut g = s2.rx.lock().expect("rx");
                g.0.extend(&buf[..n]);
                g.1 |= n == 0;
            }
            if n == 0 {
                break;
            }
        }
    });
    rt.spawn(async move {
        while let Some(b) = to_rx.recv().await {
            if wr.write_all(&b).await.is_err() {
                break;
            }
        }
    });
    sock
}

/// One frame piece as the host read it out of its sink.
#[derive(Debug, Clone)]
struct Got {
    stream: u64,
    bytes: Vec<u8>,
    flags: u16,
    code: u32,
    /// The body length the piece states its head declared (`PIECE_HAS_DECLARED_LEN`), if any.
    declared_len: Option<u64>,
    /// The status class, fault reading and `Retry-After` seconds the door wrote on the piece.
    status_class: u8,
    fault: u8,
    retry_after_secs: u64,
}

/// The keys to one crossing's sink buffers.
struct Keys {
    wire: Buf<u8>,
    frame: Buf<u8>,
    pieces: Buf<FramePiece>,
    heads: Buf<HeadSlots>,
}

/// How many head slots every sink lends.
const HEADS: usize = 4;

/// Lends a sink at `now`: `wire` wire bytes, and the frame bytes and pieces of `caps`.
fn lend(s: &mut Loans<FramerSink>, now: u64, caps: Caps, wire: usize) -> Keys {
    s.now_monotonic_ns(now)
        .now_unix_ns(1_790_000_000 * SEC + now);
    Keys {
        wire: s.wire(wire),
        frame: s.frame(caps.1),
        pieces: s.pieces(caps.2),
        heads: s.heads(HEADS),
    }
}

/// One framer op's answer, copied out while the host held its lease: the outcome, the `out`'s
/// scalars, and every byte of each buffer its sink was lent.
struct Said {
    outcome: Outcome,
    out: FramerOut,
    wire: Vec<u8>,
    frame: Vec<u8>,
    pieces: Vec<FramePiece>,
    heads: Vec<HeadSlots>,
}

/// Reads one crossing's answer. A framer op never answers SHORT.
fn said<In>(called: Called<'_, In, FramerOut>, k: &Keys) -> Said {
    let a = match called {
        Called::Ready(a) => a,
        Called::Pending(p) => {
            p.leak_loans();
            panic!("a framer op answered SHORT");
        }
    };
    let mut out: FramerOut = blank_out();
    out.yielded = a.get(|o| o.yielded);
    out.framing = a.get(|o| o.framing);
    out.datagram = a.get(|o| o.datagram);
    Said {
        outcome: a.outcome(),
        out,
        wire: a.read(&k.wire).to_vec(),
        frame: a.read(&k.frame).to_vec(),
        pieces: a.read(&k.pieces).to_vec(),
        heads: a.read(&k.heads).to_vec(),
    }
}

/// The dialling host: one opened image of the door and one connection's framing.
struct Dial {
    // Dropped first (CLOSE runs), then the host that bound it.
    t: Opened<Transport>,
    _host: Host,
    now: u64,
    framing: u64,
    sock: Arc<Socket>,
    wire_log: Vec<u8>,
    /// Every byte the far end sent, as ingested.
    heard_log: Vec<u8>,
    frame_log: Vec<u8>,
    deadline: Option<u64>,
    more: bool,
    caps: Caps,
    /// Every head slot's reason phrase the framer yielded, by stream.
    reasons: Vec<(u64, Vec<u8>)>,
}

impl Dial {
    fn open(img: Image<Transport>, settings: &'static str, sock: Arc<Socket>, caps: Caps) -> Self {
        let host = Host::new(busbar_contract::services::test_caller_binding());
        let t = host
            .open(img, "the-instance", settings.as_bytes())
            .expect("the door opens");
        Self {
            t,
            _host: host,
            now: 7 * SEC,
            framing: 0,
            sock,
            wire_log: Vec::new(),
            heard_log: Vec::new(),
            frame_log: Vec::new(),
            deadline: None,
            more: false,
            caps,
            reasons: Vec::new(),
        }
    }

    /// The wire capacity `encode` is lent: room for a whole request.
    fn encode_wire(&self) -> usize {
        self.caps.0.max(4096)
    }

    /// Take an op's answer: judge it by the kind's own check, send its wire bytes, keep its pieces.
    fn take(&mut self, s: &Said, got: &mut Vec<Got>) -> Outcome {
        let o = &s.out;
        let outcome = s.outcome;
        let n = o.yielded.pieces_len as usize;
        check_framer(
            outcome,
            o,
            &s.pieces[..n],
            self.caps.0 as u64,
            self.caps.1 as u64,
            self.caps.2 as u64,
        )
        .expect("the answer passes the kind's check");
        if outcome != Outcome::Ready {
            return outcome;
        }
        let frame = &s.frame[..o.yielded.frame_len as usize];
        check_framer_fields(&s.pieces[..n], frame).expect("no pseudo-field in a field block");
        check_head_slots(o, &s.heads, s.heads.len() as u64).expect("the head slots pass");
        for h in &s.heads[..o.yielded.heads_len as usize] {
            let at = h.reason.offset as usize;
            self.reasons
                .push((h.stream, frame[at..at + h.reason.len as usize].to_vec()));
        }
        let w = s.wire[..o.yielded.wire_len as usize].to_vec();
        if !w.is_empty() {
            self.wire_log.extend_from_slice(&w);
            self.sock.to_server.send(w).expect("server");
        }
        for p in &s.pieces[..n] {
            self.frame_log
                .extend_from_slice(&s.frame[p.offset as usize..(p.offset + p.len) as usize]);
            got.push(Got {
                stream: p.stream,
                bytes: s.frame[p.offset as usize..(p.offset + p.len) as usize].to_vec(),
                flags: p.flags,
                code: p.code,
                declared_len: (p.flags & PIECE_HAS_DECLARED_LEN != 0).then_some(p.declared_len),
                status_class: p.status_class,
                fault: p.fault,
                retry_after_secs: p.retry_after_secs,
            });
        }
        self.deadline =
            (o.yielded.flags & YIELD_HAS_DEADLINE != 0).then_some(o.yielded.next_deadline_ns);
        self.more = o.yielded.flags & YIELD_MORE != 0;
        outcome
    }

    /// `ingest` of `bytes` (`end`: the far end ended) on this framing.
    fn ingest_op(&mut self, bytes: &[u8], end: bool) -> Said {
        let (now, caps) = (self.now, self.caps);
        let mut i = Loans::<IngestIn>::new();
        let mut keys = None;
        i.framing(self.framing)
            .end(u32::from(end))
            .sink(|s| keys = Some(lend(s, now, caps, caps.0)));
        if !bytes.is_empty() {
            i.bytes(bytes);
        }
        let keys = keys.expect("the sink was lent");
        said(self.t.call::<{ slot::INGEST }>(i), &keys)
    }

    /// `emit` of `bytes` on `stream` (`end`: the message ends with them); no bytes is the
    /// `YIELD_MORE` re-call.
    fn emit_op(&mut self, stream: u64, bytes: &[u8], end: bool) -> Said {
        let (now, caps) = (self.now, self.caps);
        let mut i = Loans::<EmitIn>::new();
        let mut keys = None;
        i.framing(self.framing)
            .stream(stream)
            .end_of_frame(u32::from(end))
            .sink(|s| keys = Some(lend(s, now, caps, caps.0)));
        if !bytes.is_empty() {
            i.bytes(bytes);
        }
        let keys = keys.expect("the sink was lent");
        said(self.t.call::<{ slot::EMIT }>(i), &keys)
    }

    /// `timer` on this framing.
    fn timer_op(&mut self) -> Said {
        let (now, caps) = (self.now, self.caps);
        let mut i = Loans::<FramingIn>::new();
        let mut keys = None;
        i.framing(self.framing)
            .sink(|s| keys = Some(lend(s, now, caps, caps.0)));
        let keys = keys.expect("the sink was lent");
        said(self.t.call::<{ slot::TIMER }>(i), &keys)
    }

    /// Re-call a framing op that answered `YIELD_MORE`, with NO new bytes, until it stops.
    fn drain(&mut self, index: u32, stream: u64, got: &mut Vec<Got>) -> Outcome {
        let mut calls = 0_u32;
        while self.more {
            calls += 1;
            assert!(calls < 100_000, "a YIELD_MORE re-call never ran dry");
            let s = match index {
                slot::EMIT => self.emit_op(stream, &[], false),
                slot::INGEST => self.ingest_op(&[], false),
                _ => self.timer_op(),
            };
            let r = s.outcome;
            if self.take(&s, got) != Outcome::Ready {
                return r;
            }
        }
        Outcome::Ready
    }

    fn begin(&mut self, agreed: &'static str) {
        let (now, caps) = (self.now, self.caps);
        let mut i = Loans::<BeginIn>::new();
        let mut keys = None;
        i.side(SIDE_DIAL)
            .scheme(SCHEME_PLAIN)
            .target("http://upstream.test")
            .facts(|l| {
                l.push(|f| {
                    f.size(size_of::<ConnFacts>() as u32);
                    if !agreed.is_empty() {
                        f.agreed_protocol(agreed);
                    }
                });
            })
            .sink(|s| keys = Some(lend(s, now, caps, caps.0)));
        let keys = keys.expect("the sink was lent");
        let s = said(self.t.call::<{ slot::BEGIN }>(i), &keys);
        self.framing = s.out.framing;
        let mut got = Vec::new();
        assert_eq!(self.take(&s, &mut got), Outcome::Ready);
        assert_eq!(self.drain(slot::TIMER, 0, &mut got), Outcome::Ready);
    }

    /// `encode` of `fields` and `body` into a wire roomy enough for a whole request.
    fn encode_op(&mut self, fields: &[(&str, &str)], body: &str) -> Said {
        let (now, caps, wire) = (self.now, self.caps, self.encode_wire());
        let mut i = Loans::<EncodeIn>::new();
        let mut keys = None;
        i.fields(|list| {
            for &(name, value) in fields {
                list.push(|f| {
                    f.name(name).value(value);
                });
            }
        })
        .body(body)
        .sink(|s| keys = Some(lend(s, now, caps, wire)));
        let keys = keys.expect("the sink was lent");
        said(self.t.call::<{ slot::ENCODE }>(i), &keys)
    }

    /// `encode` an envelope, then `emit` it on `stream`.
    fn ask(&mut self, stream: u64, path: &'static str, body: &'static str) -> Vec<Got> {
        let len = body.len().to_string();
        let fields = [
            ("method", "POST"),
            ("path", path),
            ("authorization", "Bearer sk-test"),
            ("content-type", "application/json"),
            ("content-length", len.as_str()),
        ];
        let e = self.encode_op(&fields, body);
        assert_eq!(e.outcome, Outcome::Ready);
        let message = e.wire[..e.out.yielded.wire_len as usize].to_vec();
        let mut got = Vec::new();
        let s = self.emit_op(stream, &message, true);
        assert_eq!(self.take(&s, &mut got), Outcome::Ready);
        assert_eq!(self.drain(slot::EMIT, stream, &mut got), Outcome::Ready);
        got
    }

    /// `encode` an envelope carrying one extra field `name` = `v`; the outcome only.
    fn encode_with_field(&mut self, name: &'static str) -> Outcome {
        let fields = [("authorization", "Bearer sk-test"), (name, "v")];
        self.encode_op(&fields, "").outcome
    }

    /// Ingest whatever the far end sends until `done` holds of what was handed up (the explicit
    /// end of what the cell waits for, never a quiet spell on a loaded runner), the far end ends,
    /// or an op fails (its outcome).
    fn pump_until(&mut self, done: impl Fn(&[Got]) -> bool, got: &mut Vec<Got>) -> Outcome {
        let deadline = std::time::Instant::now() + PUMP_DEADLINE;
        while !done(got) {
            assert!(
                std::time::Instant::now() < deadline,
                "the far end did not get there in {PUMP_DEADLINE:?}"
            );
            if let Some(outcome) = self.pump_once(got) {
                return outcome;
            }
        }
        Outcome::Ready
    }

    /// Ingest whatever the far end has sent until it stays quiet for `quiet` (for a cell that
    /// asserts nothing the far end sends after it); the first op that fails ends the pump with
    /// its outcome.
    fn pump(&mut self, quiet: Duration, got: &mut Vec<Got>) -> Outcome {
        let mut idle = Duration::ZERO;
        let step = Duration::from_millis(10);
        while idle < quiet {
            let (bytes, end) = {
                let mut g = self.sock.rx.lock().expect("rx");
                (g.0.drain(..).collect::<Vec<u8>>(), g.1)
            };
            if bytes.is_empty() && !end {
                std::thread::sleep(step);
                idle += step;
                continue;
            }
            idle = Duration::ZERO;
            let s = self.ingest_op(&bytes, end);
            let r = s.outcome;
            if self.take(&s, got) != Outcome::Ready {
                return r;
            }
            let r = self.drain(slot::INGEST, 0, got);
            if r != Outcome::Ready {
                return r;
            }
            if end {
                break;
            }
        }
        Outcome::Ready
    }

    /// One pass of [`Dial::pump`]: `None` when the far end sent nothing yet (after a short wait),
    /// `Some(Ready)` once it ended, `Some(other)` when an op failed; the bytes it sent ingested.
    fn pump_once(&mut self, got: &mut Vec<Got>) -> Option<Outcome> {
        let (bytes, end) = {
            let mut g = self.sock.rx.lock().expect("rx");
            (g.0.drain(..).collect::<Vec<u8>>(), g.1)
        };
        if bytes.is_empty() && !end {
            std::thread::sleep(Duration::from_millis(10));
            return None;
        }
        self.heard_log.extend_from_slice(&bytes);
        let s = self.ingest_op(&bytes, end);
        let r = s.outcome;
        if self.take(&s, got) != Outcome::Ready {
            return Some(r);
        }
        let r = self.drain(slot::INGEST, 0, got);
        if r != Outcome::Ready {
            return Some(r);
        }
        end.then_some(Outcome::Ready)
    }

    /// Move the clock to `at` and call `timer` if the framer asked for a deadline by then.
    fn advance(&mut self, at: u64, got: &mut Vec<Got>) -> Outcome {
        self.now = at;
        if self.deadline.is_some_and(|d| d <= at) {
            let s = self.timer_op();
            let r = s.outcome;
            if self.take(&s, got) != Outcome::Ready {
                return r;
            }
            return self.drain(slot::TIMER, 0, got);
        }
        Outcome::Ready
    }

    /// PING ACK frames the far end has sent (HTTP/2).
    fn acks(&self) -> usize {
        let log = &self.heard_log;
        let (mut i, mut k) = (0, 0);
        while i + 9 <= log.len() {
            let len =
                usize::from(log[i]) << 16 | usize::from(log[i + 1]) << 8 | usize::from(log[i + 2]);
            if log[i + 3] == 6 && log[i + 4] & 1 != 0 {
                k += 1;
            }
            i += 9 + len;
        }
        k
    }

    /// Ingest until the far end has answered every PING the framer wrote (HTTP/2).
    fn pump_acks(&mut self, got: &mut Vec<Got>) {
        let deadline = std::time::Instant::now() + PUMP_DEADLINE;
        while self.acks() < self.pings() {
            assert!(
                std::time::Instant::now() < deadline,
                "the far end did not answer its pings in {PUMP_DEADLINE:?}"
            );
            if self.pump_once(got).is_some_and(|r| r != Outcome::Ready) {
                break;
            }
        }
    }

    /// Non-ACK PING frames the framer has written (HTTP/2, after the 24-byte preface).
    fn pings(&self) -> usize {
        let log = &self.wire_log;
        let (mut i, mut k) = (24, 0);
        while i + 9 <= log.len() {
            let len =
                usize::from(log[i]) << 16 | usize::from(log[i + 1]) << 8 | usize::from(log[i + 2]);
            if log[i + 3] == 6 && log[i + 4] & 1 == 0 {
                k += 1;
            }
            i += 9 + len;
        }
        k
    }

    /// CLOSE, as the host runs it: the instance is dropped.
    fn close(self) {
        drop(self);
    }
}

/// How long [`Dial::pump_until`] waits for the far end, however loaded the runner.
const PUMP_DEADLINE: Duration = Duration::from_secs(30);

/// A head frame was handed up.
fn has_head(got: &[Got]) -> bool {
    got.iter().any(|g| g.flags & PIECE_HAS_CODE != 0)
}

fn text(got: &[Got], stream: u64) -> String {
    got.iter()
        .filter(|g| g.stream == stream && g.code == 0)
        .map(|g| String::from_utf8_lossy(&g.bytes).into_owned())
        .collect()
}

/// The stream ended whole: its framer SAID so (`PIECE_END`, on an empty piece that ends its frame).
fn ended(got: &[Got], stream: u64) -> bool {
    got.iter().any(|g| {
        g.stream == stream
            && g.flags & PIECE_END != 0
            && g.bytes.is_empty()
            && g.flags & PIECE_END_OF_FRAME != 0
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Case {
    /// Cleartext, no protocol agreed, the prior-knowledge key on: HTTP/2.
    H2cPriorKnowledge,
    /// Connection security agreed `h2`.
    AlpnH2,
    /// HTTP/2 with the far end gone silent: the keep-alive timeout.
    KeepAliveTimeout,
    /// Connection security agreed `http/1.1` (the http1-only key's offer).
    Http1Only,
}

fn scenario(label: &str, img: Image<Transport>, rt: &tokio::runtime::Runtime, case: Case) {
    assert!(
        tokio::runtime::Handle::try_current().is_err(),
        "the framer is driven outside any runtime"
    );
    let h2 = case != Case::Http1Only;
    let sock = serve(rt, h2);
    let (settings, agreed) = match case {
        Case::H2cPriorKnowledge | Case::KeepAliveTimeout => {
            (r#"{"advanced.upstream_h2_prior_knowledge":true}"#, "")
        }
        Case::AlpnH2 => ("{}", "h2"),
        Case::Http1Only => (r#"{"advanced.upstream_http1_only":true}"#, "http/1.1"),
    };
    let mut host = Dial::open(img, settings, sock.clone(), ROOMY);
    host.begin(agreed);
    let t0 = host.now;
    let mut got = host.ask(1, "/v1/messages", "hello");
    assert_eq!(
        host.pump_until(|g| text(g, 1) == "got=5;a", &mut got),
        Outcome::Ready
    );
    let head = got
        .iter()
        .find(|g| g.flags & PIECE_HAS_CODE != 0)
        .expect("a head frame");
    println!("PROOF {label}: HEAD {}", head.code);
    assert_eq!((head.stream, head.code), (1, 200));

    assert_eq!(
        (head.status_class, head.fault, head.retry_after_secs),
        (STATUS_SUCCESS, FAULT_NONE, 0),
        "{label}: the 200 head's class, fault reading and retry-after"
    );

    assert_ne!(head.flags & PIECE_FIELDS, 0, "the head is a fields piece");

    assert_eq!(head.declared_len, None, "{label}: no declared length");
    let block = String::from_utf8_lossy(&head.bytes).into_owned();
    assert!(!block.starts_with("HTTP/"), "{block}");

    let reason: &[(u64, Vec<u8>)] = if case == Case::Http1Only {
        &[(1, b"OK".to_vec())]
    } else {
        &[]
    };
    assert_eq!(host.reasons, reason, "{label}");
    assert!(
        block.split_terminator("\r\n").all(|l| l.contains(": ")
            && l.split(": ")
                .next()
                .is_some_and(|n| n == n.to_ascii_lowercase())),
        "{block}"
    );
    println!("PROOF {label}: body so far {:?}", text(&got, 1));
    assert_eq!(text(&got, 1), "got=5;a");
    assert!(!ended(&got, 1), "the stalled response is not whole");

    if h2 {
        host.pump_acks(&mut got);
        let p0 = host.pings();
        if case == Case::KeepAliveTimeout {
            sock.silent.store(true, Ordering::SeqCst);
        }
        assert_eq!(host.advance(t0 + 29 * SEC, &mut got), Outcome::Ready);
        let p29 = host.pings();
        assert_eq!(
            host.advance(t0 + 30 * SEC + SEC / 2, &mut got),
            Outcome::Ready
        );
        host.pump(Duration::from_millis(200), &mut got);
        let p30 = host.pings();
        println!("PROOF {label}: keep-alive pings before={p0} at_29s={p29} at_30.5s={p30}");
        assert_eq!(p0, 0, "static windows: no BDP ping");
        assert_eq!(p29, p0, "no keep-alive ping before 30s");
        assert_eq!(p30, p0 + 1, "one keep-alive ping at 30s");
        if case == Case::KeepAliveTimeout {
            assert_eq!(
                host.advance(t0 + 39 * SEC, &mut got),
                Outcome::Ready,
                "not before 10s"
            );
            let r = host.advance(t0 + 41 * SEC, &mut got);
            println!("PROOF {label}: at 41s the timer op answers {r:?}");
            assert_eq!(
                r,
                Outcome::Failed,
                "the unanswered ping fails the connection"
            );
            host.close();
            return;
        }
    }
    rt.block_on(sock.release.send(())).expect("release");
    host.pump_until(|g| ended(g, 1), &mut got);
    println!(
        "PROOF {label}: body {:?}, whole={}",
        text(&got, 1),
        ended(&got, 1)
    );
    assert_eq!(text(&got, 1), "got=5;abc");
    assert!(ended(&got, 1));
    host.close();
}

#[test]
fn the_linked_and_the_dropped_in_door_frame_the_same() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    // Two images: the linked door and the cdylib, staged from its own bytes by the loader's
    // memfd path and admitted against the linked twin's Statement.
    both::<Transport>(LIB, busbar_transport_http_plugin::door, |image, img| {
        for (name, case) in [
            ("h2c-prior-knowledge", Case::H2cPriorKnowledge),
            ("alpn-h2", Case::AlpnH2),
            ("h2-keepalive-timeout", Case::KeepAliveTimeout),
            ("http1-only", Case::Http1Only),
        ] {
            scenario(&format!("{image} {name}"), img.clone(), &rt, case);
        }
    });
}
/// request timeout (one clock per stream, send to body end), with a failure piece on its stream;
/// its sibling, which finished inside its own clock, is untouched and the connection lives.
fn one_stream_fails_alone(label: &str, img: Image<Transport>, rt: &tokio::runtime::Runtime) {
    let sock = serve(rt, true);
    let mut host = Dial::open(
        img,
        r#"{"advanced.upstream_h2_prior_knowledge":true,"limits.upstream_request_timeout_secs":5}"#,
        sock.clone(),
        ROOMY,
    );
    host.begin("");
    let t0 = host.now;
    let mut got = host.ask(1, "/hang", "");
    got.extend(host.ask(3, "/v1/messages", "hello"));
    assert_eq!(
        host.pump_until(|g| text(g, 3) == "got=5;a", &mut got),
        Outcome::Ready
    );
    assert_eq!(text(&got, 3), "got=5;a", "the sibling answered");
    assert_eq!(host.advance(t0 + 4 * SEC, &mut got), Outcome::Ready);
    assert!(
        !got.iter().any(|g| g.flags & PIECE_STREAM_FAILED != 0),
        "not before 5s"
    );
    rt.block_on(sock.release.send(())).expect("release");
    host.pump_until(|g| ended(g, 3), &mut got);
    println!(
        "PROOF {label}: stream 3 {:?}, whole={}",
        text(&got, 3),
        ended(&got, 3)
    );
    assert_eq!(text(&got, 3), "got=5;abc");
    assert!(ended(&got, 3));
    assert_eq!(
        host.advance(t0 + 5 * SEC + SEC / 10, &mut got),
        Outcome::Ready,
        "the connection lives"
    );
    let failed: Vec<&Got> = got
        .iter()
        .filter(|g| g.flags & PIECE_STREAM_FAILED != 0)
        .collect();
    assert_eq!(failed.len(), 1, "one stream failed");
    println!(
        "PROOF {label}: stream {} failed alone: {:?}",
        failed[0].stream,
        String::from_utf8_lossy(&failed[0].bytes)
    );
    assert_eq!(failed[0].stream, 1);
    assert_eq!(
        failed[0].bytes,
        b"the request timeout passed before the response was whole"
    );
    assert!(failed[0].flags & PIECE_END_OF_FRAME != 0);
    host.close();
}

/// The wire and frame bytes of one exchange, as the host collected them.
fn exchange(img: Image<Transport>, rt: &tokio::runtime::Runtime, caps: Caps) -> (Vec<u8>, Vec<u8>) {
    let sock = serve(rt, true);
    let mut host = Dial::open(
        img,
        r#"{"advanced.upstream_h2_prior_knowledge":true}"#,
        sock.clone(),
        caps,
    );
    host.begin("");
    let mut got = host.ask(1, "/v1/messages", "hello");
    host.pump_until(|g| text(g, 1) == "got=5;a", &mut got);
    rt.block_on(sock.release.send(())).expect("release");
    host.pump_until(|g| ended(g, 1), &mut got);
    assert!(ended(&got, 1), "the exchange completed");

    let mut mid_line = false;
    for g in got.iter().filter(|g| g.flags & PIECE_FIELDS != 0) {
        assert_eq!(
            g.flags & PIECE_CONTINUED != 0,
            mid_line,
            "{:?}",
            String::from_utf8_lossy(&g.bytes)
        );
        mid_line = g.flags & PIECE_END_OF_FRAME == 0 && !g.bytes.ends_with(b"\n");
    }

    let mut frames = host.frame_log.clone();
    if let Some(at) = frames.windows(6).position(|w| w == b"date: ") {
        let end = at
            + frames[at..]
                .windows(2)
                .position(|w| w == b"\r\n")
                .expect("a line")
            + 2;
        frames.drain(at..end);
    }
    let out = (stable_h2_wire(&host.wire_log), frames);
    host.close();
    out
}

/// Compare every request and connection-setup byte while allowing PING and WINDOW_UPDATE
/// scheduling to vary with the server's read/ACK timing.
fn stable_h2_wire(wire: &[u8]) -> Vec<u8> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    assert!(
        wire.starts_with(PREFACE),
        "an h2 exchange starts with its preface"
    );
    let mut stable = PREFACE.to_vec();
    let mut at = PREFACE.len();
    while at < wire.len() {
        assert!(wire.len() - at >= 9, "a complete frame header is retained");
        let len = (usize::from(wire[at]) << 16)
            | (usize::from(wire[at + 1]) << 8)
            | usize::from(wire[at + 2]);
        let end = at + 9 + len;
        assert!(end <= wire.len(), "a complete frame payload is retained");
        match wire[at + 3] {
            6 => {
                assert_eq!(len, 8, "a PING is eight bytes");
                assert_eq!(
                    &wire[at + 5..at + 9],
                    &[0; 4],
                    "a PING is connection-scoped"
                );
            }
            8 => assert_eq!(len, 4, "a WINDOW_UPDATE is four bytes"),
            _ => stable.extend_from_slice(&wire[at..end]),
        }
        at = end;
    }
    stable
}

/// The re-call rule's check: an exchange collected through a sink so small that every op is
/// re-called must preserve the SAME request/response bytes as a roomy sink.
fn recall_continues(tight: &(Vec<u8>, Vec<u8>), roomy: &(Vec<u8>, Vec<u8>)) -> Result<(), String> {
    if tight.0 != roomy.0 {
        return Err(format!(
            "wire differs: {} bytes vs {}",
            tight.0.len(),
            roomy.0.len()
        ));
    }
    if tight.1 != roomy.1 {
        return Err(format!(
            "frames differ: {} bytes vs {}",
            tight.1.len(),
            roomy.1.len()
        ));
    }
    Ok(())
}

#[test]
fn one_h2_stream_fails_alone_linked_and_dropped() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    both::<Transport>(LIB, busbar_transport_http_plugin::door, |label, img| {
        one_stream_fails_alone(label, img, &rt);
    });
}

/// A `429` with `retry-after: 7` reaches the host as a head whose piece states the caller-fault
/// class, the transient fault reading and the seven seconds, linked and dropped-in alike.
#[test]
fn a_429_head_states_its_class_fault_and_retry_after() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    both::<Transport>(LIB, busbar_transport_http_plugin::door, |label, img| {
        let sock = serve(&rt, true);
        let mut host = Dial::open(
            img,
            r#"{"advanced.upstream_h2_prior_knowledge":true}"#,
            sock,
            ROOMY,
        );
        host.begin("");
        let mut got = host.ask(1, "/limited", "hello");
        assert_eq!(host.pump_until(has_head, &mut got), Outcome::Ready);
        let head = got
            .iter()
            .find(|g| g.flags & PIECE_HAS_CODE != 0)
            .expect("a head frame");
        assert_eq!(head.code, 429, "{label}");
        assert_eq!(
            (head.status_class, head.fault, head.retry_after_secs),
            (
                STATUS_CALLER_FAULT,
                busbar_contract::abi::transport::FAULT_RATE_LIMIT,
                7
            ),
            "{label}: the 429 head's class, fault reading and retry-after"
        );
        host.close();
    });
}

#[test]
fn a_yield_more_recall_answers_nothing_twice() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    both::<Transport>(LIB, busbar_transport_http_plugin::door, |image, img| {
        let roomy = exchange(img.clone(), &rt, ROOMY);
        let tight = exchange(img, &rt, TIGHT);
        println!(
            "PROOF {image}: re-called exchange wire={} frame={} bytes, same as roomy: {:?}",
            tight.0.len(),
            tight.1.len(),
            recall_continues(&tight, &roomy)
        );
        assert_eq!(recall_continues(&tight, &roomy), Ok(()));

        let mut dup = tight.clone();
        let first = dup.1[..5].to_vec();
        dup.1.splice(5..5, first);
        assert!(
            recall_continues(&dup, &roomy).is_err(),
            "a duplicated piece is caught"
        );

        let mut dup = tight.clone();
        assert!(!dup.0.is_empty(), "the exchange wrote wire bytes");
        let at = dup.0.len().min(5);
        let first = dup.0[..at].to_vec();
        dup.0.splice(at..at, first);
        assert!(
            recall_continues(&dup, &roomy).is_err(),
            "a duplicated run of wire bytes is caught"
        );
    });
}

/// A field name that is not an RFC 9110 token (`authorization:x`) would be re-read as a second
/// `authorization` on the door's own reparse: through the whole door, `encode` fails it, linked
/// and dropped-in alike, while a token name still encodes.
#[test]
fn a_non_token_field_name_fails_encode_through_the_door() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    both::<Transport>(LIB, busbar_transport_http_plugin::door, |_, img| {
        let sock = serve(&rt, true);
        let mut host = Dial::open(
            img,
            r#"{"advanced.upstream_h2_prior_knowledge":true}"#,
            sock,
            ROOMY,
        );
        host.begin("");
        assert_eq!(host.encode_with_field("x-ok"), Outcome::Ready);
        for bad in ["authorization:x", "a b", ""] {
            assert_eq!(host.encode_with_field(bad), Outcome::Failed, "{bad:?}");
        }
        host.close();
    });
}

#[test]
fn pump_until_returns_the_actual_framing_failure() {
    both::<Transport>(LIB, busbar_transport_http_plugin::door, |label, img| {
        let (to_server, _server) = mpsc::unbounded_channel();
        let (release, _release) = mpsc::channel(1);
        let sock = Arc::new(Socket {
            rx: Mutex::new((VecDeque::from(b"not a valid framing".to_vec()), true)),
            silent: AtomicBool::new(false),
            to_server,
            release,
        });
        let mut host = Dial::open(img, "{}", sock, ROOMY);

        let polls = std::cell::Cell::new(0);
        let result = host.pump_until(
            |_| {
                let before = polls.get();
                polls.set(before + 1);
                before != 0
            },
            &mut Vec::new(),
        );
        host.close();
        assert_eq!(
            result,
            Outcome::Failed,
            "{label}: propagate the real op failure"
        );
    });
}
