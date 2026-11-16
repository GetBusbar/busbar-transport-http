// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DOOR'S HOT PATHS, driven through the plugin test facade's host (core's real dispatcher, its
//! crossing included in every number): `encode`, and a dialled keep-alive exchange per iteration
//! (`emit` the request, `ingest` the answer) on HTTP/1.1 and HTTP/2, with small and large bodies.
//! The facade's one test allocator reports allocations per exchange before the timed runs
//! (`BUSBAR_BENCH_ALLOCS=1`).

#![allow(missing_docs)]

use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::transport::{
    slot, BeginIn, EmitIn, EncodeIn, FramePiece, FramerOut, FramerSink, IngestIn, PIECE_END,
    SIDE_DIAL,
};
use busbar_plugin_test::{cpu, Buf, Called, Host, Image, Loans, Opened, Transport, Watch};
use busbar_transport_http::door;
use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};

#[global_allocator]
static A: Watch = Watch::new();

/// A host of its own for one instance; it outlives the instance it opens.
fn new_host() -> Host {
    Host::new(busbar_contract::services::test_caller_binding())
}

/// The door, opened over `json` (empty: no settings) through `host`.
fn open(host: &Host, json: &str) -> Opened<Transport> {
    host.open(Image::<Transport>::linked(door), "http", json.as_bytes())
        .expect("the http door opens")
}

const WIRE: usize = 1 << 20;
const FRAME: usize = 1 << 20;
const PIECES: usize = 64;

/// The keys to the host's buffers for one crossing (lent fresh each call).
struct Keys {
    wire: Buf<u8>,
    pieces: Buf<FramePiece>,
}

/// Lends the host's buffers for one connection's crossing.
fn lend(s: &mut Loans<FramerSink>) -> Keys {
    s.now_monotonic_ns(5_000_000_000)
        .now_unix_ns(1_790_000_000_000_000_000);
    let _ = s.frame(FRAME);
    Keys {
        wire: s.wire(WIRE),
        pieces: s.pieces(PIECES),
    }
}

/// Lends `$i` (an `in` with a framer sink) the host's buffers: their keys.
macro_rules! lend_sink {
    ($i:expr) => {{
        let mut keys = None;
        $i.sink(|s| keys = Some(lend(s)));
        keys.expect("the sink was built")
    }};
}

/// What one framer crossing answered, copied out.
struct Said {
    outcome: Outcome,
    framing: u64,
    wire_len: u64,
    pieces: Vec<FramePiece>,
}

fn said<In>(called: Called<'_, In, FramerOut>, k: &Keys) -> Said {
    let a = match called {
        Called::Ready(a) => a,
        Called::Pending(p) => {
            p.leak_loans();
            panic!("a framer answered SHORT");
        }
    };
    let y = a.get(|o| o.yielded);
    Said {
        outcome: a.outcome(),
        framing: a.get(|o| o.framing),
        wire_len: y.wire_len,
        pieces: a.read(&k.pieces)[..y.pieces_len as usize].to_vec(),
    }
}

/// One dialled connection, kept alive across exchanges.
struct Conn {
    // Dropped first (CLOSE runs), then the host that bound it.
    t: Opened<Transport>,
    _host: Host,
    framing: u64,
    stream: u64,
    h2: bool,
    request: Vec<u8>,
    chunk: usize,
    response_body: Vec<u8>,
    preface_sent: bool,
    answer: Vec<u8>,
}

const TARGET: &[u8] = b"http://127.0.0.1:9/v1/chat/completions";

fn request(t: &mut Opened<Transport>, body: usize) -> Vec<u8> {
    let fields: [(&[u8], &[u8]); 6] = [
        (b"method", b"POST"),
        (b"path", b"/v1/chat/completions"),
        (b"host", b"127.0.0.1:9"),
        (b"content-type", b"application/json"),
        (
            b"authorization",
            b"Bearer sk-bench-0000000000000000000000000000",
        ),
        (b"x-request-id", b"01J9Z3K4M5N6P7Q8R9S0T1V2W3"),
    ];
    let cl = body.to_string();
    let payload = vec![b'x'; body];
    let mut e = Loans::<EncodeIn>::new();
    e.fields(|l| {
        for (n, v) in &fields {
            l.push(|f| {
                f.name(n).value(v);
            });
        }
        l.push(|f| {
            f.name(b"content-length").value(cl.as_bytes());
        });
    })
    .body(&payload);
    let keys = lend_sink!(e);
    match t.call::<{ slot::ENCODE }>(e) {
        Called::Ready(a) => {
            assert_eq!(a.outcome(), Outcome::Ready);
            let n = a.get(|o| o.yielded).wire_len as usize;
            a.read(&keys.wire)[..n].to_vec()
        }
        Called::Pending(p) => {
            p.leak_loans();
            panic!("encode answered SHORT");
        }
    }
}

impl Conn {
    fn new(h2: bool, req_body: usize, chunk: usize, resp_body: usize) -> Self {
        let host = new_host();
        let mut t = if h2 {
            open(&host, r#"{"advanced.upstream_h2_prior_knowledge":true}"#)
        } else {
            open(&host, r#"{"advanced.upstream_http1_only":true}"#)
        };
        let mut b = Loans::<BeginIn>::new();
        b.side(SIDE_DIAL).scheme(1).target(TARGET);
        let keys = lend_sink!(b);
        let bo = said(t.call::<{ slot::BEGIN }>(b), &keys);
        assert_eq!(bo.outcome, Outcome::Ready, "begin");
        let request = request(&mut t, req_body);
        let mut conn = Self {
            t,
            _host: host,
            framing: bo.framing,
            stream: 0,
            h2,
            request,
            chunk,
            response_body: vec![b'y'; resp_body],
            preface_sent: false,
            answer: Vec::new(),
        };
        if h2 {
            let preface = conn.answer();
            conn.ingest(&preface);
        }
        conn
    }

    fn emit(&mut self, bytes: &[u8], end: bool) -> Said {
        let mut m = Loans::<EmitIn>::new();
        m.framing(self.framing)
            .stream(self.stream)
            .bytes(bytes)
            .end_of_frame(u32::from(end));
        let keys = lend_sink!(m);
        let mo = said(self.t.call::<{ slot::EMIT }>(m), &keys);
        assert_eq!(mo.outcome, Outcome::Ready, "emit");
        mo
    }

    fn ingest(&mut self, bytes: &[u8]) -> Said {
        let mut i = Loans::<IngestIn>::new();
        i.framing(self.framing).bytes(bytes);
        let keys = lend_sink!(i);
        let io = said(self.t.call::<{ slot::INGEST }>(i), &keys);
        assert_eq!(io.outcome, Outcome::Ready, "ingest");
        io
    }

    /// The far end's answer to the current stream, built into the reused `answer` buffer.
    fn answer(&mut self) -> Vec<u8> {
        let mut a = std::mem::take(&mut self.answer);
        a.clear();
        let body = &self.response_body;
        if !self.h2 {
            use std::io::Write;
            let _ = write!(
                a,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\ndate: Thu, 12 Nov 2026 10:00:00 GMT\r\nx-ratelimit-remaining: 99\r\n\r\n",
                body.len()
            );
            a.extend_from_slice(body);
            return a;
        }
        let frame = |a: &mut Vec<u8>, ty: u8, flags: u8, id: u32, payload: &[u8]| {
            let n = payload.len();
            a.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8, ty, flags]);
            a.extend_from_slice(&id.to_be_bytes());
            a.extend_from_slice(payload);
        };
        if !self.preface_sent {
            // SETTINGS: INITIAL_WINDOW_SIZE at its largest, so a request body is never held.
            frame(&mut a, 4, 0, 0, b"\x00\x04\x7f\xff\xff\xff");
            frame(&mut a, 4, 1, 0, &[]); // SETTINGS ACK
            self.preface_sent = true;
            return a;
        }
        // The connection window the request body spent, given back.
        let spent = u32::try_from(self.request.len()).unwrap_or(u32::MAX);
        frame(&mut a, 8, 0, 0, &spent.to_be_bytes());
        let id = (self.stream * 2 - 1) as u32;
        // :status 200 (static index 8), content-type: application/json (literal, indexed name 31).
        const HPACK: &[u8] = b"\x88\x0f\x10\x10application/json";
        frame(&mut a, 1, 4, id, HPACK);
        for (n, part) in body.chunks(16_384).enumerate() {
            let last = (n + 1) * 16_384 >= body.len();
            frame(&mut a, 0, u8::from(last), id, part);
        }
        a
    }

    /// One whole exchange: the request emitted (in `chunk`-byte parts), its wire taken, the
    /// answer ingested and its pieces read through to the stream's end.
    fn exchange(&mut self) {
        self.stream += 1;
        let req = std::mem::take(&mut self.request);
        let mut at = 0;
        while at < req.len() {
            let n = self.chunk.min(req.len() - at);
            let end = at + n == req.len();
            self.emit(&req[at..at + n], end);
            at += n;
        }
        self.request = req;
        let answer = self.answer();
        let mut o = self.ingest(&answer);
        self.answer = answer;
        let mut guard = 0;
        loop {
            if o.pieces.iter().any(|p| p.flags & PIECE_END != 0) {
                break;
            }
            guard += 1;
            assert!(guard < 64, "the answer never ended");
            o = self.ingest(&[]);
        }
    }
}

fn bench_encode(c: &mut Criterion) {
    let mut g = c.benchmark_group("encode");
    for body in [256usize, 64 * 1024] {
        let payload = vec![b'x'; body];
        let cl = body.to_string();
        let names: [(&[u8], &[u8]); 7] = [
            (b"path", b"/v1/chat/completions"),
            (b"host", b"api.example.test"),
            (b"content-type", b"application/json"),
            (
                b"authorization",
                b"Bearer sk-bench-0000000000000000000000000000",
            ),
            (b"x-request-id", b"01J9Z3K4M5N6P7Q8R9S0T1V2W3"),
            (b"accept", b"*/*"),
            (b"content-length", cl.as_bytes()),
        ];
        let host = new_host();
        let mut t = open(&host, "");
        let mut once = || {
            let mut e = Loans::<EncodeIn>::new();
            e.fields(|l| {
                for (n, v) in &names {
                    l.push(|f| {
                        f.name(n).value(v);
                    });
                }
            })
            .body(&payload)
            .method(b"POST");
            let keys = lend_sink!(e);
            let eo = said(t.call::<{ slot::ENCODE }>(e), &keys);
            assert_eq!(eo.outcome, Outcome::Ready);
            eo.wire_len
        };
        if std::env::var_os("BUSBAR_BENCH_ALLOCS").is_some() {
            let counted = A.armed_here(b"", || {
                for _ in 0..1000 {
                    once();
                }
            });
            let allocs = counted.allocs as f64 / 1000.0;
            let mut best = u64::MAX;
            for _ in 0..7 {
                let t0 = cpu::thread_ns();
                for _ in 0..2000 {
                    std::hint::black_box(once());
                }
                best = best.min((cpu::thread_ns() - t0) / 2000);
            }
            eprintln!("allocs encode_{body}: {allocs:.1} allocs/encode, {best} cpu-ns/encode");
        }
        g.throughput(Throughput::Bytes(body as u64));
        g.bench_function(format!("post_{body}"), |b| b.iter(&mut once));
    }
    g.finish();
}

/// `(name, h2, request body, emit chunk, response body)`.
const CASES: &[(&str, bool, usize, usize, usize)] = &[
    ("h1_small", false, 512, usize::MAX, 1024),
    (
        "h1_large_req_chunked_emit",
        false,
        256 * 1024,
        16 * 1024,
        1024,
    ),
    ("h1_large_resp", false, 512, usize::MAX, 256 * 1024),
    ("h2_small", true, 512, usize::MAX, 1024),
    (
        "h2_large_req_chunked_emit",
        true,
        256 * 1024,
        16 * 1024,
        1024,
    ),
    ("h2_large_resp", true, 512, usize::MAX, 60 * 1024),
];

fn report_allocs() {
    if std::env::var_os("BUSBAR_BENCH_ALLOCS").is_none() {
        return;
    }
    for &(name, h2, req, chunk, resp) in CASES {
        let mut conn = Conn::new(h2, req, chunk, resp);
        for _ in 0..8 {
            conn.exchange();
        }
        let n = 200u64;
        let exchanges = A.armed_here(b"", || {
            for _ in 0..n {
                conn.exchange();
            }
        });
        // The answer itself is built by the bench each exchange: count that apart.
        let answers = A.armed_here(b"", || {
            for _ in 0..n {
                let a = conn.answer();
                conn.answer = std::hint::black_box(a);
            }
        });
        // Thread CPU time, the least of several runs: steadier than wall time on a shared host.
        let mut best = u64::MAX;
        for _ in 0..7 {
            let t0 = cpu::thread_ns();
            for _ in 0..50 {
                conn.exchange();
            }
            best = best.min((cpu::thread_ns() - t0) / 50);
        }
        eprintln!(
            "allocs {name}: {:.1} allocs/exchange, {:.0} bytes/exchange, {best} cpu-ns/exchange",
            (exchanges.allocs - answers.allocs) as f64 / n as f64,
            (exchanges.alloc_bytes - answers.alloc_bytes) as f64 / n as f64,
        );
    }
}

fn bench_exchange(c: &mut Criterion) {
    report_allocs();
    let mut g = c.benchmark_group("dial_exchange");
    for &(name, h2, req, chunk, resp) in CASES {
        g.throughput(Throughput::Bytes((req + resp) as u64));
        g.bench_function(name, |b| {
            b.iter_batched_ref(
                || {
                    let mut conn = Conn::new(h2, req, chunk, resp);
                    conn.exchange();
                    conn
                },
                |conn| {
                    for _ in 0..16 {
                        conn.exchange();
                    }
                },
                BatchSize::LargeInput,
            );
        });
    }
    g.finish();
}

criterion_group!(benches, bench_encode, bench_exchange);
criterion_main!(benches);
