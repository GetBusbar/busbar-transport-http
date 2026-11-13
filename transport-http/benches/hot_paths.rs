// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DOOR'S HOT PATHS, driven through its own table the way the host drives it: `encode`, and a
//! dialled keep-alive exchange per iteration (`emit` the request, `ingest` the answer) on HTTP/1.1
//! and HTTP/2, with small and large bodies. A counting allocator reports allocations per exchange
//! before the timed runs (`BUSBAR_BENCH_ALLOCS=1`).

#![allow(unsafe_code, missing_docs, clippy::missing_safety_doc)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::sync::atomic::{AtomicU64, Ordering};

use busbar_contract::abi::mechanism::call::{
    AbiStr, Blob, Field, InHead, Op, OutHead, Outcome, BLOB_ABSENT, BLOB_JSON,
};
use busbar_contract::abi::mechanism::lifecycle::{slot as life, OpenIn, OpenOut};
use busbar_contract::abi::mechanism::ticket::Ticket;
use busbar_contract::abi::transport::{
    slot, BeginIn, EmitIn, EncodeIn, FramePiece, FramerOut, FramerSink, IngestIn, Ops, PIECE_END,
    SIDE_DIAL,
};
use busbar_transport_http::door;
use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};

struct Counting;
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

// SAFETY: every call is forwarded unchanged to `System`; the counters are relaxed atomics.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(l.size() as u64, Ordering::Relaxed);
        // SAFETY: forwarded with the caller's layout.
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p` came from `System` with `l`.
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(n as u64, Ordering::Relaxed);
        // SAFETY: forwarded unchanged.
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn z<T>() -> T {
    // SAFETY: every ABI frame here is plain C data; all-zero is a valid value of each.
    unsafe { zeroed() }
}

fn s(t: &[u8]) -> AbiStr {
    // SAFETY: the bench's own bytes, live for every call they are passed to.
    unsafe { AbiStr::from_raw_parts(t.as_ptr(), t.len()) }
}

fn ops() -> &'static Ops {
    // SAFETY: `door()` answers the `'static` door of this crate, whose table is `Ops`.
    unsafe { &*(*door()).ops().cast::<Ops>() }
}

/// # Safety
/// `I`/`O` are the slot's own ABI frames, and `inst` this door's instance.
unsafe fn call<I, O>(
    op: Option<Op>,
    inst: *mut c_void,
    i: &mut I,
    o: &mut O,
    index: u32,
) -> Outcome {
    // SAFETY: `I` leads with an `InHead`, `O` with an `OutHead`.
    unsafe {
        let ih = std::ptr::from_mut(i).cast::<InHead>();
        (*ih).size = size_of::<I>() as u32;
        (*ih).op = index;
        (*ih).ticket = Ticket {
            slot: 1,
            generation: 1,
        };
        let oh = std::ptr::from_mut(o).cast::<OutHead>();
        (*oh).size = size_of::<O>() as u32;
        (op.expect("filled"))(
            inst,
            std::ptr::from_ref(i).cast(),
            std::ptr::from_mut(o).cast(),
        )
        .outcome()
    }
}

fn open(json: &str) -> *mut c_void {
    let mut i: OpenIn = z();
    i.settings = Blob {
        ptr: json.as_ptr(),
        len: json.len(),
        flags: 0,
        fmt: if json.is_empty() {
            BLOB_ABSENT
        } else {
            BLOB_JSON
        },
    };
    let mut o: OpenOut = z();
    // SAFETY: the open slot's own frames, no instance yet.
    let r = unsafe {
        call(
            ops().head.open,
            std::ptr::null_mut(),
            &mut i,
            &mut o,
            life::OPEN,
        )
    };
    assert_eq!(r, Outcome::Ready);
    o.instance
}

const WIRE: usize = 1 << 20;
const FRAME: usize = 1 << 20;
const PIECES: usize = 64;

/// The host's buffers for one connection.
struct Host {
    wire: Vec<u8>,
    frame: Vec<u8>,
    pieces: Vec<FramePiece>,
}

impl Host {
    fn new() -> Self {
        Self {
            wire: vec![0; WIRE],
            frame: vec![0; FRAME],
            pieces: vec![z(); PIECES],
        }
    }
    fn sink(&mut self) -> FramerSink {
        FramerSink {
            wire: self.wire.as_mut_ptr(),
            wire_cap: WIRE,
            frame: self.frame.as_mut_ptr(),
            frame_cap: FRAME,
            pieces: self.pieces.as_mut_ptr(),
            pieces_cap: PIECES,
            now_monotonic_ns: 5_000_000_000,
            now_unix_ns: 1_790_000_000_000_000_000,
            heads: std::ptr::null_mut(),
            heads_cap: 0,
        }
    }
}

/// One dialled connection, kept alive across exchanges.
struct Conn {
    inst: *mut c_void,
    framing: u64,
    host: Host,
    stream: u64,
    h2: bool,
    request: Vec<u8>,
    chunk: usize,
    response_body: Vec<u8>,
    preface_sent: bool,
    answer: Vec<u8>,
}

const TARGET: &[u8] = b"http://127.0.0.1:9/v1/chat/completions";

fn request(body: usize) -> Vec<u8> {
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
    let mut f: Vec<Field> = fields
        .iter()
        .map(|(n, v)| Field {
            name: s(n),
            value: s(v),
        })
        .collect();
    f.push(Field {
        name: s(b"content-length"),
        value: s(cl.as_bytes()),
    });
    let payload = vec![b'x'; body];
    let mut host = Host::new();
    let mut e: EncodeIn = z();
    e.fields = f.as_ptr();
    e.fields_len = f.len();
    e.body = payload.as_ptr();
    e.body_len = payload.len();
    e.sink = host.sink();
    let mut eo: FramerOut = z();
    // SAFETY: the encode slot's own frames over live buffers.
    let r = unsafe {
        call(
            ops().encode,
            std::ptr::null_mut(),
            &mut e,
            &mut eo,
            slot::ENCODE,
        )
    };
    assert_eq!(r, Outcome::Ready);
    host.wire[..eo.yielded.wire_len as usize].to_vec()
}

impl Conn {
    fn new(h2: bool, req_body: usize, chunk: usize, resp_body: usize) -> Self {
        let inst = if h2 {
            open(r#"{"advanced.upstream_h2_prior_knowledge":true}"#)
        } else {
            open(r#"{"advanced.upstream_http1_only":true}"#)
        };
        let mut host = Host::new();
        let mut b: BeginIn = z();
        b.side = SIDE_DIAL;
        b.scheme = 1;
        b.target = s(TARGET);
        b.sink = host.sink();
        let mut bo: FramerOut = z();
        // SAFETY: the begin slot's own frames over live buffers.
        let r = unsafe { call(ops().begin, inst, &mut b, &mut bo, slot::BEGIN) };
        assert_eq!(r, Outcome::Ready, "begin");
        let mut conn = Self {
            inst,
            framing: bo.framing,
            host,
            stream: 0,
            h2,
            request: request(req_body),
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

    fn emit(&mut self, bytes: *const u8, len: usize, end: bool) -> FramerOut {
        let mut m: EmitIn = z();
        m.framing = self.framing;
        m.stream = self.stream;
        m.bytes = bytes;
        m.len = len;
        m.end_of_frame = u32::from(end);
        m.sink = self.host.sink();
        let mut mo: FramerOut = z();
        // SAFETY: the emit slot's own frames over live buffers.
        let r = unsafe { call(ops().emit, self.inst, &mut m, &mut mo, slot::EMIT) };
        assert_eq!(r, Outcome::Ready, "emit");
        mo
    }

    fn ingest(&mut self, bytes: &[u8]) -> FramerOut {
        let mut i: IngestIn = z();
        i.framing = self.framing;
        i.bytes = bytes.as_ptr();
        i.len = bytes.len();
        i.sink = self.host.sink();
        let mut io: FramerOut = z();
        // SAFETY: the ingest slot's own frames over live buffers.
        let r = unsafe { call(ops().ingest, self.inst, &mut i, &mut io, slot::INGEST) };
        assert_eq!(r, Outcome::Ready, "ingest");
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
            self.emit(req[at..].as_ptr(), n, end);
            at += n;
        }
        self.request = req;
        let answer = self.answer();
        let mut o = self.ingest(&answer);
        self.answer = answer;
        let mut guard = 0;
        loop {
            let pieces = &self.host.pieces[..o.yielded.pieces_len as usize];
            if pieces.iter().any(|p| p.flags & PIECE_END != 0) {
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
        let fields: Vec<Field> = names
            .iter()
            .map(|(n, v)| Field {
                name: s(n),
                value: s(v),
            })
            .collect();
        let mut host = Host::new();
        let mut once = || {
            let mut e: EncodeIn = z();
            e.fields = fields.as_ptr();
            e.fields_len = fields.len();
            e.body = payload.as_ptr();
            e.body_len = payload.len();
            e.method = s(b"POST");
            e.sink = host.sink();
            let mut eo: FramerOut = z();
            // SAFETY: the encode slot's own frames over live buffers.
            let r = unsafe {
                call(
                    ops().encode,
                    std::ptr::null_mut(),
                    &mut e,
                    &mut eo,
                    slot::ENCODE,
                )
            };
            assert_eq!(r, Outcome::Ready);
            eo.yielded.wire_len
        };
        if std::env::var_os("BUSBAR_BENCH_ALLOCS").is_some() {
            let a0 = ALLOCS.load(Ordering::Relaxed);
            for _ in 0..1000 {
                once();
            }
            let allocs = (ALLOCS.load(Ordering::Relaxed) - a0) as f64 / 1000.0;
            let mut best = u64::MAX;
            for _ in 0..7 {
                let t0 = thread_cpu_ns();
                for _ in 0..2000 {
                    std::hint::black_box(once());
                }
                best = best.min((thread_cpu_ns() - t0) / 2000);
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
        let (a0, b0) = (
            ALLOCS.load(Ordering::Relaxed),
            BYTES.load(Ordering::Relaxed),
        );
        for _ in 0..n {
            conn.exchange();
        }
        let (a1, b1) = (
            ALLOCS.load(Ordering::Relaxed),
            BYTES.load(Ordering::Relaxed),
        );
        // The answer itself is built by the bench each exchange: count that apart.
        let (c0, d0) = (
            ALLOCS.load(Ordering::Relaxed),
            BYTES.load(Ordering::Relaxed),
        );
        for _ in 0..n {
            let a = conn.answer();
            conn.answer = std::hint::black_box(a);
        }
        let (c1, d1) = (
            ALLOCS.load(Ordering::Relaxed),
            BYTES.load(Ordering::Relaxed),
        );
        // Thread CPU time, the least of several runs: steadier than wall time on a shared host.
        let mut best = u64::MAX;
        for _ in 0..7 {
            let t0 = thread_cpu_ns();
            for _ in 0..50 {
                conn.exchange();
            }
            best = best.min((thread_cpu_ns() - t0) / 50);
        }
        eprintln!(
            "allocs {name}: {:.1} allocs/exchange, {:.0} bytes/exchange, {best} cpu-ns/exchange",
            ((a1 - a0) - (c1 - c0)) as f64 / n as f64,
            ((b1 - b0) - (d1 - d0)) as f64 / n as f64,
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

/// This thread's CPU time, in nanoseconds.
fn thread_cpu_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `t` is a live, writable `timespec`.
    let r = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
    assert_eq!(r, 0);
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}
