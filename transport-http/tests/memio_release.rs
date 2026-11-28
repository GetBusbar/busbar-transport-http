// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The helper's `MemIo` (the labelled output model) releases everything a conn allocated when its last
//! handle is dropped, and the far end's bytes it held are wiped before they are released. Ported from the
//! engine's `busbar-plugin-sdk` `tests/memio_release.rs` when that MemIo was cut (WIRE-022 / E-MEMIO): the
//! same four properties, asserted on the conn transports now run. Counted with the allocation watch on this
//! thread only: what the scope allocated and did not free is what a dropped conn leaves held.
#![forbid(unsafe_code)]

use std::future::poll_fn;
use std::mem::MaybeUninit;
use std::pin::Pin;
use std::time::Duration;

use busbar_plugin_sdk::ffi::test_watch::{Freed, Watch};
use busbar_plugin_sdk::memio::records::{Buf, END_FAILED, END_FLUSH, END_SHUTDOWN};
use busbar_plugin_sdk::memio::{Ended, MemIo, MemStream, Ran, Shape};
use hyper::rt::{Read, ReadBuf};

#[global_allocator]
static WATCH: Watch = Watch::new();

const MINUTE: u64 = 60_000_000_000;
const GET: &[u8] = b"GET / HTTP/1.1\r\nhost: peer.test\r\n\r\n";
/// Bytes the far end sent; the watch reports any freed block that still holds them.
const CANARY: &[u8; 32] = b"far-end-request-bytes-0123456789";

/// Bytes the scope allocated and did not free, and the blocks they are in.
fn held(freed: &Freed) -> (usize, usize) {
    (
        freed.alloc_bytes.saturating_sub(freed.bytes),
        freed.allocs.saturating_sub(freed.count),
    )
}

/// Lets every label through as stated and ends a stream as the serializer said.
struct AsStated;
impl Shape for AsStated {
    fn label(&self, stream: u64, class: u32) -> (u64, u32) {
        (stream, class)
    }
    fn wrote(&mut self, _: u64, _: u32, _: usize) {}
    fn sealed(&self, stream: u64, _: u32, _: u32, _: u32) -> Option<u64> {
        Some(stream)
    }
    fn end(&mut self, stream: u64, how: Ended) -> Option<(u64, u32, u32)> {
        Some(match how {
            Ended::Flush => (stream, END_FLUSH, 0),
            Ended::Shutdown => (stream, END_SHUTDOWN, 0),
            Ended::Failed(code) => (stream, END_FAILED, code),
        })
    }
}

/// An HTTP/1.1 server conn over `m` with hyper's thirty-second header-read timeout.
fn http1_server(m: &mut MemIo) {
    let io = m.io();
    let timer = m.timer();
    m.spawn(async move {
        let mut b = hyper::server::conn::http1::Builder::new();
        b.timer(timer).header_read_timeout(Duration::from_secs(30));
        let service =
            hyper::service::service_fn(|_: hyper::Request<hyper::body::Incoming>| async {
                Ok::<_, std::convert::Infallible>(hyper::Response::new(String::from("ok")))
            });
        let _ = b.serve_connection(io, service).await;
    });
}

/// The `200` status lines in what `flush` wrote.
fn served(m: &mut MemIo) -> usize {
    let mut out = Buf::default();
    let left = m.flush(&mut out, &mut AsStated);
    assert!(!left.fault && !left.full, "the answer did not leave whole");
    out.0.windows(12).filter(|w| *w == b"HTTP/1.1 200").count()
}

/// One request served on a kept-alive conn, which then waits for the next one.
fn served_once() -> MemIo {
    let mut m = MemIo::new();
    http1_server(&mut m);
    m.run(MINUTE, 256);
    m.feed(GET);
    m.run(MINUTE + 1_000, 256);
    assert_eq!(served(&mut m), 1, "the request was not served");
    m
}

/// A task that reads 8 bytes at a time until EOF, so it never holds more than 8 of them.
fn reader(m: &mut MemIo) {
    let mut io: MemStream = m.io();
    m.spawn(async move {
        let mut raw = [MaybeUninit::<u8>::uninit(); 8];
        loop {
            let mut rb = ReadBuf::uninit(&mut raw);
            let _ = poll_fn(|cx| Pin::new(&mut io).poll_read(cx, rb.unfilled())).await;
            if rb.filled().is_empty() {
                return;
            }
        }
    });
}

#[test]
fn a_conn_dropped_between_requests_holds_no_bytes() {
    // hyper's one-time per-thread state is made outside the counted scope.
    drop(served_once());
    let freed = WATCH.armed_here(b"", || drop(served_once()));
    eprintln!("MEMIO-HELD dropped-idle {:?}", held(&freed));
    assert_eq!(
        held(&freed),
        (0, 0),
        "a served conn dropped while it waits for its next request left bytes held"
    );
}

#[test]
fn a_conn_closed_by_eof_holds_no_bytes() {
    drop(served_once());
    let freed = WATCH.armed_here(b"", || {
        let mut m = served_once();
        m.feed(&[]);
        assert_eq!(m.run(MINUTE + 2_000, 256), Ran::Closed);
        drop(m);
    });
    eprintln!("MEMIO-HELD closed-eof {:?}", held(&freed));
    assert_eq!(held(&freed), (0, 0), "a conn closed by EOF left bytes held");
}

/// The labelled conn's successor of the engine's attributed-output case: a label sink the protocol library
/// still holds, a task parked on a sleep and a task parked on the reader keep nothing of a dropped conn.
#[test]
fn a_labelled_conn_dropped_with_parked_wakers_holds_no_bytes() {
    use hyper::rt::Timer as _;
    let freed = WATCH.armed_here(b"", || {
        let mut m = MemIo::new();
        let labels = m.labels();
        labels.span(1, false, 4);
        let timer = m.timer();
        m.spawn(async move {
            timer.sleep(Duration::from_secs(30)).await;
        });
        reader(&mut m);
        assert_eq!(m.run(0, 256), Ran::Idle);
        drop(m);
        // The sink outlives the conn: a label stated now has nowhere to go and is dropped.
        labels.span(1, false, 1);
        drop(labels);
    });
    eprintln!("MEMIO-HELD labelled {:?}", held(&freed));
    assert_eq!(
        held(&freed),
        (0, 0),
        "a labelled conn, its label queue or a parked waker was left held after the conn was dropped"
    );
}

#[test]
fn the_far_ends_bytes_are_wiped_before_the_conn_releases_them() {
    let freed = WATCH.armed_here(CANARY, || {
        let mut m = MemIo::new();
        reader(&mut m);
        m.run(0, 256);
        // Read through the pipe, 8 bytes at a time.
        m.feed(CANARY);
        m.run(1, 256);
        // Still in the pipe, unread, when the conn ends.
        m.feed(CANARY);
        drop(m);
    });
    eprintln!(
        "MEMIO-HELD wipe {:?} canary_blocks {}",
        held(&freed),
        freed.blocks_containing_canary
    );
    assert_eq!(
        held(&freed),
        (0, 0),
        "the conn's buffers were never released"
    );
    assert_eq!(
        freed.blocks_containing_canary, 0,
        "a buffer still held the far end's bytes when it was freed"
    );
}
