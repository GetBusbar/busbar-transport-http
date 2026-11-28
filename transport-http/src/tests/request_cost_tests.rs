// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PER-REQUEST COST of the accepted side (SPEED-INGRESS): what one request on a warm kept-alive HTTP/1.1
//! conn makes on the heap, from its bytes arriving to the end of its answer, driven as core drives it today
//! (`ingest`, then `emit` of HEAD, BODY and END, each alone). Counted with the allocation watch on this thread,
//! call by call; every answer is written into storage the test funded before the count, and nothing is read
//! back until the count is over, so only the session's own blocks are counted.

use busbar_plugin_sdk::ffi::test_watch::Watch;
use busbar_plugin_sdk::memio::records::piece;
use busbar_plugin_sdk::records::{tag as generic, Fixed, Records, Reply, U32Rec, Writer};
use busbar_plugin_sdk::transport::tag;

use crate::server::ServerSession;

#[global_allocator]
pub(crate) static WATCH: Watch = Watch::new();

/// Room for any one answer of these tests.
const ANSWER: usize = 16 * 1024;

const GET: &[u8] = b"GET /healthz HTTP/1.1\r\nhost: busbar.test\r\nauthorization: Bearer k\r\n\r\n";

/// The answer's head as core writes it: a status and three lines, one of them under a name outside the
/// standard ones.
fn answer_head() -> Reply {
    let mut w = Reply::new();
    w.put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .expect("status");
    for (name, value) in [
        ("content-type", "text/plain"),
        ("content-length", "2"),
        ("x-request-id", "0123456789abcdef"),
    ] {
        w.put_pair(generic::PAIR, name, value.as_bytes())
            .expect("line");
    }
    w
}

/// The four answers of one request (`ingest`, HEAD, BODY, END), each in its own room funded beforehand.
struct Answers {
    rooms: [Vec<u8>; 4],
    lens: [usize; 4],
}

impl Answers {
    fn new() -> Self {
        Answers {
            rooms: std::array::from_fn(|_| vec![0u8; ANSWER]),
            lens: [0; 4],
        }
    }

    /// The records of answer `i`.
    fn records(&self, i: usize) -> Vec<(u16, Vec<u8>)> {
        Records::new(&self.rooms[i][..self.lens[i]])
            .map(|rec| {
                let rec = rec.expect("an answer is well-formed records");
                (rec.tag, rec.body.to_vec())
            })
            .collect()
    }

    /// Whether the request's head was told, and the bytes the answers wrote, in order.
    fn exchange(&self) -> (bool, Vec<u8>) {
        let told = self.records(0).iter().any(|(t, _)| *t == tag::STREAM_HEAD);
        let mut wire = Vec::new();
        for i in 0..4 {
            for (t, body) in self.records(i) {
                if t == tag::WIRE_PART {
                    wire.extend_from_slice(&body[16..]);
                }
            }
        }
        (told, wire)
    }
}

/// Call `i` of one request served as core serves it today (`stream`: the number this session gives it).
/// Allocates nothing of its own.
fn call(s: &mut ServerSession, i: usize, now: u64, stream: u64, head: &[u8], a: &mut Answers) {
    let mut out = Fixed::new(&mut a.rooms[i]);
    let head = [head];
    let body: [&[u8]; 1] = [b"ok"];
    match i {
        0 => s.ingest(now, GET, &mut out),
        1 => s.emit(now + 1, stream, piece::HEAD, (0, 0), &head, &mut out),
        2 => s.emit(now + 2, stream, piece::BODY, (0, 0), &body, &mut out),
        _ => s.emit(now + 3, stream, piece::END, (0, 0), &[], &mut out),
    }
    .expect("the call is answered");
    a.lens[i] = out.len();
}

/// What a warm kept-alive request may make, call by call (`ingest`, HEAD, BODY, END), after the conn served
/// two requests (hyper's per-thread state and the conn's own tables are made by then). Measured with this
/// test on 19 Nov (SPEED-INGRESS): 20 blocks before (6, 8, 6, 0), these 17 after.
///
/// * `ingest` (5): the read pipe's block for the request's bytes (the SDK's `MemIo`, 1); hyper's parse of
///   the head (its own buffers and views, 3);
///   the request's parts, boxed until their head records are written straight into the answer (1). No
///   buffer of its own for the head records, no channel for the answer, no new room for the stream's record.
/// * HEAD (7): the answer's header map (its index and its entries, 2); ONE copy of core's head that every
///   line's value is a view of, and its shared count (2), whatever the number of lines; the name of the
///   one line outside the standard names (1); the write pipe's block and the label queue of the bytes hyper
///   encoded (1 + 1). The answer waits for hyper in the stream's own record: nothing is made to hand it over.
/// * BODY (5): the body bytes core handed (1; the stream's outbound queue holds a body handed in one piece
///   in its own record); the write pipe's block and the label queue (1 + 1); hyper's own, as it ends the
///   message and waits for the next head with a bound on its arrival (2).
/// * END (0): its end mark only.
const WARM_REQUEST_BLOCKS: [usize; 4] = [5, 7, 5, 0];

#[test]
fn a_warm_kept_alive_request_makes_no_block_it_can_do_without() {
    let head = answer_head();
    let mut a = Answers::new();
    let mut s = {
        let mut out = Fixed::new(&mut a.rooms[0]);
        ServerSession::begin("", false, 1, &mut out).expect("an accepted conn begins")
    };
    for (now, stream) in [(10, 1), (20, 2)] {
        for i in 0..4 {
            call(&mut s, i, now, stream, head.as_bytes(), &mut a);
        }
        let (told, wire) = a.exchange();
        assert!(told && wire.ends_with(b"\r\n\r\nok"), "{wire:?}");
    }
    let mut blocks = [0usize; 4];
    for (i, made) in blocks.iter_mut().enumerate() {
        let freed = WATCH.armed_here(b"", || call(&mut s, i, 30, 3, head.as_bytes(), &mut a));
        *made = freed.allocs;
    }
    let (told, wire) = a.exchange();
    assert!(
        told && wire.starts_with(b"HTTP/1.1 200 OK\r\n") && wire.ends_with(b"\r\n\r\nok"),
        "{:?}",
        String::from_utf8_lossy(&wire)
    );
    eprintln!("REQUEST-COST blocks by call {blocks:?} (bounds {WARM_REQUEST_BLOCKS:?})");
    for (i, call) in ["ingest", "HEAD", "BODY", "END"].into_iter().enumerate() {
        assert!(
            blocks[i] <= WARM_REQUEST_BLOCKS[i],
            "{call} made {} blocks, more than the {} it must ({blocks:?} by call)",
            blocks[i],
            WARM_REQUEST_BLOCKS[i]
        );
    }
}
