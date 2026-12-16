// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the session test modules share: an answer read back record by record, and the heads, lines and
//! HTTP/2 bytes they drive a session with.

use busbar_plugin_sdk::records::{tag as generic, Records, Reply, U32Rec, Writer};
use busbar_plugin_sdk::transport::tag;

/// One answer: `(tag, body)` per record, in order.
pub(crate) type Answer = Vec<(u16, Vec<u8>)>;

/// What an HTTP/2 client opens with: the preface and an empty SETTINGS frame.
pub(crate) const H2_OPENING: &[u8] =
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

pub(crate) fn read(reply: &Reply) -> Answer {
    Records::new(reply.as_bytes())
        .map(|rec| match rec {
            Ok(rec) => (rec.tag, rec.body.to_vec()),
            Err(_) => panic!("an answer is not well-formed records"),
        })
        .collect()
}

/// The stream a STREAM_* record names (its body's first eight bytes).
pub(crate) fn stream(body: &[u8]) -> u64 {
    u64::from_le_bytes(
        body[..8]
            .try_into()
            .expect("a stream record names its stream"),
    )
}

/// Every byte an answer writes to the conn, in order: the tail of each WIRE_PART (its body is the 16-byte
/// label, then the bytes).
pub(crate) fn written(answer: &Answer) -> Vec<u8> {
    answer
        .iter()
        .flat_map(|(t, body)| match *t {
            tag::WIRE_PART => &body[16..],
            _ => &[][..],
        })
        .copied()
        .collect()
}

pub(crate) fn count(answer: &Answer, t: u16) -> usize {
    answer.iter().filter(|(got, _)| *got == t).count()
}

/// A response head stating `status` and the given lines.
pub(crate) fn status(status: u32, lines: &[(&str, &str)]) -> Reply {
    let mut w = Reply::new();
    w.put_pod(
        generic::H_STATUS,
        &U32Rec {
            value: status,
            _r: 0,
        },
    )
    .expect("status");
    for (name, value) in lines {
        w.put_pair(generic::PAIR, name, value.as_bytes())
            .expect("line");
    }
    w
}

/// Trailers: PAIR records.
pub(crate) fn pairs(lines: &[(&str, &str)]) -> Vec<u8> {
    let mut w = Reply::new();
    for (name, value) in lines {
        w.put_pair(generic::PAIR, name, value.as_bytes())
            .expect("pair");
    }
    w.as_bytes().to_vec()
}

/// The wire with hyper's `date:` line taken out (its value is the wall clock).
pub(crate) fn dateless(wire: &[u8]) -> String {
    String::from_utf8_lossy(wire)
        .split_inclusive("\r\n")
        .filter(|line| !line.starts_with("date: "))
        .collect()
}

/// An HTTP/2 HEADERS frame (END_STREAM, END_HEADERS) for a body-less `GET https://test/` on wire stream
/// `stream`.
pub(crate) fn h2_get(stream: u32) -> Vec<u8> {
    let mut frame = b"\x00\x00\x09\x01\x05".to_vec();
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(b"\x82\x86\x84\x41\x04test");
    frame
}
