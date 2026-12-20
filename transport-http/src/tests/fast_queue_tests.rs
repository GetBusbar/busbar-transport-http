// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_sdk::records::{Fixed, Records};
use busbar_plugin_sdk::transport::tag;

#[test]
fn deferred_large_request_drains_every_piece_before_end() {
    // The current parser only admits small requests. Exercise the deferred queue directly.
    let mut mio = MemIo::new();
    let mut fast = Fast::new(mio.io(), mio.labels());
    let body: Vec<_> = (0..40_000).map(|i| (i % 251) as u8).collect();
    fast.events.push_back(Event::Body {
        stream: 1,
        bytes: body.clone().into(),
    });
    fast.events.push_back(Event::End(1));
    let mut got = Vec::new();
    let mut tags = Vec::new();
    let mut room = vec![0; 16 * 1024 + 40];
    for now in 1..=3 {
        let mut out = Fixed::new(&mut room);
        fast.finish(&mut mio, &mut out, now, Call::Ingest).unwrap();
        for record in Records::new(out.as_bytes()) {
            let record = record.unwrap();
            if record.tag == tag::STREAM_BODY {
                got.extend_from_slice(&record.body[16..]);
            }
            tags.push(record.tag);
        }
    }
    assert_eq!(got.len(), body.len());
    assert_eq!(got, body);
    assert_eq!(
        tags,
        [
            tag::STREAM_BODY,
            tag::WAKE_AT,
            tag::STREAM_BODY,
            tag::WAKE_AT,
            tag::STREAM_BODY,
            tag::STREAM_END,
        ]
    );
}
