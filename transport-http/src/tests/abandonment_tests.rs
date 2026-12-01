// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A dropped accepted session releases its hub.

use super::*;
use busbar_plugin_sdk::records::{tag as generic, Reply, U32Rec, Writer};

#[test]
fn dropping_accepted_session_releases_held_204_hub() {
    let mut out = Reply::new();
    // The held head lives in hyper's path: the fast path keeps no response object.
    let mut session = ServerSession::begin("", false, 1, &mut out)
        .expect("begin")
        .hyper_only();
    session
        .ingest(2, b"GET / HTTP/1.1\r\nhost: example.test\r\n\r\n", &mut out)
        .expect("request");
    let mut head = Reply::new();
    head.put_pod(generic::H_STATUS, &U32Rec { value: 204, _r: 0 })
        .expect("status");
    session
        .head(FIRST_STREAM, false, head.as_bytes())
        .expect("held head");
    let weak = Arc::downgrade(&session.hub);
    drop(session);
    assert!(
        weak.upgrade().is_none(),
        "held response retained the session hub"
    );
}
