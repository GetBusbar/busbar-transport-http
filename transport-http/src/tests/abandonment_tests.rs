// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A dropped accepted session releases its hub.

use super::*;
use std::task::Waker;

use busbar_plugin_sdk::records::{tag as generic, Fixed, Records, Reply, U32Rec, Writer};
use busbar_plugin_sdk::transport::tag;
use bytes::Buf as _;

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

#[test]
fn abort_clears_queued_unconsumed_answer() {
    let mut out = Reply::new();
    let mut session = ServerSession::begin("", false, 1, &mut out)
        .expect("begin")
        .hyper_only();
    session
        .ingest(2, b"GET / HTTP/1.1\r\nhost: example.test\r\n\r\n", &mut out)
        .expect("request");
    let mut head = Reply::new();
    head.put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .expect("status");
    session
        .head(FIRST_STREAM, true, head.as_bytes())
        .expect("queued answer");
    session.hub.reset(FIRST_STREAM, 0).expect("reset");
    let polled = {
        let mut st = session.hub.lock();
        st.take_answer(FIRST_STREAM, Waker::noop())
    };
    assert!(
        matches!(polled, Poll::Ready(Err(_))),
        "aborted stream must not deliver an already queued response"
    );
}

#[test]
fn dropping_out_body_with_pending_trailers_reports_cancel() {
    let mut mio = MemIo::new();
    let hub = Hub::new(mio.executor(), mio.labels());
    let id = hub.lock().open(Some(OutQueue::new(None)), None, 1);
    hub.lock().told(id);
    hub.queue(id, b"hi", u64::MAX).expect("queue body");
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        http::header::HeaderName::from_static("x-sum"),
        HeaderValue::from_static("1"),
    );
    hub.trailers(id, trailers).expect("queue trailers");
    hub.end(id).expect("end stream");

    let mut body = OutBody::new(hub.clone(), id, true);
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) else {
        panic!("expected data frame");
    };
    let mut data = frame.into_data().expect("data frame");
    assert_eq!(data.remaining(), 2);
    data.advance(2);
    drop(data);
    assert!(!body.is_end_stream(), "trailers are still pending");
    drop(body);

    let mut out = Reply::new();
    finish(&mut mio, &hub, &mut out, 2, Call::Ingest).expect("finish");
    let resets = Records::new(out.as_bytes())
        .filter(|r| matches!(r, Ok(rec) if rec.tag == tag::STREAM_RESET))
        .count();
    assert_eq!(
        resets, 1,
        "dropping a body with undelivered trailers must report cancellation"
    );
}

#[test]
fn unsent_no_new_streams_reserves_control_room_for_final_event() {
    let mut mio = MemIo::new();
    let hub = Hub::new(mio.executor(), mio.labels());
    hub.lock().no_new = true;
    hub.tell(Event::Writable(FIRST_STREAM));
    hub.tell(Event::End(FIRST_STREAM));

    // 32 bytes fits Writable (16) + End (16), leaving zero bytes for NO_NEW_STREAMS or WAKE_AT.
    let mut room = [0u8; 32];
    let mut out = Fixed::new(&mut room);
    finish(&mut mio, &hub, &mut out, 2, Call::Ingest)
        .expect("final event must reserve control room for unsent NO_NEW_STREAMS");
    let first_tags: Vec<u16> = Records::new(out.as_bytes())
        .map(|r| r.expect("record").tag)
        .collect();
    assert_eq!(first_tags, [tag::STREAM_WRITABLE, tag::WAKE_AT]);

    let mut rest = Reply::new();
    finish(&mut mio, &hub, &mut rest, 3, Call::Ingest).expect("deferred records drain");
    let rest_tags: Vec<u16> = Records::new(rest.as_bytes())
        .map(|r| r.expect("record").tag)
        .collect();
    assert_eq!(rest_tags, [tag::STREAM_END, tag::NO_NEW_STREAMS]);
}

#[test]
fn trailer_conversion_error_resets_stream_instead_of_dropping_trailers() {
    let mut mio = MemIo::new();
    let hub = Hub::new(mio.executor(), mio.labels());
    let shared = Bytes::from(vec![b'x'; 32 * 1024]);
    let mut trailers = http::HeaderMap::new();
    for _ in 0..520 {
        trailers.append(
            http::header::HeaderName::from_static("x-big"),
            HeaderValue::from_maybe_shared(shared.clone()).expect("value"),
        );
    }
    assert!(
        !tell_trailers(&hub, FIRST_STREAM, &trailers),
        "oversized trailers must fail conversion"
    );

    let mut out = Reply::new();
    finish(&mut mio, &hub, &mut out, 2, Call::Ingest).expect("finish");
    let tags: Vec<u16> = Records::new(out.as_bytes())
        .map(|r| r.expect("record").tag)
        .collect();
    assert_eq!(tags, [tag::STREAM_RESET]);
}
