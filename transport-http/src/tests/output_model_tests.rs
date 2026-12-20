// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE BOUNDARY TEST, plugin side: this image's sessions driven as the engine drives them, with every answer
//! read by the reference host (`busbar_plugin_sdk::memio::reference::Checker`), which applies rules L1 to
//! L7 and L9 of the output model record by record. The image proves alone here, with no engine; the engine's
//! adapter proves alone against the reference transport; the boot test then only confirms that the two meet.
//!
//! The first case is the first slice: `GET /healthz` on an HTTP/1.1 conn, answered 200 with a two-byte body.
//! Rule L8 (which no record can show) is proven by reading the wire so far with the END piece withheld.

use busbar_plugin_sdk::memio::records::{
    piece, Answer, Rec, END_FAILED, END_FLUSH, END_NO_BODY, RESET_NOT_PROCESSED, S_MULTIPLEX,
    WIRE_CONTROL, WIRE_PAYLOAD,
};
use busbar_plugin_sdk::memio::reference::{Breach, Checker};
use busbar_plugin_sdk::records::{tag as generic, Reply, U64Rec, Writer};
use busbar_plugin_sdk::transport::SH_END_STREAM;

use crate::client::ClientSession;
use crate::common::{h2_get, status, H2_OPENING};
use crate::server::ServerSession;
use crate::settings::Settings;

const HEALTHZ: &[u8] = b"GET /healthz HTTP/1.1\r\nhost: busbar.test\r\n\r\n";

/// An accepted session and the host that checks it.
struct Served {
    session: ServerSession,
    host: Checker,
    now: u64,
}

impl Served {
    fn begin(alpn: &str) -> Served {
        let mut out = Reply::new();
        let session = ServerSession::begin(alpn, !alpn.is_empty(), 1, &mut out).expect("begin");
        let mut host = Checker::new();
        host.begin(out.as_bytes())
            .expect("begin answers SESSION first");
        Served {
            session,
            host,
            now: 1,
        }
    }

    fn check(&mut self, out: &Reply) -> Result<(), Breach> {
        self.host.answer(out.as_bytes())
    }

    fn ingest(&mut self, bytes: &[u8]) -> Reply {
        self.now += 1;
        let mut out = Reply::new();
        self.session
            .ingest(self.now, bytes, &mut out)
            .expect("ingest");
        self.check(&out).expect("the answer keeps the output model");
        out
    }

    fn timer(&mut self) -> Reply {
        self.now += 1;
        let mut out = Reply::new();
        self.session.timer(self.now, &mut out).expect("timer");
        self.check(&out).expect("the answer keeps the output model");
        out
    }

    /// One emit, with the host told first what the engine is emitting.
    fn emit(&mut self, stream: u64, pieces: u32, arg: u32, blobs: &[&[u8]]) -> Vec<u8> {
        self.now += 1;
        let mut at = 0;
        if pieces & piece::HEAD != 0 {
            self.host.emitted_head(stream, &[]);
            at += 1;
        }
        if pieces & piece::BODY != 0 {
            self.host.emitted_body(stream, blobs[at].len());
        }
        if pieces & piece::END != 0 {
            self.host.emitted_end(stream);
        }
        if pieces == piece::REFUSE {
            self.host.emitted_refuse(stream);
        }
        let mut out = Reply::new();
        self.session
            .emit(self.now, stream, pieces, (arg, 0), blobs, &mut out)
            .expect("emit");
        self.check(&out).expect("the answer keeps the output model");
        // What the tasks wrote after the answer was cut leaves with the next call.
        let more = self.timer();
        let mut all = out.as_bytes().to_vec();
        all.extend_from_slice(more.as_bytes());
        all
    }
}

/// The parts of an answer that name `stream`, as (class, bytes).
fn parts(answer: &[u8], stream: u64) -> Vec<(u32, Vec<u8>)> {
    Answer::new(answer)
        .filter_map(|rec| match rec.expect("well-formed") {
            Rec::Part(p, bytes) if p.stream == stream => Some((p.class, bytes.to_vec())),
            _ => None,
        })
        .collect()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// THE FIRST SLICE. `GET /healthz` on an HTTP/1.1 conn: the request is announced as stream 1; the answer the
/// engine emits in one call (HEAD, BODY and END together) leaves as control parts for the head, one payload
/// part of exactly the body, and END_FLUSH with argument 0; the conn stays open for the next request.
#[test]
fn healthz_on_http1_is_labelled_whole_and_ends_after_the_engines_end() {
    let mut s = Served::begin("");
    assert_eq!(s.host.session().expect("a SESSION record").flags, 0);
    let told = s.ingest(HEALTHZ);
    let heads: Vec<_> = Answer::new(told.as_bytes())
        .filter_map(|rec| match rec.expect("well-formed") {
            Rec::Head { stream, flags } => Some((stream, flags)),
            _ => None,
        })
        .collect();
    assert_eq!(heads, [(1, SH_END_STREAM)]);

    let head = status(
        200,
        &[("content-type", "text/plain"), ("content-length", "2")],
    );
    let answer = s.emit(
        1,
        piece::HEAD | piece::BODY | piece::END,
        0,
        &[head.as_bytes(), b"ok"],
    );
    let parts = parts(&answer, 1);
    let payload: Vec<u8> = parts
        .iter()
        .filter(|(class, _)| *class == WIRE_PAYLOAD)
        .flat_map(|(_, bytes)| bytes.clone())
        .collect();
    assert_eq!(payload, b"ok");
    assert!(parts
        .first()
        .is_some_and(|(class, _)| *class == WIRE_CONTROL));
    let wire = text(s.host.wire());
    assert!(wire.starts_with("HTTP/1.1 200 OK\r\n"), "{wire}");
    assert!(wire.ends_with("\r\n\r\nok"), "{wire}");

    let end = s.host.ending(1).expect("the stream's output ended");
    assert_eq!((end.how, end.arg, end.payload), (END_FLUSH, 0, 2));
    assert_eq!(s.host.open(), 0);
    // Nothing was written for the connection itself, and the session keeps no stream.
    assert_eq!(s.host.connection_bytes(), 0);
    assert_eq!(s.session.streams(), 0);

    // Kept alive: the next request is stream 2.
    let told = s.ingest(HEALTHZ);
    assert!(Answer::new(told.as_bytes()).any(|rec| matches!(rec, Ok(Rec::Head { stream: 2, .. }))));
}

#[test]
fn a_short_final_body_fails_once_without_flushing_the_short_write() {
    for combined in [true, false] {
        let mut s = Served::begin("");
        s.ingest(HEALTHZ);
        let head = status(200, &[("content-length", "4")]);
        let answer = if combined {
            s.emit(
                1,
                piece::HEAD | piece::BODY | piece::END,
                0,
                &[head.as_bytes(), b"ab"],
            )
        } else {
            s.emit(1, piece::HEAD, 0, &[head.as_bytes()]);
            s.emit(1, piece::BODY | piece::END, 0, &[b"ab"])
        };
        assert!(parts(&answer, 1).is_empty());
        let end = s
            .host
            .ending(1)
            .expect("the short write must end the stream");
        assert_eq!((end.how, end.arg, end.payload), (END_FAILED, 0, 0));
        assert_eq!(s.host.open(), 0);
    }
}

/// Rule L8, chunked: until the END piece the wire holds no last chunk, and no end mark is stated.
#[test]
fn a_chunked_answer_is_not_complete_on_the_wire_until_the_engines_end() {
    let mut s = Served::begin("");
    s.ingest(HEALTHZ);
    let head = status(200, &[]);
    s.emit(
        1,
        piece::HEAD | piece::BODY,
        0,
        &[head.as_bytes(), b"hello"],
    );
    let wire = text(s.host.wire());
    assert!(wire.contains("transfer-encoding: chunked"), "{wire}");
    assert!(wire.ends_with("5\r\nhello\r\n"), "{wire}");
    assert!(s.host.ending(1).is_none());

    s.emit(1, piece::END, 0, &[]);
    assert!(text(s.host.wire()).ends_with("0\r\n\r\n"));
    let end = s.host.ending(1).expect("ended");
    assert_eq!((end.how, end.arg, end.payload), (END_FLUSH, 0, 5));
}

/// Rule L8, a head that is complete by itself: a 204 is not written until the END piece; the body pieces the
/// engine gives for it are not written, and the end says END_NO_BODY.
#[test]
fn a_head_that_is_complete_alone_is_kept_until_the_engines_end() {
    let mut s = Served::begin("");
    s.ingest(HEALTHZ);
    let head = status(204, &[]);
    s.emit(1, piece::HEAD, 0, &[head.as_bytes()]);
    assert!(s.host.wire().is_empty(), "{}", text(s.host.wire()));
    s.emit(1, piece::BODY, 0, &[b"dropped"]);
    assert!(s.host.wire().is_empty());

    s.emit(1, piece::END, 0, &[]);
    assert!(text(s.host.wire()).starts_with("HTTP/1.1 204 No Content\r\n"));
    let end = s.host.ending(1).expect("ended");
    assert_eq!((end.how, end.arg, end.payload), (END_FLUSH, END_NO_BODY, 0));
}

/// A length-stated body is complete at its last byte, which is the engine's to withhold. When the engine
/// gives it before END, the serializer finishes first and the end mark waits for END (rule L5).
#[test]
fn a_length_stated_body_met_before_end_states_its_end_only_at_end() {
    let mut s = Served::begin("");
    s.ingest(HEALTHZ);
    let head = status(200, &[("content-length", "2")]);
    s.emit(1, piece::HEAD | piece::BODY, 0, &[head.as_bytes(), b"ok"]);
    assert!(text(s.host.wire()).ends_with("\r\n\r\nok"));
    assert!(s.host.ending(1).is_none());
    s.emit(1, piece::END, 0, &[]);
    assert_eq!(s.host.ending(1).map(|e| e.how), Some(END_FLUSH));
}

/// The engine stops an answer: a reset before any head ends the stream failed with nothing written; a
/// refusal is a status response whose text is control, ended END_FLUSH.
#[test]
fn a_reset_ends_failed_and_a_refusal_is_control_ended_flush() {
    let mut s = Served::begin("");
    s.ingest(HEALTHZ);
    s.emit(1, piece::RESET, 0, &[]);
    assert_eq!(s.host.ending(1).map(|e| e.how), Some(END_FAILED));

    let mut s = Served::begin("");
    s.ingest(HEALTHZ);
    let answer = s.emit(1, piece::REFUSE, 503, &[b"no healthy upstream"]);
    assert!(parts(&answer, 1)
        .iter()
        .all(|(class, _)| *class == WIRE_CONTROL));
    assert!(text(s.host.wire()).ends_with("no healthy upstream"));
    let end = s.host.ending(1).expect("ended");
    assert_eq!((end.how, end.payload), (END_FLUSH, 0));
}

/// hyper's own answer to a head it cannot parse belongs to no stream: stream 0, control.
#[test]
fn the_librarys_own_400_is_the_connections() {
    let mut s = Served::begin("");
    let answer = s.ingest(b"not http at all\r\n\r\n");
    let own = parts(answer.as_bytes(), 0);
    assert!(!own.is_empty());
    assert!(text(s.host.wire()).starts_with("HTTP/1.1 400 "));
    assert_eq!(s.host.open(), 0);
}

/// The goodbye: parts, an END_FAILED for each stream still open, then CLOSE.
#[test]
fn the_goodbye_ends_every_open_stream_failed_and_closes() {
    let mut s = Served::begin("");
    s.ingest(HEALTHZ);
    let mut out = Reply::new();
    s.session
        .emit(9, 0, piece::CLOSE, (0, 0), &[], &mut out)
        .expect("goodbye");
    s.check(&out).expect("the goodbye keeps the output model");
    assert_eq!(s.host.ending(1).map(|e| e.how), Some(END_FAILED));
    assert!(Answer::new(out.as_bytes()).any(|rec| matches!(rec, Ok(Rec::Close(_)))));
}

/// HTTP/2 on the accepted side: the session states S_MULTIPLEX with its two windows, a request's stream
/// number is its wire stream, and the preface leaves on stream 0.
#[test]
fn an_h2_conn_states_multiplexing_and_its_preface_is_the_connections() {
    let s = Served::begin("h2");
    let session = s.host.session().expect("a SESSION record");
    assert_eq!(session.flags, S_MULTIPLEX);
    assert_eq!(session.stream_window, 1 << 20);
    assert_eq!(session.conn_window, 4 << 20);
    assert!(s.host.connection_bytes() > 0);
}

/// A dialled session and the host that checks it.
struct Dialled {
    session: ClientSession,
    host: Checker,
    now: u64,
}

impl Dialled {
    fn begin(alpn: &str) -> Dialled {
        Self::with_settings(alpn, Settings::default())
    }

    fn with_settings(alpn: &str, settings: Settings) -> Dialled {
        let mut out = Reply::new();
        let session = ClientSession::begin(alpn, false, settings, 1, &mut out)
            .expect("a dialled conn begins");
        let mut host = Checker::new();
        host.begin(out.as_bytes())
            .expect("begin answers SESSION first");
        Dialled {
            session,
            host,
            now: 1,
        }
    }

    /// Opens an exchange; `sealed` are the lengths of the slots the head declares. `None`: STREAM_BUSY.
    fn open(&mut self, pieces: u32, blobs: &[&[u8]], sealed: &[u32]) -> Option<u64> {
        self.now += 1;
        let mut out = Reply::new();
        self.session
            .emit(self.now, 0, pieces, (0, 0), blobs, &mut out)
            .expect("emit");
        let body = if pieces & piece::BODY != 0 {
            blobs[1].len()
        } else {
            0
        };
        let id = self
            .host
            .opening(out.as_bytes(), sealed, body, pieces & piece::END != 0)
            .expect("the request keeps the output model")?;
        self.pump();
        Some(id)
    }

    fn pump(&mut self) {
        self.now += 1;
        let mut out = Reply::new();
        self.session.timer(self.now, &mut out).expect("timer");
        self.host
            .answer(out.as_bytes())
            .expect("the answer keeps the output model");
    }

    fn ingest(&mut self, bytes: &[u8]) -> Reply {
        self.now += 1;
        let mut out = Reply::new();
        self.session
            .ingest(self.now, bytes, &mut out)
            .expect("ingest");
        self.host
            .answer(out.as_bytes())
            .expect("the answer keeps the output model");
        out
    }
}

/// A request head for `POST /x/submitted` with one sealed header value of `key_len` bytes and a stated body length.
fn messages_head(key_len: u32, body_len: u64, sealed_query: Option<u32>) -> Reply {
    let mut w = Reply::new();
    w.put_text(generic::H_METHOD, "POST").expect("fits");
    w.put_text(generic::H_PATH, "/x/submitted").expect("fits");
    w.put_text(generic::H_AUTHORITY, "stub.test").expect("fits");
    w.put_text(generic::H_SCHEME, "http").expect("fits");
    w.put_pair(generic::PAIR, "content-type", b"application/json")
        .expect("fits");
    if let Some(len) = sealed_query {
        let mut body = Vec::new();
        body.extend_from_slice(&3u32.to_le_bytes());
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(b"key");
        w.put(generic::H_SEALED_QUERY, &body).expect("fits");
    }
    let mut body = Vec::new();
    body.extend_from_slice(&9u32.to_le_bytes());
    body.extend_from_slice(&key_len.to_le_bytes());
    body.extend_from_slice(b"x-api-key");
    w.put(generic::H_SEALED_PAIR, &body).expect("fits");
    w.put_pod(generic::H_BODY_LEN, &U64Rec { value: body_len })
        .expect("fits");
    w
}

/// THE SECOND SLICE. One `POST /x/submitted` to a peer over HTTP/1.1: the request is labelled on the
/// stream STREAM_OPENED announced, its head is control with the sealed key's place stated (no byte of a
/// value or a filler is in the image's output), its body payload, and its end END_FLUSH; the answer comes
/// back as head, body, end; a second request while the first is in flight is STREAM_BUSY.
#[test]
fn one_post_to_a_peer_on_http1_is_labelled_sealed_and_whole() {
    const BODY: &[u8] = br#"{"names":"m","max_values":1}"#;
    let mut d = Dialled::begin("http/1.1");
    let head = messages_head(40, BODY.len() as u64, None);
    let id = d
        .open(
            piece::HEAD | piece::BODY | piece::END,
            &[head.as_bytes(), BODY],
            &[40],
        )
        .expect("the conn is free");

    let wire = text(d.host.wire());
    assert!(wire.starts_with("POST /x/submitted HTTP/1.1\r\n"), "{wire}");
    // The host wrote slot 0 (`A` forty times) where the key belongs; the image wrote no filler.
    let sealed = format!("x-api-key: {}\r\n", "A".repeat(40));
    assert!(wire.contains(&sealed), "{wire}");
    assert!(!wire.contains("xxxx"), "{wire}");
    assert!(wire.ends_with(&text(BODY)), "{wire}");
    let end = d.host.ending(id).expect("the request's output ended");
    assert_eq!(
        (end.how, end.arg, end.payload),
        (END_FLUSH, 0, BODY.len() as u64)
    );

    // In flight: the session cannot carry a second request.
    let again = messages_head(40, 0, None);
    assert_eq!(
        d.open(piece::HEAD | piece::END, &[again.as_bytes()], &[40]),
        None
    );

    let answer = d.ingest(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}");
    let told: Vec<_> = Answer::new(answer.as_bytes())
        .filter_map(|rec| match rec.expect("well-formed") {
            Rec::Head { stream, .. } => Some(stream),
            _ => None,
        })
        .collect();
    assert_eq!(told, [id]);
}

/// A sealed query value is appended to the target as `name=` and stated in its place, ahead of the header slots.
#[test]
fn a_sealed_query_value_is_slot_zero_in_the_target() {
    let mut d = Dialled::begin("http/1.1");
    let head = messages_head(8, 0, Some(12));
    d.open(piece::HEAD | piece::END, &[head.as_bytes()], &[12, 8])
        .expect("the conn is free");
    let wire = text(d.host.wire());
    let line = format!("POST /x/submitted?key={} HTTP/1.1\r\n", "A".repeat(12));
    assert!(wire.starts_with(&line), "{wire}");
    assert!(
        wire.contains(&format!("x-api-key: {}\r\n", "B".repeat(8))),
        "{wire}"
    );
}

/// 1.6.0 refuses a sealed query value on an HTTP/2 dial (R_UNSUPPORTED), before anything of the request
/// reaches hyper: hyper's HTTP/2 client loses the target's sealed places (h2 clears a request's extensions
/// before it encodes the head), so the filler would leave in `:path` and the header slots would be numbered
/// as if no query slot existed. Nothing of the refused request is on the wire, and the conn still carries
/// the next request. Full support arrives with the I/O-layer framer (W-FORK-LABELS).
#[test]
fn an_h2_dial_refuses_a_sealed_query_value_and_writes_nothing_of_it() {
    let mut d = Dialled::begin("h2");
    let before = d.host.wire().to_vec();
    let head = messages_head(8, 0, Some(12));
    let mut out = Reply::new();
    d.now += 1;
    let refused = d.session.emit(
        d.now,
        0,
        piece::HEAD | piece::END,
        (0, 0),
        &[head.as_bytes()],
        &mut out,
    );
    let fail = refused.expect_err("an HTTP/2 dial refuses a sealed query value");
    assert_eq!(
        fail.code(),
        busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
        "{fail:?}"
    );
    assert!(
        Answer::new(out.as_bytes()).all(|rec| !matches!(
            rec,
            Ok(Rec::Part(..)) | Ok(Rec::Sealed(..)) | Ok(Rec::Opened(..))
        )),
        "the refused request left something"
    );
    d.pump();
    assert_eq!(
        d.host.wire(),
        before.as_slice(),
        "the refused request reached the wire"
    );
    assert!(!text(d.host.wire()).contains("xxxx"));
    // The conn carries the next request, which has no sealed query value.
    let next = messages_head(8, 0, None);
    assert!(
        d.open(piece::HEAD | piece::END, &[next.as_bytes()], &[8])
            .is_some(),
        "the conn still carries a request"
    );
}

/// An HTTP/2 dial states S_MULTIPLEX; a stream the far end refuses comes back RESET_NOT_PROCESSED.
#[test]
fn an_h2_dial_states_multiplexing() {
    let d = Dialled::begin("h2");
    let session = d.host.session().expect("a SESSION record");
    assert_eq!(session.flags, S_MULTIPLEX);
    assert!(session.stream_window > 0 && session.stream_window <= session.conn_window);
}

/// A complete HTTP/2 frame, using the same uncompressed fixtures as `h2_get`.
fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    frame.extend_from_slice(&[kind, flags]);
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn h2_reset(stream: u32, reason: h2::Reason) -> Vec<u8> {
    h2_frame(3, 0, stream, &u32::from(reason).to_be_bytes())
}

fn frame_payloads(wire: &[u8], kind: u8, stream: u32) -> Vec<Vec<u8>> {
    let mut rest = wire
        .strip_prefix(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .unwrap_or(wire);
    let mut found = Vec::new();
    while !rest.is_empty() {
        assert!(rest.len() >= 9, "complete frame header");
        let len = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) as usize;
        assert!(rest.len() >= 9 + len, "complete frame payload");
        if rest[3] == kind && u32::from_be_bytes(rest[5..9].try_into().unwrap()) == stream {
            found.push(rest[9..9 + len].to_vec());
        }
        rest = &rest[9 + len..];
    }
    found
}

fn empty_h2_request(d: &mut Dialled) -> u64 {
    let head = messages_head(8, 0, None);
    let id = d
        .open(piece::HEAD | piece::END, &[head.as_bytes()], &[8])
        .expect("opened");
    d.ingest(&h2_frame(4, 0, 0, &[]));
    assert_eq!(d.host.ending(id).map(|end| end.how), Some(END_FLUSH));
    assert!(
        !frame_payloads(d.host.wire(), 1, 1).is_empty(),
        "request serialized"
    );
    id
}

#[test]
fn h2_wire_labels_survive_out_of_order_completion() {
    use crate::hub::{finish, Call, Hub, Sink};
    use hyper::serialization::{End, Labels};

    let mut mio = busbar_plugin_sdk::memio::MemIo::new();
    let hub = Hub::new(mio.executor(), mio.labels());
    hub.translates();
    let labels = Sink { hub: hub.clone() };
    for wire in [1, 3, 5] {
        let mut st = hub.lock();
        st.h2 = true;
        let id = st.open(None, None, 0);
        st.told(id);
        st.next_request(id);
        drop(st.engine_end(id, false));
        drop(st);
        labels.request(Some(wire));
    }
    for (wire, expected) in [(3, 2), (1, 1), (5, 3)] {
        labels.end(wire, End::Flush);
        let mut out = Reply::new();
        finish(&mut mio, &hub, &mut out, 1, Call::Ingest).expect("flush");
        let ends: Vec<_> = Answer::new(out.as_bytes())
            .filter_map(|rec| match rec.expect("record") {
                Rec::End(end) => Some(end.stream),
                _ => None,
            })
            .collect();
        assert_eq!(ends, [expected]);
    }
    assert_eq!(hub.lock().streams(), 0);
}

#[test]
fn h2_peer_refusal_marks_only_unprocessed_requests_retryable() {
    for (reason, flags) in [
        (h2::Reason::REFUSED_STREAM, RESET_NOT_PROCESSED),
        (h2::Reason::CANCEL, 0),
    ] {
        let mut d = Dialled::begin("h2");
        let id = empty_h2_request(&mut d);
        let out = d.ingest(&h2_reset(1, reason));
        let resets: Vec<_> = Answer::new(out.as_bytes())
            .filter_map(|rec| match rec.expect("record") {
                Rec::Reset(reset) => Some((reset.stream, reset.flags)),
                _ => None,
            })
            .collect();
        assert_eq!(resets, [(id, flags)]);
    }
}

#[test]
fn h2_engine_cancel_after_empty_request_serialization_cancels_the_wire_stream() {
    for (piece, arg, expected) in [
        (piece::RESET, 0, h2::Reason::CANCEL),
        (piece::REFUSE, 0, h2::Reason::CANCEL),
        (piece::RESET, 7, h2::Reason::REFUSED_STREAM),
        (piece::REFUSE, 500, h2::Reason::INTERNAL_ERROR),
    ] {
        let mut d = Dialled::begin("h2");
        let id = empty_h2_request(&mut d);
        let mut out = Reply::new();
        d.session
            .emit(d.now + 1, id, piece, (arg, 0), &[], &mut out)
            .expect("cancel");
        d.host
            .answer(out.as_bytes())
            .expect("cancel keeps output model");
        d.pump();
        assert_eq!(
            frame_payloads(d.host.wire(), 3, 1),
            [u32::from(expected).to_be_bytes().to_vec()]
        );
        let delayed = d.ingest(&h2_frame(1, 5, 1, &[0x88]));
        assert!(!Answer::new(delayed.as_bytes())
            .any(|rec| matches!(rec, Ok(Rec::Head { stream, .. }) if stream == id)));
    }
}

fn max_streams(limit: u8) -> Vec<u8> {
    h2_frame(4, 0, 0, &[0, 3, 0, 0, 0, limit])
}

#[test]
fn cancelled_or_expired_h2_opens_never_reach_the_peer() {
    for timeout in [false, true] {
        let settings = Settings {
            request_timeout: std::time::Duration::from_secs(1),
            ..Settings::default()
        };
        let mut d = Dialled::with_settings("h2", settings);
        for chunk in max_streams(0).chunks(2) {
            d.ingest(chunk);
        }
        let head = messages_head(8, 0, None);
        let id = d
            .open(piece::HEAD | piece::END, &[head.as_bytes()], &[8])
            .unwrap();
        assert!(d.host.ending(id).is_none());
        let mut out = Reply::new();
        if timeout {
            d.now = 2_000_000_000;
            d.session.timer(d.now, &mut out).unwrap();
            assert!(Answer::new(out.as_bytes()).any(|rec| matches!(
                rec, Ok(Rec::Reset(r)) if r.stream == id && r.code == crate::hub::RESET_TIMEOUT
            )));
        } else {
            d.now += 1;
            d.session
                .emit(d.now, id, piece::RESET, (0, 0), &[], &mut out)
                .unwrap();
        }
        d.host.answer(out.as_bytes()).unwrap();
        d.ingest(&max_streams(1));
        d.pump();
        assert!(frame_payloads(d.host.wire(), 1, 1).is_empty());
        assert!(frame_payloads(d.host.wire(), 3, 1).is_empty());
        assert_eq!(d.host.ending(id).unwrap().how, END_FAILED);
        let next = d
            .open(piece::HEAD | piece::END, &[head.as_bytes()], &[8])
            .unwrap();
        assert_eq!(frame_payloads(d.host.wire(), 1, 1).len(), 1);
        assert_eq!(d.host.ending(next).unwrap().how, END_FLUSH);
    }
}

fn queued_h2_requests(count: usize) -> (Dialled, Vec<u64>) {
    let mut d = Dialled::begin("h2");
    d.ingest(&max_streams(0));
    let head = messages_head(8, 0, None);
    let ids = (0..count)
        .map(|_| {
            d.open(piece::HEAD | piece::END, &[head.as_bytes()], &[8])
                .unwrap()
        })
        .collect();
    (d, ids)
}

#[test]
fn lowering_the_limit_at_a_poll_boundary_keeps_unwritten_heads_cancellable() {
    let (mut d, ids) = queued_h2_requests(200);
    // One run admits a burst but runs out of polls between tasks. Hyper can
    // already have assigned the next wire ID without writing its HEADERS.
    d.ingest(&max_streams(200));
    let written = ids
        .iter()
        .take_while(|&&id| d.host.ending(id).is_some())
        .count();
    assert!(written > 0 && written < ids.len());
    d.ingest(&max_streams(0));
    for &id in &ids[written..] {
        let mut out = Reply::new();
        d.now += 1;
        d.session
            .emit(d.now, id, piece::RESET, (0, 0), &[], &mut out)
            .unwrap();
        d.host.answer(out.as_bytes()).unwrap();
    }
    d.ingest(&max_streams(200));
    d.pump();
    for &id in &ids[written..] {
        assert_eq!(d.host.ending(id).unwrap().how, END_FAILED);
    }
    let next_wire = 2 * written as u32 + 1;
    assert!(frame_payloads(d.host.wire(), 1, next_wire).is_empty());
    assert!(frame_payloads(d.host.wire(), 3, next_wire).is_empty());
}

#[test]
fn final_h2_uploads_remain_cancellable_across_a_credit_burst() {
    let mut d = Dialled::begin("h2");
    let window = |size| h2_frame(4, 0, 0, &[0, 4, 0, 0, 0, size]);
    d.ingest(&window(0));
    let head = messages_head(8, 1, None);
    let mut uploads = Vec::new();
    for n in 0..crate::hub::RUN_BUDGET + 40 {
        let id = d
            .open(
                piece::HEAD | piece::BODY | piece::END,
                &[head.as_bytes(), b"x"],
                &[8],
            )
            .unwrap();
        let wire = 2 * n + 1;
        let response = d.ingest(&h2_frame(1, 5, wire, &[0x88]));
        assert!(Answer::new(response.as_bytes()).any(|r| matches!(
            r, Ok(Rec::Head { stream, flags }) if stream == id && flags & SH_END_STREAM != 0
        )));
        assert!(d.host.ending(id).is_none());
        uploads.push((id, wire));
    }

    // The body tasks can consume the whole poll budget before the writer runs.
    // Revoke credit immediately, then cut the first still-unwritten upload.
    d.ingest(&window(1));
    d.ingest(&window(0));
    let &(cut, wire) = uploads
        .iter()
        .find(|&&(id, _)| d.host.ending(id).is_none())
        .expect("some uploads still blocked");
    let mut out = Reply::new();
    d.now += 1;
    d.session
        .emit(d.now, cut, piece::RESET, (7, 0), &[], &mut out)
        .unwrap();
    d.host.answer(out.as_bytes()).unwrap();
    d.ingest(&window(1));
    d.pump();
    assert!(frame_payloads(d.host.wire(), 0, wire).is_empty());
    assert_eq!(
        frame_payloads(d.host.wire(), 3, wire),
        [7u32.to_be_bytes().to_vec()]
    );
    for (id, _) in uploads {
        let expected = if id == cut { END_FAILED } else { END_FLUSH };
        assert_eq!(d.host.ending(id).unwrap().how, expected);
    }
}

#[test]
fn final_h2_responses_flush_before_credit_can_be_revoked() {
    for alpn in ["h2", ""] {
        let mut s = Served::begin(alpn);
        let window = |size| h2_frame(4, 0, 0, &[0, 4, 0, 0, 0, size]);
        let mut opening = H2_OPENING.to_vec();
        opening.extend(window(0));
        s.ingest(&opening);
        let head = status(200, &[]);
        let mut burst = window(1);
        // Wake 150 response writers and 150 request readers in one ingest.
        // Leave a second byte on the last stream so there is always a RESET
        // to send, even if every writer ran before the poll limit.
        let streams = (1..=299u32).step_by(2);
        for wire in streams.clone() {
            let mut request = h2_get(wire);
            request[4] = 4; // END_HEADERS only
            s.ingest(&request);
            let body: &[u8] = if wire == 299 { b"xy" } else { b"x" };
            s.emit(
                u64::from(wire),
                piece::HEAD | piece::BODY | piece::END,
                0,
                &[head.as_bytes(), body],
            );
            assert!(s.host.ending(u64::from(wire)).is_none());
            burst.extend(h2_frame(0, 1, wire, &[]));
        }

        s.ingest(&burst);
        let flushed = s.host.ending(1);
        s.ingest(&window(0));
        let cut = streams
            .clone()
            .find(|&wire| s.host.ending(u64::from(wire)).is_none())
            .unwrap();
        let before = frame_payloads(s.host.wire(), 0, cut);
        s.emit(u64::from(cut), piece::RESET, 7, &[]);
        s.ingest(&window(2));
        s.timer();
        assert_eq!(frame_payloads(s.host.wire(), 0, cut), before);
        assert_eq!(
            frame_payloads(s.host.wire(), 3, cut),
            [7u32.to_be_bytes().to_vec()]
        );
        assert_eq!(flushed.unwrap().how, END_FLUSH);
        for wire in streams {
            let expected = if wire == cut { END_FAILED } else { END_FLUSH };
            assert_eq!(s.host.ending(u64::from(wire)).unwrap().how, expected);
        }
        assert_eq!(s.session.streams(), 0);
    }
}

#[test]
fn eof_drains_all_queued_h2_exchanges_before_close() {
    use busbar_plugin_sdk::memio::records::tag;
    use std::collections::BTreeSet;

    let (mut d, ids) = queued_h2_requests(crate::hub::RUN_BUDGET as usize + 40);
    let mut resets = BTreeSet::new();
    let mut out = d.ingest(&[]);
    for _ in 0..4 {
        let mut immediate = false;
        for rec in Answer::new(out.as_bytes()) {
            match rec.unwrap() {
                Rec::Reset(r) => {
                    assert_eq!(r.flags, RESET_NOT_PROCESSED);
                    assert!(resets.insert(r.stream));
                }
                Rec::Other(tag::WAKE_AT, bytes) => {
                    immediate = crate::common::stream(bytes) == d.now;
                }
                Rec::Close(_) => {
                    assert_eq!(resets, ids.iter().copied().collect());
                    for id in ids {
                        assert_eq!(d.host.ending(id).unwrap().how, END_FAILED);
                    }
                    return;
                }
                _ => {}
            }
        }
        assert!(immediate, "unfinished exchanges need another poll");
        d.now += 1;
        out = Reply::new();
        d.session.timer(d.now, &mut out).unwrap();
        d.host.answer(out.as_bytes()).unwrap();
    }
    panic!("EOF never closed the connection");
}

#[test]
fn h2_connect_refusals_use_the_peer_stream_even_across_gaps() {
    for alpn in ["h2", ""] {
        let mut s = Served::begin(alpn);
        let mut opening = H2_OPENING.to_vec();
        opening.extend(h2_get(1));
        for id in [3, 9] {
            opening.extend(h2_frame(1, 4, id, b"\x42\x07CONNECT\x41\x04test"));
        }
        let split = opening.len() - 7;
        let mut heads = Vec::new();
        for bytes in [&opening[..split], &opening[split..]] {
            let out = s.ingest(bytes);
            heads.extend(
                Answer::new(out.as_bytes()).filter_map(|rec| match rec.unwrap() {
                    Rec::Head { stream, .. } => Some(stream),
                    _ => None,
                }),
            );
        }
        assert_eq!(heads, [1, 3, 9]);
        for id in [3, 9] {
            s.emit(id, piece::REFUSE, 403, &[b"denied"]);
            assert_eq!(s.host.ending(id).unwrap().how, END_FLUSH);
            assert_eq!(frame_payloads(s.host.wire(), 1, id as u32).len(), 1);
        }
    }
}

#[test]
fn a_saturated_h2_dial_releases_one_queued_request_per_free_slot() {
    let mut d = Dialled::begin("h2");
    d.ingest(&max_streams(1));
    let head = messages_head(8, 0, None);
    let mut open = || {
        d.open(piece::HEAD | piece::END, &[head.as_bytes()], &[8])
            .unwrap()
    };
    let first = open();
    let cancelled = open();
    let next = open();
    assert_eq!(d.host.ending(first).unwrap().how, END_FLUSH);
    assert!(d.host.ending(next).is_none());
    let mut out = Reply::new();
    d.now += 1;
    d.session
        .emit(d.now, cancelled, piece::RESET, (0, 0), &[], &mut out)
        .unwrap();
    d.host.answer(out.as_bytes()).unwrap();
    assert_eq!(d.host.ending(cancelled).unwrap().how, END_FAILED);
    d.ingest(&h2_frame(1, 5, 1, &[0x88]));
    d.pump();
    assert_eq!(d.host.ending(next).unwrap().how, END_FLUSH);
    assert_eq!(frame_payloads(d.host.wire(), 1, 3).len(), 1);
    assert!(frame_payloads(d.host.wire(), 1, 5).is_empty());
}

#[test]
fn h2_completed_response_waiting_for_credit_does_not_time_out() {
    let settings = Settings {
        request_timeout: std::time::Duration::from_secs(1),
        ..Settings::default()
    };
    let mut d = Dialled::with_settings("h2", settings);
    let id = empty_h2_request(&mut d);
    d.ingest(&h2_frame(1, 4, 1, &[0x88]));
    let ended = d.ingest(&h2_frame(0, 1, 1, b"ok"));
    assert!(busbar_plugin_sdk::records::Records::new(ended.as_bytes())
        .any(|rec| rec.expect("record").tag == busbar_plugin_sdk::transport::tag::STREAM_END));
    let mut out = Reply::new();
    d.session
        .timer(2_000_000_000, &mut out)
        .expect("past request timeout");
    d.host
        .answer(out.as_bytes())
        .expect("timeout keeps output model");
    assert!(!Answer::new(out.as_bytes())
        .any(|rec| matches!(rec, Ok(Rec::Reset(reset)) if reset.stream == id)));
    let mut out = Reply::new();
    d.session
        .emit(2_000_000_001, id, piece::CONSUMED, (0, 2), &[], &mut out)
        .expect("return completed response credit");
    d.host
        .answer(out.as_bytes())
        .expect("credit keeps output model");
}

#[test]
fn h2_peer_cancel_of_unanswered_bodyless_request_has_one_reset_and_terminal_outcome() {
    let mut s = Served::begin("h2");
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_get(1));
    s.ingest(&opening);
    let out = s.ingest(&h2_reset(1, h2::Reason::CANCEL));
    let mut answers = out.as_bytes().to_vec();
    answers.extend_from_slice(s.timer().as_bytes());
    assert_eq!(
        Answer::new(&answers)
            .filter(|rec| matches!(rec, Ok(Rec::Reset(reset)) if reset.stream == 1))
            .count(),
        1
    );
    assert_eq!(s.host.ending(1).map(|end| end.how), Some(END_FAILED));
    assert_eq!(s.host.open(), 0);
    assert_eq!(s.session.streams(), 0);
}

#[test]
fn h2_peer_cancel_after_request_end_releases_outstanding_credit_task() {
    let mut s = Served::begin("h2");
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_frame(4, 1, 0, &[]));
    let mut head = h2_get(1);
    head[4] = 4;
    opening.extend(head);
    s.ingest(&opening);
    let ended = s.ingest(&h2_frame(0, 1, 1, b"request body"));
    assert!(busbar_plugin_sdk::records::Records::new(ended.as_bytes())
        .any(|rec| rec.expect("record").tag == busbar_plugin_sdk::transport::tag::STREAM_END));
    assert_eq!(
        s.session.streams(),
        1,
        "the unanswered request remains live before cancellation"
    );
    let out = s.ingest(&h2_reset(1, h2::Reason::CANCEL));
    let mut answers = out.as_bytes().to_vec();
    answers.extend_from_slice(s.timer().as_bytes());
    assert_eq!(
        Answer::new(&answers)
            .filter(|rec| matches!(rec, Ok(Rec::Reset(reset)) if reset.stream == 1))
            .count(),
        1
    );
    assert_eq!(s.host.ending(1).map(|end| end.how), Some(END_FAILED));
    assert_eq!(s.host.open(), 0);
    assert_eq!(
        s.session.streams(),
        0,
        "cancellation releases the reader awaiting CONSUMED"
    );
}

#[test]
fn h2_consumed_returns_receive_window_credit() {
    let mut s = Served::begin("h2");
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_frame(4, 1, 0, &[]));
    let mut head = h2_get(1);
    head[4] = 4; // END_HEADERS, with a request body still to follow.
    opening.extend(head);
    s.ingest(&opening);
    let window = s.host.session().expect("session").stream_window as usize;
    for bytes in vec![b'x'; window].chunks(16_384) {
        s.ingest(&h2_frame(0, 0, 1, bytes));
    }
    assert!(
        frame_payloads(s.host.wire(), 8, 1).is_empty(),
        "delivery alone returns no stream credit"
    );
    let mut out = Reply::new();
    s.session
        .emit(
            s.now + 1,
            1,
            piece::CONSUMED,
            (0, window as u64),
            &[],
            &mut out,
        )
        .expect("return receive credit");
    s.check(&out).expect("credit keeps output model");
    s.timer();
    let updates = frame_payloads(s.host.wire(), 8, 1);
    assert!(!updates.is_empty(), "CONSUMED reopens the stream window");
    assert_eq!(
        updates
            .iter()
            .map(
                |bytes| u32::from_be_bytes(bytes.as_slice().try_into().expect("window increment"))
                    as usize
            )
            .sum::<usize>(),
        window
    );
}

/// Two answers interleaved on one HTTP/2 connection, one of them stopped by the engine: each stream is
/// labelled with its own bytes and has its own verdict. A request's stream number is its wire stream.
#[test]
fn two_interleaved_h2_answers_one_reset_have_separate_verdicts() {
    let mut s = Served::begin("h2");
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_get(1));
    opening.extend(h2_get(3));
    let told = s.ingest(&opening);
    let heads: Vec<u64> = Answer::new(told.as_bytes())
        .filter_map(|rec| match rec.expect("well-formed") {
            Rec::Head { stream, .. } => Some(stream),
            _ => None,
        })
        .collect();
    assert_eq!(heads, [1, 3]);

    let head = status(200, &[]);
    // The head and some body of 1; the whole of 3; then the engine stops 1.
    s.emit(
        1,
        piece::HEAD | piece::BODY,
        0,
        &[head.as_bytes(), b"partial"],
    );
    assert!(
        s.host.ending(1).is_none(),
        "nothing completes 1 before its END"
    );
    let three = s.emit(
        3,
        piece::HEAD | piece::BODY | piece::END,
        0,
        &[head.as_bytes(), b"ok"],
    );
    assert!(
        parts(&three, 1).is_empty(),
        "an emit on 3 writes nothing labelled 1"
    );
    s.emit(1, piece::RESET, 0, &[]);

    let whole = s.host.ending(3).expect("stream 3 ended");
    assert_eq!((whole.how, whole.arg, whole.payload), (END_FLUSH, 0, 2));
    let cut = s.host.ending(1).expect("stream 1 ended");
    assert_eq!((cut.how, cut.payload), (END_FAILED, 7));
    assert_eq!(s.host.open(), 0);
}

/// Credit on a multiplexing session: the far end's window for a stream is reopened by the engine's
/// CONSUMED and by nothing else. With no credit given, an upload stops at the stream window the session
/// stated; an HTTP/1.1 session, which stated no S_MULTIPLEX, refuses the piece.
#[test]
fn consumed_is_refused_by_a_session_that_stated_no_multiplexing() {
    let mut s = Served::begin("");
    s.ingest(HEALTHZ);
    let mut out = Reply::new();
    let refused = s
        .session
        .emit(9, 1, piece::CONSUMED, (0, 4096), &[], &mut out);
    assert!(refused.is_err());
}

/// THE FIT CHECK. The helper states every number of the output model itself (it is written from the
/// specification, with no contract type in its records module); the contract crate is the authority. Each
/// number is compared here, so a contract that moves one fails this test by name instead of failing the boot.
#[test]
fn numbers_match_the_contract() {
    use busbar_plugin_sdk::memio::records::{self as r, tag as rt};
    use busbar_plugin_sdk::transport::{self as t, tag as ct};

    assert_eq!(rt::WIRE_PART, ct::WIRE_PART);
    assert_eq!(rt::WIRE_END, ct::WIRE_END);
    assert_eq!(rt::WIRE_SEALED, ct::WIRE_SEALED);
    assert_eq!(rt::SESSION, ct::SESSION);
    assert_eq!(rt::STREAM_BUSY, ct::STREAM_BUSY);
    assert_eq!(rt::NO_NEW_STREAMS, ct::NO_NEW_STREAMS);
    assert_eq!(rt::STREAM_HEAD, ct::STREAM_HEAD);
    assert_eq!(rt::STREAM_OPENED, ct::STREAM_OPENED);
    assert_eq!(rt::STREAM_RESET, ct::STREAM_RESET);
    assert_eq!(rt::CLOSE, ct::CLOSE);
    assert_eq!(rt::WAKE_AT, ct::WAKE_AT);

    assert_eq!(r::WIRE_CONTROL, t::WIRE_CONTROL);
    assert_eq!(r::WIRE_PAYLOAD, t::WIRE_PAYLOAD);
    assert_eq!(r::END_FLUSH, t::END_FLUSH);
    assert_eq!(r::END_SHUTDOWN, t::END_SHUTDOWN);
    assert_eq!(r::END_FAILED, t::END_FAILED);
    assert_eq!(r::END_NO_BODY, t::END_NO_BODY);
    assert_eq!(r::S_MULTIPLEX, t::S_MULTIPLEX);
    assert_eq!(r::RESET_NOT_PROCESSED, t::RESET_NOT_PROCESSED);

    assert_eq!(piece::HEAD, t::E_HEAD);
    assert_eq!(piece::BODY, t::E_BODY);
    assert_eq!(piece::TRAILERS, t::E_TRAILERS);
    assert_eq!(piece::END, t::E_END);
    assert_eq!(piece::RESET, t::E_RESET);
    assert_eq!(piece::REFUSE, t::E_REFUSE);
    assert_eq!(piece::CLOSE, t::E_CLOSE);
    assert_eq!(piece::CONSUMED, t::E_CONSUMED);
    assert_eq!(piece::TOGETHER, t::E_TOGETHER);

    // The fixed parts, byte for byte, against the contract's own records.
    let part = t::WirePart {
        stream: 7,
        class: t::WIRE_PAYLOAD,
        _r: 0,
    };
    assert_eq!(
        zerocopy_bytes(&part),
        r::WirePart {
            stream: 7,
            class: r::WIRE_PAYLOAD
        }
        .fixed()
    );
    let sealed = t::WireSealed {
        stream: 7,
        slot: 1,
        offset: 2,
        len: 3,
        _r: 0,
    };
    assert_eq!(
        zerocopy_bytes(&sealed),
        r::WireSealed {
            stream: 7,
            slot: 1,
            offset: 2,
            len: 3
        }
        .fixed()
    );
    let end = t::WireEnd {
        stream: 7,
        how: t::END_FLUSH,
        arg: t::END_NO_BODY,
    };
    assert_eq!(
        zerocopy_bytes(&end),
        r::WireEnd {
            stream: 7,
            how: r::END_FLUSH,
            arg: r::END_NO_BODY
        }
        .fixed()
    );
    let session = t::SessionRec {
        flags: t::S_MULTIPLEX,
        stream_window: 5,
        conn_window: 9,
        _r: 0,
    };
    assert_eq!(
        zerocopy_bytes(&session),
        r::SessionRec {
            flags: r::S_MULTIPLEX,
            stream_window: 5,
            conn_window: 9
        }
        .fixed()
    );
    assert_eq!(generic::H_SEALED_PAIR, 0x0027);
    assert_eq!(generic::H_SEALED_QUERY, 0x0028);
}

/// A contract record as its bytes: written as a record's body and read back.
fn zerocopy_bytes<T: busbar_plugin_sdk::records::Pod>(v: &T) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod(0x0100, v).expect("fits");
    let size = std::mem::size_of::<T>();
    w.as_bytes()[8..8 + size].to_vec()
}

/// Sealed on HTTP/2: the key's place is stated inside the header block (a never-indexed literal whose
/// length is on the wire and whose bytes are the engine's), on the stream STREAM_OPENED announced, which is
/// the engine's number and not the wire's; no byte of a filler leaves the image; the request ends whole.
#[test]
fn a_sealed_header_on_an_h2_dial_is_stated_inside_the_header_block() {
    let mut d = Dialled::begin("h2");
    let head = messages_head(16, 0, None);
    let id = d
        .open(piece::HEAD | piece::END, &[head.as_bytes()], &[16])
        .expect("an HTTP/2 conn carries several requests");
    let wire = d.host.wire();
    let key = [b'A'; 16];
    assert!(
        wire.windows(key.len()).any(|w| w == key),
        "the host wrote slot 0 where the block states it"
    );
    assert!(!wire.windows(4).any(|w| w == b"xxxx"), "no filler leaves");
    // The byte before the value is its length, raw (not Huffman-coded): 16.
    let at = wire
        .windows(key.len())
        .position(|w| w == key)
        .expect("found above");
    assert_eq!(wire[at - 1], 16);
    let end = d.host.ending(id).expect("the request's output ended");
    assert_eq!((end.how, end.payload), (END_FLUSH, 0));

    // A second request on the same conn is not busy: it is another stream.
    let again = messages_head(16, 0, None);
    let second = d
        .open(piece::HEAD | piece::END, &[again.as_bytes()], &[16])
        .expect("not busy");
    assert_ne!(second, id);
}

/// Exercise only public session entry points: hyper must admit the head before a 101 can hand it over.
fn first_upgrade_capture(chunks: &[&[u8]]) -> (ServerSession, Reply) {
    let mut out = Reply::new();
    let mut session = ServerSession::begin("", false, 1, &mut out).expect("begin");
    let mut admitted = false;
    for (index, chunk) in chunks.iter().enumerate() {
        let mut answer = Reply::new();
        session
            .ingest(index as u64 + 2, chunk, &mut answer)
            .expect("ingest");
        admitted |= Answer::new(answer.as_bytes())
            .any(|rec| matches!(rec, Ok(Rec::Head { stream: 1, .. })));
    }
    assert!(admitted, "hyper admitted the first request");
    (session, Reply::new())
}

fn first_upgrade_emit(
    session: &mut ServerSession,
    out: &mut Reply,
) -> Result<(), busbar_plugin_sdk::fail::Fail> {
    let head = status(101, &[]);
    session.emit(100, 1, piece::HEAD, (0, 0), &[head.as_bytes()], out)
}

fn assert_first_upgrade_leftover(out: &Reply, expected: &[u8]) {
    use busbar_plugin_sdk::kinds::transport::transport::tag;
    use busbar_plugin_sdk::records::Records;
    let records: Vec<_> = Records::new(out.as_bytes())
        .map(|rec| rec.expect("valid record"))
        .collect();
    assert_eq!(
        records.iter().filter(|rec| rec.tag == tag::UPGRADE).count(),
        1
    );
    let leftover: Vec<u8> = records
        .iter()
        .filter(|rec| rec.tag == tag::LEFTOVER)
        .flat_map(|rec| rec.body.iter().copied())
        .collect();
    assert_eq!(leftover, expected);
}

#[test]
fn first_upgrade_head_size_does_not_consume_leftover_capacity() {
    let mut head =
        b"GET / HTTP/1.1\r\nhost: t\r\nupgrade: websocket\r\nconnection: upgrade\r\n".to_vec();
    // Many ordinary short fields stay under hyper's field-count bound while exceeding 64 KiB.
    for _ in 0..70 {
        head.extend_from_slice(b"x-padding: ");
        head.extend(std::iter::repeat_n(b'a', 1000));
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\nframe");
    let (mut session, mut out) = first_upgrade_capture(&[&head]);
    first_upgrade_emit(&mut session, &mut out).expect("large admitted head can upgrade");
    assert_first_upgrade_leftover(&out, b"frame");
}

#[test]
fn first_upgrade_leftover_exact_limit_and_sticky_overflow() {
    use busbar_plugin_sdk::fail::failed::F_LIMIT;
    let head = b"GET / HTTP/1.1\r\nhost: t\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\n";
    let payload = vec![b'x'; 64 * 1024];
    let (mut session, mut out) = first_upgrade_capture(&[head, &payload]);
    first_upgrade_emit(&mut session, &mut out).expect("exact leftover cap");
    assert_first_upgrade_leftover(&out, &payload);

    let (mut session, mut out) = first_upgrade_capture(&[head, &payload, b"!"]);
    for _ in 0..2 {
        let fail = first_upgrade_emit(&mut session, &mut out).expect_err("overflow stays failed");
        assert_eq!(fail.code(), F_LIMIT);
        assert!(out.as_bytes().is_empty(), "no UPGRADE before limit failure");
    }
}

#[test]
fn first_upgrade_finds_leading_empty_lines_and_split_lf_or_crlf_separators() {
    for (prefix, newline) in [
        (b"\r\n\r\n".as_slice(), b"\r\n".as_slice()),
        (b"\n\n".as_slice(), b"\n".as_slice()),
    ] {
        let mut request = prefix.to_vec();
        for line in [
            b"GET / HTTP/1.1".as_slice(),
            b"host: t",
            b"upgrade: websocket",
            b"connection: upgrade",
            b"",
        ] {
            request.extend_from_slice(line);
            request.extend_from_slice(newline);
        }
        request.extend_from_slice(b"frame");
        let chunks: Vec<&[u8]> = request.chunks(1).collect();
        let (mut session, mut out) = first_upgrade_capture(&chunks);
        first_upgrade_emit(&mut session, &mut out).expect("split separator upgrades");
        assert_first_upgrade_leftover(&out, b"frame");
    }
}

/// A HEADERS frame (END_STREAM, END_HEADERS) for `HEAD https://test/` on wire stream `stream`: `:method` is
/// a literal over the static name 2, as HEAD is not in the static table.
fn h2_head(stream: u32) -> Vec<u8> {
    h2_frame(1, 5, stream, b"\x42\x04HEAD\x86\x84\x41\x04test")
}

/// An accepted HTTP/2 conn's `request` (stream 1), answered `status` with a non-empty body and END in one
/// emit: no payload part, END_NO_BODY, and no DATA frame that carries a byte.
fn assert_h2_answer_carries_no_content(request: Vec<u8>, status_code: u32) {
    let mut s = Served::begin("h2");
    let mut opening = H2_OPENING.to_vec();
    opening.extend(request);
    s.ingest(&opening);
    let head = status(status_code, &[]);
    let answer = s.emit(
        1,
        piece::HEAD | piece::BODY | piece::END,
        0,
        &[head.as_bytes(), b"hello"],
    );
    assert!(
        parts(&answer, 1)
            .iter()
            .all(|(class, _)| *class != WIRE_PAYLOAD),
        "no payload part for a message that has no content"
    );
    let end = s.host.ending(1).expect("the stream's output ended");
    assert_ne!(end.how, END_FAILED);
    assert_eq!(end.arg, END_NO_BODY);
    assert!(
        frame_payloads(s.host.wire(), 0, 1)
            .iter()
            .all(|data| data.is_empty()),
        "no DATA frame carries a byte"
    );
}

/// An HTTP/2 answer to HEAD writes no DATA, whatever body the engine hands over.
#[test]
fn an_h2_answer_to_head_writes_no_body() {
    assert_h2_answer_carries_no_content(h2_head(1), 200);
}

/// An HTTP/2 204 writes no DATA, whatever body the engine hands over.
#[test]
fn an_h2_204_writes_no_body() {
    assert_h2_answer_carries_no_content(h2_get(1), 204);
}

/// An HTTP/2 refusal of a HEAD request writes no DATA: a HEAD answer carries no content, the refusal's text
/// included (as `head` answers it, RFC 9113 §8.1.1).
#[test]
fn an_h2_refusal_of_head_writes_no_body() {
    let mut s = Served::begin("h2");
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_head(1));
    s.ingest(&opening);
    s.emit(1, piece::REFUSE, 403, &[b"denied"]);
    assert!(
        frame_payloads(s.host.wire(), 0, 1)
            .iter()
            .all(|data| data.is_empty()),
        "no DATA frame carries a byte"
    );
}

/// A dialled exchange that fails with a reset errors its request body out: a body found gone would read as a
/// clean end, and the pipe would close a cut request with END_STREAM.
#[test]
fn a_failed_exchange_errors_its_request_body_out() {
    use crate::hub::{Hub, OutBody, OutQueue, RESET_TIMEOUT};
    use std::task::{Context, Poll, Waker};

    let mio = busbar_plugin_sdk::memio::MemIo::new();
    let hub = Hub::new(mio.executor(), mio.labels());
    let id = {
        let mut st = hub.lock();
        st.h2 = true;
        st.active = 1;
        let id = st.open(Some(OutQueue::new(None)), None, 2);
        st.exchanged(id, Some((RESET_TIMEOUT, 0)));
        id
    };
    let mut body = OutBody::new(hub.clone(), id, false);
    let mut cx = Context::from_waker(Waker::noop());
    let polled = http_body::Body::poll_frame(std::pin::Pin::new(&mut body), &mut cx);
    assert!(
        matches!(polled, Poll::Ready(Some(Err(_)))),
        "the request body errors, it does not end"
    );
}

#[test]
fn held_h2_final_data_keeps_one_waker_and_wakes_the_latest_task_on_end() {
    use crate::hub::{Hub, OutBody, OutQueue};
    use std::pin::Pin;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::task::{Context, Poll, Wake, Waker};

    #[derive(Default)]
    struct Task(AtomicUsize);

    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let mio = busbar_plugin_sdk::memio::MemIo::new();
    let hub = Hub::new(mio.executor(), mio.labels());
    let payload = b"last";
    let len = payload.len() as u64;
    let id = {
        let mut st = hub.lock();
        st.h2 = true;
        st.open(Some(OutQueue::new(Some(len))), None, 1)
    };
    hub.queue(id, payload, len).unwrap();
    let mut body = OutBody::new(hub.clone(), id, false);
    let first = Arc::new(Task::default());
    let first_waker = Waker::from(first.clone());
    let same_task = Waker::from(first.clone());
    let latest = Arc::new(Task::default());
    let latest_waker = Waker::from(latest.clone());
    assert!(first_waker.will_wake(&same_task));

    for waker in [&first_waker, &same_task, &first_waker] {
        let mut cx = Context::from_waker(waker);
        assert!(http_body::Body::poll_frame(Pin::new(&mut body), &mut cx).is_pending());
        assert_eq!(Arc::strong_count(&first), 4, "only one registration");
    }
    let mut cx = Context::from_waker(&latest_waker);
    assert!(http_body::Body::poll_frame(Pin::new(&mut body), &mut cx).is_pending());
    assert_eq!(
        Arc::strong_count(&first),
        3,
        "previous registration dropped"
    );
    hub.end(id).unwrap();
    assert_eq!(first.0.load(Ordering::Relaxed), 0);
    assert_eq!(latest.0.load(Ordering::Relaxed), 1);

    let Poll::Ready(Some(Ok(frame))) = http_body::Body::poll_frame(Pin::new(&mut body), &mut cx)
    else {
        panic!("END must release the final DATA");
    };
    assert_eq!(&frame.into_data().unwrap()[..], payload);
    assert!(matches!(
        http_body::Body::poll_frame(Pin::new(&mut body), &mut cx),
        Poll::Ready(None)
    ));
}

fn zero_window_server() -> Served {
    let mut s = Served::begin("h2");
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_frame(4, 0, 0, &[0, 4, 0, 0, 0, 0]));
    opening.extend(h2_get(1));
    s.ingest(&opening);
    s
}

#[test]
fn engine_reset_interrupts_an_h2_sender_waiting_for_capacity() {
    let mut s = zero_window_server();
    s.emit(
        1,
        piece::HEAD | piece::BODY,
        0,
        &[status(200, &[]).as_bytes(), b"cut"],
    );
    assert!(frame_payloads(s.host.wire(), 0, 1).is_empty());
    s.emit(1, piece::RESET, 0, &[]);
    assert_eq!(
        frame_payloads(s.host.wire(), 3, 1),
        [8u32.to_be_bytes().to_vec()]
    );
    assert_eq!(s.host.ending(1).unwrap().how, END_FAILED);
    s.ingest(&h2_frame(8, 0, 1, &32u32.to_be_bytes()));
    assert!(frame_payloads(s.host.wire(), 0, 1).is_empty());
    assert_eq!(s.session.streams(), 0);
}

#[test]
fn peer_reset_while_final_h2_data_waits_fails_once_and_releases_the_stream() {
    let mut s = zero_window_server();
    s.emit(
        1,
        piece::HEAD | piece::BODY | piece::END,
        0,
        &[status(200, &[]).as_bytes(), b"last"],
    );
    assert!(s.host.ending(1).is_none());
    let mut answer = s
        .ingest(&h2_reset(1, h2::Reason::CANCEL))
        .as_bytes()
        .to_vec();
    answer.extend_from_slice(s.timer().as_bytes());
    assert_eq!(
        Answer::new(&answer)
            .filter(|r| matches!(r, Ok(Rec::Reset(r)) if r.stream == 1))
            .count(),
        1
    );
    assert_eq!(s.host.ending(1).unwrap().how, END_FAILED);
    assert_eq!(s.session.streams(), 0);
}

#[test]
fn window_update_releases_uncancelled_final_h2_data() {
    let mut s = zero_window_server();
    s.emit(
        1,
        piece::HEAD | piece::BODY | piece::END,
        0,
        &[status(200, &[]).as_bytes(), b"last"],
    );
    s.ingest(&h2_frame(8, 0, 1, &32u32.to_be_bytes()));
    s.timer();
    assert_eq!(frame_payloads(s.host.wire(), 0, 1), [b"last".to_vec()]);
    assert_eq!(s.host.ending(1).unwrap().how, END_FLUSH);
    assert_eq!(s.session.streams(), 0);
}

#[test]
fn a_reset_before_h2_response_headers_preserves_the_wire_reason() {
    for (code, reason) in [(0, 8u32), (7, 7)] {
        let mut s = zero_window_server();
        s.emit(1, piece::RESET, code, &[]);
        assert_eq!(
            frame_payloads(s.host.wire(), 3, 1),
            [reason.to_be_bytes().to_vec()]
        );
        assert_eq!(s.session.streams(), 0);
    }
}

#[test]
fn h2_bodiless_headers_wait_for_end_and_close_without_data() {
    for (request, code) in [(h2_head(1), 200), (h2_get(1), 204), (h2_get(1), 304)] {
        let mut s = Served::begin("h2");
        let mut opening = H2_OPENING.to_vec();
        opening.extend(request);
        s.ingest(&opening);
        s.emit(1, piece::HEAD, 0, &[status(code, &[]).as_bytes()]);
        s.emit(1, piece::BODY, 0, &[b"discard"]);
        assert!(frame_payloads(s.host.wire(), 1, 1).is_empty());
        let offset = s.host.wire().len();
        s.emit(1, piece::END, 0, &[]);
        let headers = &s.host.wire()[offset..];
        assert_eq!(headers[3], 1);
        assert_eq!(headers[4] & 1, 1);
        assert!(frame_payloads(headers, 0, 1).is_empty());
        assert_eq!(s.host.ending(1).unwrap().arg, END_NO_BODY);
    }
}

#[test]
fn reset_overtakes_a_length_complete_end_still_behind_wire_bytes() {
    use busbar_plugin_sdk::records::Fixed;
    for hyper in [false, true] {
        let mut s = ServerSession::begin("", false, 1, &mut Reply::new()).unwrap();
        if hyper {
            s = s.hyper_only();
        }
        s.ingest(2, HEALTHZ, &mut Reply::new()).unwrap();
        let head = status(200, &[("content-length", "3")]);
        let mut room = [0; 40];
        s.emit(
            3,
            1,
            piece::HEAD | piece::BODY,
            (0, 0),
            &[head.as_bytes(), b"abc"],
            &mut Fixed::new(&mut room),
        )
        .unwrap();
        let mut out = Reply::new();
        s.emit(4, 1, piece::RESET, (0, 0), &[], &mut out).unwrap();
        s.timer(5, &mut out).unwrap();
        let mut payload = Vec::new();
        let mut endings = Vec::new();
        for rec in Answer::new(out.as_bytes()) {
            match rec.unwrap() {
                Rec::Part(p, bytes) if p.class == WIRE_PAYLOAD => payload.extend_from_slice(bytes),
                Rec::End(end) => {
                    assert_eq!(payload, b"abc");
                    endings.push((end.stream, end.how));
                }
                _ => {}
            }
        }
        assert_eq!(endings, [(1, END_FAILED)]);
        assert_eq!(s.streams(), 0);
    }
}

#[test]
fn reset_discards_the_unsent_suffix_of_final_h2_data() {
    let mut s = Served::begin("h2");
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_frame(4, 0, 0, &[0, 4, 0, 0, 0, 1]));
    opening.extend(h2_get(1));
    for part in opening.chunks(5) {
        s.ingest(part);
    }
    s.emit(
        1,
        piece::HEAD | piece::BODY | piece::END,
        0,
        &[status(200, &[]).as_bytes(), b"last"],
    );
    assert_eq!(frame_payloads(s.host.wire(), 0, 1), [b"l".to_vec()]);
    assert!(s.host.ending(1).is_none());
    s.emit(1, piece::RESET, 7, &[]);
    s.ingest(&h2_frame(8, 0, 1, &32u32.to_be_bytes()));
    s.timer();
    assert_eq!(frame_payloads(s.host.wire(), 0, 1), [b"l".to_vec()]);
    assert_eq!(
        frame_payloads(s.host.wire(), 3, 1),
        [7u32.to_be_bytes().to_vec()]
    );
    assert_eq!(s.host.ending(1).unwrap().how, END_FAILED);
    assert_eq!(s.session.streams(), 0);
}

#[test]
fn refusal_while_h2_data_waits_for_credit_preserves_internal_error() {
    use busbar_plugin_sdk::kinds::transport::transport::E_REFUSE_HEAD_SENT;

    let mut s = zero_window_server();
    s.emit(
        1,
        piece::HEAD | piece::BODY,
        0,
        &[status(200, &[]).as_bytes(), b"cut"],
    );
    s.emit(1, piece::REFUSE, 500 | E_REFUSE_HEAD_SENT, &[b"fault"]);
    assert_eq!(
        frame_payloads(s.host.wire(), 3, 1),
        [u32::from(h2::Reason::INTERNAL_ERROR).to_be_bytes().to_vec()]
    );
    assert_eq!(s.host.ending(1).unwrap().how, END_FAILED);
    assert_eq!(s.session.streams(), 0);
}

#[test]
fn idle_preserves_the_deferred_end_of_a_length_complete_response() {
    use busbar_plugin_sdk::records::Fixed;

    let mut s = ServerSession::begin("", false, 1, &mut Reply::new()).unwrap();
    s.ingest(2, HEALTHZ, &mut Reply::new()).unwrap();
    let head = status(200, &[("content-length", "3")]);
    s.emit(
        3,
        1,
        piece::HEAD | piece::BODY,
        (0, 0),
        &[head.as_bytes(), b"abc"],
        &mut Reply::new(),
    )
    .unwrap();
    let mut room = [0; 16];
    s.emit(4, 1, piece::END, (0, 0), &[], &mut Fixed::new(&mut room))
        .unwrap();
    s.emit(5, 0, piece::IDLE, (0, 0), &[], &mut Reply::new())
        .unwrap();
    let mut out = Reply::new();
    s.timer(6, &mut out).unwrap();
    s.timer(7, &mut out).unwrap();
    let ends: Vec<_> = Answer::new(out.as_bytes())
        .filter_map(|r| match r.unwrap() {
            Rec::End(end) => Some((end.stream, end.how)),
            _ => None,
        })
        .collect();
    assert_eq!(ends, [(1, END_FLUSH)]);
}

#[test]
fn a_wire_retry_too_small_for_the_first_part_and_wake_cannot_spin() {
    use busbar_plugin_sdk::records::Fixed;

    for hyper in [false, true] {
        let mut s = ServerSession::begin("", false, 1, &mut Reply::new()).unwrap();
        if hyper {
            s = s.hyper_only();
        }
        s.ingest(2, HEALTHZ, &mut Reply::new()).unwrap();
        let head = status(200, &[("content-length", "3")]);
        s.emit(
            3,
            1,
            piece::HEAD,
            (0, 0),
            &[head.as_bytes()],
            &mut Reply::new(),
        )
        .unwrap();
        let mut room = [0; 32];
        s.emit(
            4,
            1,
            piece::BODY | piece::END,
            (0, 0),
            &[b"abc"],
            &mut Fixed::new(&mut room),
        )
        .unwrap();
        let err = s.timer(5, &mut Fixed::new(&mut room)).unwrap_err();
        assert_eq!(err.code(), busbar_plugin_sdk::fail::failed::F_LIMIT);
    }
}

#[test]
fn h2_dial_resumes_only_the_unsent_suffix_on_fragmented_window_updates() {
    let mut d = Dialled::begin("h2");
    d.ingest(&h2_frame(4, 0, 0, &[0, 4, 0, 0, 0, 1]));
    let head = messages_head(8, 4, None);
    let id = d
        .open(
            piece::HEAD | piece::BODY | piece::END,
            &[head.as_bytes(), b"last"],
            &[8],
        )
        .unwrap();
    assert_eq!(frame_payloads(d.host.wire(), 0, 1), [b"l".to_vec()]);
    assert!(d.host.ending(id).is_none());
    let update = h2_frame(8, 0, 1, &3u32.to_be_bytes());
    for part in update.chunks(2) {
        d.ingest(part);
    }
    d.pump();
    assert_eq!(frame_payloads(d.host.wire(), 0, 1).concat(), b"last");
    assert_eq!(d.host.ending(id).unwrap().how, END_FLUSH);
}

#[test]
fn resetting_when_the_h2_connection_window_runs_out_discards_the_tail() {
    let mut s = Served::begin("h2");
    let mut opening = H2_OPENING.to_vec();
    opening.extend(h2_frame(4, 0, 0, &[0, 4, 0, 2, 0, 0]));
    opening.extend(h2_get(1));
    s.ingest(&opening);
    let body = vec![b'x'; 65_536];
    s.emit(
        1,
        piece::HEAD | piece::BODY | piece::END,
        0,
        &[status(200, &[]).as_bytes(), &body],
    );
    assert_eq!(frame_payloads(s.host.wire(), 0, 1).concat().len(), 65_535);
    s.emit(1, piece::RESET, 0, &[]);
    s.ingest(&h2_frame(8, 0, 0, &1u32.to_be_bytes()));
    s.timer();
    assert_eq!(frame_payloads(s.host.wire(), 0, 1).concat().len(), 65_535);
    assert_eq!(s.host.ending(1).unwrap().how, END_FAILED);
}

#[test]
fn a_waiting_h2_post_resumes_and_its_later_reset_survives_a_short_answer() {
    use busbar_plugin_sdk::records::Fixed;

    let mut d = Dialled::begin("h2");
    d.ingest(&max_streams(0));
    let head = messages_head(8, 4, None);
    let id = d
        .open(
            piece::HEAD | piece::BODY | piece::END,
            &[head.as_bytes(), b"post"],
            &[8],
        )
        .unwrap();
    assert!(frame_payloads(d.host.wire(), 1, 1).is_empty());
    d.ingest(&max_streams(1));
    d.pump();
    assert_eq!(frame_payloads(d.host.wire(), 0, 1).concat(), b"post");
    assert_eq!(d.host.ending(id).unwrap().how, END_FLUSH);
    let mut room = [0; 16];
    let mut out = Fixed::new(&mut room);
    d.now += 1;
    d.session
        .emit(d.now, id, piece::RESET, (7, 0), &[], &mut out)
        .unwrap();
    d.host.answer(out.as_bytes()).unwrap();
    d.pump();
    assert_eq!(
        frame_payloads(d.host.wire(), 3, 1),
        [7u32.to_be_bytes().to_vec()]
    );
}
