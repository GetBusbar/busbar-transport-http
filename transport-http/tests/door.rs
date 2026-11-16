// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `http` framer, driven through the plugin test facade's host (core's real admission and
//! dispatcher, every answer judged by the transport kind's own checks): the role stubs, the
//! unknown framing, and what a failure text may repeat of a target.

use busbar_contract::abi::host::service::SCHEME_PLAIN;
use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::transport::{
    slot, BeginIn, EmitIn, EncodeIn, FramerSink, IngestIn, LocateIn, SIDE_DIAL,
};
use busbar_plugin_test::{Buf, Called, Host, Image, Loans, Opened, Transport};
use busbar_transport_http::door;

/// The door, opened through the facade's host.
struct Door {
    // Dropped first (CLOSE runs), then the host that bound it.
    t: Opened<Transport>,
    _host: Host,
}

/// An open instance over `json`.
fn open(json: &str) -> Door {
    let host = Host::new(busbar_contract::services::test_caller_binding());
    let t = host
        .open(Image::<Transport>::linked(door), "http", json.as_bytes())
        .expect("the http door opens");
    Door { t, _host: host }
}

/// One answer's outcome and its text (empty when it carries none).
fn said<In, Out>(called: Called<'_, In, Out>) -> (Outcome, String) {
    match called {
        Called::Ready(a) => (
            a.outcome(),
            a.error()
                .map(|e| String::from_utf8(e.to_vec()).unwrap())
                .unwrap_or_default(),
        ),
        Called::Pending(p) => {
            p.leak_loans();
            panic!("the http door answered SHORT");
        }
    }
}

/// One kind op of `d` over an all-zero `in`: its outcome and its text.
macro_rules! op {
    ($d:expr, $slot:expr) => {
        said($d.t.call::<{ $slot }>(Loans::new()))
    };
}

/// `locate` of `target`: its outcome and its text.
fn locate(d: &mut Door, target: &str) -> (Outcome, String) {
    let mut i = Loans::<LocateIn>::new();
    i.target(target);
    let _ = (
        i.authority_buf(256),
        i.name_buf(256),
        i.alpn_buf(64),
        i.defaults_buf(512),
    );
    said(d.t.call::<{ slot::LOCATE }>(i))
}

/// Carrier-role and unserved framer operations are refused with an explanation.
#[test]
fn every_op_of_the_carrier_role_and_each_unserved_framer_op_is_refused_in_words() {
    let mut inst = open("");
    let refused = |op: &str| {
        (
            Outcome::Refused,
            format!("{op}: the http framer does not serve this op"),
        )
    };
    assert_eq!(op!(inst, slot::LISTEN), refused("listen"));
    assert_eq!(op!(inst, slot::ACCEPT), refused("accept"));
    assert_eq!(op!(inst, slot::DIAL), refused("dial"));
    assert_eq!(op!(inst, slot::READ), refused("read"));
    assert_eq!(op!(inst, slot::WRITE), refused("write"));
    assert_eq!(op!(inst, slot::FLUSH), refused("flush"));
    assert_eq!(op!(inst, slot::SHUT), refused("shut"));
    assert_eq!(op!(inst, slot::ARRIVAL), refused("arrival"));
    assert_eq!(op!(inst, slot::ADOPT), refused("adopt"));
}

/// An operation on an unknown framing names the failed operation.
#[test]
fn a_framer_op_on_an_unknown_framing_names_its_op() {
    let mut inst = open("");
    let gone = |op: &str| (Outcome::Failed, format!("{op}: no such framing"));
    assert_eq!(op!(inst, slot::INGEST), gone("ingest"));
    assert_eq!(op!(inst, slot::EMIT), gone("emit"));
    assert_eq!(op!(inst, slot::TIMER), gone("timer"));
    assert_eq!(op!(inst, slot::FINISH), gone("finish"));
    assert_eq!(op!(inst, slot::REFUSE), gone("refuse"));
    assert_eq!(op!(inst, slot::DETACH), gone("detach"));
}

/// The sink every crossing of the far-end test lends: its wire buffer's key.
fn sink(s: &mut Loans<FramerSink>) -> Buf<u8> {
    s.now_monotonic_ns(5_000_000_000)
        .now_unix_ns(1_790_000_000_000_000_000);
    let wire = s.wire(1 << 16);
    let _ = (s.frame(1 << 16), s.pieces(16));
    wire
}

/// A far end that closes without answering fails in the system's words alone.
#[test]
fn a_far_end_that_closes_unanswered_fails_in_the_systems_words_alone() {
    let mut inst = open(r#"{"advanced.upstream_http1_only":true}"#);
    let target = "http://127.0.0.1:9/.well-known/agent.json";
    let mut b = Loans::<BeginIn>::new();
    b.side(SIDE_DIAL)
        .scheme(SCHEME_PLAIN)
        .target(target)
        .sink(|s| {
            sink(s);
        });
    let framing = match inst.t.call::<{ slot::BEGIN }>(b) {
        Called::Ready(a) => {
            assert_eq!(a.outcome(), Outcome::Ready);
            a.get(|o| o.framing)
        }
        Called::Pending(p) => {
            p.leak_loans();
            panic!("begin answered SHORT");
        }
    };
    let mut e = Loans::<EncodeIn>::new();
    e.fields(|l| {
        l.push(|f| {
            f.name("method").value("GET");
        })
        .push(|f| {
            f.name("path").value("/.well-known/agent.json");
        })
        .push(|f| {
            f.name("host").value("127.0.0.1:9");
        });
    });
    let mut wire = None;
    e.sink(|s| wire = Some(sink(s)));
    let wire = wire.expect("the sink was built");
    let message = match inst.t.call::<{ slot::ENCODE }>(e) {
        Called::Ready(a) => {
            assert_eq!(a.outcome(), Outcome::Ready);
            let n = a.get(|o| o.yielded).wire_len as usize;
            a.read(&wire)[..n].to_vec()
        }
        Called::Pending(p) => {
            p.leak_loans();
            panic!("encode answered SHORT");
        }
    };
    let mut m = Loans::<EmitIn>::new();
    m.framing(framing)
        .stream(1)
        .bytes(&message)
        .end_of_frame(1)
        .sink(|s| {
            sink(s);
        });
    assert_eq!(said(inst.t.call::<{ slot::EMIT }>(m)).0, Outcome::Ready);

    let mut i = Loans::<IngestIn>::new();
    i.framing(framing).end(1).sink(|s| {
        sink(s);
    });
    let (r, words) = said(inst.t.call::<{ slot::INGEST }>(i));
    assert_eq!(
        (r, words.as_str()),
        (
            Outcome::Failed,
            "connection closed before message completed"
        )
    );
}

/// Targets carrying userinfo are refused at both locate and begin.
#[test]
fn a_target_carrying_userinfo_is_failed_at_locate_and_begin() {
    let mut inst = open("");
    let target = "https://user:SECRET@a.test/";
    let (r, why) = locate(&mut inst, target);
    assert_eq!(
        (r, why.as_str()),
        (
            Outcome::Failed,
            "locate: the target carries userinfo; credentials never ride a URL"
        )
    );
    let mut i = Loans::<BeginIn>::new();
    i.side(SIDE_DIAL).scheme(SCHEME_PLAIN).target(target);
    let (r, why) = said(inst.t.call::<{ slot::BEGIN }>(i));
    assert_eq!(
        (r, why.as_str()),
        (
            Outcome::Failed,
            "begin: the target carries userinfo; credentials never ride a URL"
        )
    );
}

/// The Statement carries the complete declares document.
#[test]
fn the_statement_carries_the_declares_document() {
    let rendered = busbar_plugin_test::rendering_of(door).expect("the door's Statement renders");
    let st = busbar_contract::abi::mechanism::rendering::read(&rendered)
        .expect("the rendering reads back");
    let bytes = st.extensions.bytes.as_slice();
    assert!(!bytes.is_empty(), "the Statement carries extensions");
    assert_eq!(
        busbar_contract::abi::mechanism::extensions::declares(bytes),
        Some(include_bytes!("../declares.json").as_slice())
    );
}
