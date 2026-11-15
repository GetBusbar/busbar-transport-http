// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **ONE `http` DOOR, BOTH WAYS IN**: the linked door (`busbar_transport_http::door`) and
//! this crate's built cdylib (the same door behind the one `export_door!`), each admitted through
//! the loader's ONE door validation and driven through the ONE dispatcher's crossing, give the
//! same Statement and the same wire bytes for one request. Both are opened through the plugin
//! test facade's host (SDK-SAFE-TEST-HOST 3.2), with no `unsafe`.

use std::mem::size_of;
use std::sync::Arc;

use busbar_contract::abi::host::service::SCHEME_PLAIN;
use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::mechanism::rendering;
use busbar_contract::abi::mechanism::KindCode;
use busbar_contract::abi::transport::{slot, BeginIn, ConnFacts, EncodeIn, FramerSink, SIDE_DIAL};
use busbar_plugin_loader::dispatch::kinds::hook::Hook;
use busbar_plugin_loader::dispatch::{
    load_dropped, load_linked, Bind, ConnTable, DispatchConfig, Dispatcher, LinkedRow, NoSink,
};
use busbar_plugin_test::{
    both, rendering_of, Buf, Called, Host, LoadError, Loans, Opened, Transport,
};

/// The cdylib this crate builds (the dropped-in image).
const LIB: &str = "busbar_transport_http_plugin";

/// This product's freshly built cdylib. A missing artifact is a hard failure.
fn cdylib() -> std::path::PathBuf {
    let exe = std::env::current_exe().expect("the test binary has a path");
    let profile = exe
        .parent()
        .and_then(|d| d.parent())
        .expect("target/<profile>");
    let file = busbar_plugin_loader::plugin_library_filename("busbar_transport_http_plugin");
    let path = match std::env::var_os("BUSBAR_PLUGIN_CDYLIB") {
        Some(path) => {
            let path = std::path::PathBuf::from(path);
            assert!(path.is_absolute(), "BUSBAR_PLUGIN_CDYLIB must be absolute");
            path
        }
        None => profile.join(file),
    };
    assert!(
        path.is_file(),
        "build this product's actual cdylib before testing: {}",
        path.display()
    );
    path
}

/// The row a compiled-in build holds for this door.
fn row() -> LinkedRow {
    LinkedRow::of(busbar_transport_http::door).expect("the door states itself")
}

fn bind(d: &Dispatcher) -> Bind {
    Bind {
        instance: Arc::from("the-instance"),
        max_inflight_cap: 64,
        sink: Arc::new(NoSink),
        dispatcher: d.adopter(),
        conns: ConnTable::NoNeeds,
    }
}

/// Lends one call's sink (8 KiB of wire and of frame, 8 pieces, no head slots, the clock at 1):
/// the key to its wire.
fn lend(s: &mut Loans<FramerSink>) -> Buf<u8> {
    s.now_monotonic_ns(1).now_unix_ns(1);
    let _ = (s.frame(8192), s.pieces(8));
    s.wire(8192)
}

/// One scripted exchange through the dispatcher: begin a dialled http/1.1 connection, encode one
/// request.
fn script(p: &mut Opened<Transport>) -> Vec<u8> {
    let mut i = Loans::<BeginIn>::new();
    i.side(SIDE_DIAL)
        .target("http://127.0.0.1:40123")
        .scheme(SCHEME_PLAIN)
        .facts(|l| {
            l.push(|f| {
                f.size(size_of::<ConnFacts>() as u32)
                    .agreed_protocol("http/1.1");
            });
        })
        .sink(|s| {
            lend(s);
        });
    match p.call::<{ slot::BEGIN }>(i) {
        Called::Ready(a) => assert_eq!(a.outcome(), Outcome::Ready),
        Called::Pending(p) => {
            p.leak_loans();
            panic!("begin never answers SHORT");
        }
    }

    let fields = [
        ("method", "POST"),
        ("path", "/v1/chat"),
        ("content-type", "application/json"),
        ("content-length", "7"),
        ("accept", "*/*"),
        ("host", "127.0.0.1:40123"),
    ];
    let body = b"{\"a\":1}";
    let mut e = Loans::<EncodeIn>::new();
    let mut wire = None;
    e.fields(|list| {
        for (name, value) in fields {
            list.push(|f| {
                f.name(name).value(value);
            });
        }
    })
    .body(body)
    .sink(|s| wire = Some(lend(s)));
    let wire = wire.expect("the sink lends a wire buffer");
    match p.call::<{ slot::ENCODE }>(e) {
        Called::Ready(a) => {
            assert_eq!(a.outcome(), Outcome::Ready);
            let len = a.get(|o| o.yielded.wire_len) as usize;
            a.read(&wire)[..len].to_vec()
        }
        Called::Pending(p) => {
            p.leak_loans();
            panic!("encode never answers SHORT");
        }
    }
}

#[test]
fn the_linked_and_the_dropped_in_door_are_one_framer() {
    // The name every image states: the dropped-in image is admitted only when its Statement is
    // the linked twin's (`StatementMismatch` otherwise), so it states this name too.
    let stated = rendering::read(&rendering_of(busbar_transport_http::door).expect("stated"))
        .expect("a readable Statement");
    assert_eq!(stated.name, busbar_transport_http::linked::KEY);
    let host = Host::new(busbar_contract::services::test_caller_binding());
    let wires = std::cell::RefCell::new(Vec::new());
    both::<Transport>(LIB, busbar_transport_http::door, |image, img| {
        let mut p = host
            .open(img, "the-instance", b"")
            .unwrap_or_else(|e| panic!("the {image} door loads and opens: {e:?}"));
        wires.borrow_mut().push(script(&mut p));
    });
    let wires = wires.into_inner();
    let (a, b) = (&wires[0], &wires[1]);
    let text = String::from_utf8_lossy(a);
    assert!(
        text.starts_with("POST /v1/chat HTTP/1.1\r\n"),
        "the door rendered a request: {text:?}"
    );
    assert_eq!(a, b"POST /v1/chat HTTP/1.1\r\ncontent-type: application/json\r\ncontent-length: 7\r\naccept: */*\r\nhost: 127.0.0.1:40123\r\n\r\n{\"a\":1}", "the whole pre-auth head and body cross unchanged");
    assert_eq!(a, b, "both doors write the same bytes");
}

/// Kept on the loader's own rows: the facade's `Image::linked` takes the kind-checked row
/// (`LinkedRow::of_kind`), which refuses `WrongKind` before admission is asked, where this case
/// asserts admission's `ManifestKind` (boundary ask, as transport-ws).
#[test]
fn the_door_asked_for_as_another_kind_is_refused_both_ways() {
    let d = Dispatcher::new(
        DispatchConfig::default(),
        busbar_contract::services::test_caller_binding(),
    );
    let want = (KindCode::Transport, KindCode::Hook);
    match load_linked::<Hook>(&row(), bind(&d)) {
        Err(LoadError::ManifestKind {
            stated,
            want: asked,
        }) => assert_eq!((stated, asked), want),
        other => panic!("the linked door loaded as a hook: {:?}", other.err()),
    }
    match load_dropped::<Hook>(&cdylib(), &row().statement, bind(&d)) {
        Err(LoadError::ManifestKind {
            stated,
            want: asked,
        }) => assert_eq!((stated, asked), want),
        other => panic!("the dropped-in door loaded as a hook: {:?}", other.err()),
    }
}

#[path = "support/negative.rs"]
mod negative;
