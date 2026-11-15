// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//
// RESTORED (TST-4), unchanged: http_begin_assigns_a_framing_token_both_ways and the Statement transcript
// (support/framer.rs, 3 cases), which the STH-P port deleted. Kept until the SDK rows land
// (busbar-release planning/design/STH-ROWS-DELTA.md). Missing SDK rows: a framing scope
// (`Dispatcher::framing_context` / `with_context`) on `Opened::call` (no row in STH-ROWS-DELTA); the transcript
// also needs D-1 (lifecycle crossings and answers, crossings before OPEN and after CLOSE) and STH-ROWS-DELTA
// section 3 (crossing counts, door and ops addresses, `TransportFacts`: not rows, need an owner TST-4 accept).
//

//! **ONE `http` DOOR, BOTH WAYS IN**: the linked door (`busbar_transport_http::door`) and
//! this crate's built cdylib (the same door behind the one `export_door!`), each admitted through
//! the loader's ONE door validation and driven through the ONE dispatcher's crossing, give the
//! same Statement and the same wire bytes for one request.

use std::mem::{size_of, zeroed};
use std::sync::Arc;

use busbar_contract::abi::host::service::SCHEME_PLAIN;
use busbar_contract::abi::mechanism::call::{AbiStr, Blob, Outcome, BLOB_ABSENT};
use busbar_contract::abi::mechanism::lifecycle::{slot as life, OpenIn, OpenOut};
use busbar_contract::abi::transport::{slot, BeginIn, FramerOut, SIDE_DIAL};
use busbar_plugin_loader::dispatch::kinds::transport::Transport;
use busbar_plugin_loader::dispatch::{
    in_head, load_dropped, load_linked, out_head, Bind, ConnTable, DispatchConfig, Dispatcher,
    Frame, LinkedRow, NoSink, Plugin,
};

fn z<T>() -> T {
    // SAFETY: every `in`/`out` here is plain C data; all-zero is a valid value of each.
    unsafe { zeroed() }
}

fn s(text: &str) -> AbiStr {
    AbiStr {
        ptr: text.as_ptr(),
        len: text.len(),
    }
}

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

fn open(p: &Plugin<Transport>) {
    let mut i: OpenIn = z();
    i.head = in_head();
    i.settings = Blob {
        ptr: std::ptr::null(),
        len: 0,
        fmt: BLOB_ABSENT,
        flags: 0,
    };
    let mut o: OpenOut = z();
    o.head = out_head();
    let mut f = Frame::new(i, o);
    assert_eq!(p.call(life::OPEN, &mut f).outcome, Outcome::Ready);
}

#[path = "support/framer.rs"]
mod framer;

// HTTP's target interpretation belongs here; core framing-loan tests use an SDK witness.
#[test]
fn http_begin_assigns_a_framing_token_both_ways() {
    let d = Dispatcher::new(
        DispatchConfig::default(),
        busbar_contract::services::test_caller_binding(),
    );
    for p in [
        load_linked::<Transport>(&row(), bind(&d)).expect("linked HTTP"),
        load_dropped::<Transport>(&cdylib(), &row().statement, bind(&d)).expect("dropped HTTP"),
    ] {
        open(&p);
        let scope = d.framing_context(p.instance().0, 0, 0).unwrap();
        let mut i: BeginIn = z();
        i.head = in_head();
        i.side = SIDE_DIAL;
        i.scheme = SCHEME_PLAIN;
        i.target = s("http://127.0.0.1/");
        let mut o: FramerOut = z();
        o.head = out_head();
        let mut f = Frame::new(i, o);
        let result = busbar_plugin_loader::dispatch::framing_context::with_context(
            Some(scope.clone()),
            || p.call(slot::BEGIN, &mut f),
        );
        assert_eq!(result.outcome, Outcome::Ready);
        assert_ne!(f.out.framing, 0);
        scope.confirm(f.out.framing).unwrap();
    }
}
