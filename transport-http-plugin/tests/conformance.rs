// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The SDK's conformance suites over this plugin (ABI-MIN3-INTERFACE §14): the transport suite's generic and
//! transport cases (offer per side, ALPN, STREAM_* answers, E_REFUSE, E_CLOSE, backpressure, upgrade only to a
//! 101 head) and `migrate`. The suites run the linked `PLUGIN` and, in CI, the release cdylib
//! `BUSBAR_PLUGIN_CDYLIB` names, built in its own step.

use busbar_plugin_abi::fail::refused::R_CONFIG;
use busbar_plugin_abi::transport::ROLE_SERVER;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::{self, MigrateExpect, TransportCase};
use busbar_transport_http_plugin::PLUGIN;

/// An HTTP/1.1 GET: one request, one stream.
const GET: &[u8] = b"GET /x/entries HTTP/1.1\r\nhost: peer.test\r\n\r\n";

/// An HTTP/1.1 POST with a declared body, the head and the body in two reads: still one stream.
const POST_HEAD: &[u8] = b"POST /xx/echo HTTP/1.1\r\nhost: peer.test\r\ncontent-length: 2\r\n\r\n";

/// The h2 client preface, an empty SETTINGS frame, then HEADERS on stream 1 (END_HEADERS | END_STREAM) holding
/// `:method GET`, `:scheme http`, `:path /`, `:authority test` (HPACK: 0x82 0x86 0x84 0x41 0x04 "test").
const H2_GET: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\
    \x00\x00\x00\x04\x00\x00\x00\x00\x00\
    \x00\x00\x09\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x04test";

#[test]
fn the_initial_listener_slots_are_explicit_and_distinct_from_protocol_offers() {
    use busbar_plugin_abi::transport::{FB_CLIENT, FB_DATAGRAM, FB_SERVER, ROLE_CLIENT};
    use busbar_plugin_test::suites::harness::Harness;

    let harness = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("HTTP image admitted");
    let port = harness
        .open_transport("listener-slot", br#"{"advanced.upstream_http1_only":true}"#)
        .expect("HTTP instance opened");

    let slots: Vec<&str> = port.listener_slots().iter().map(AsRef::as_ref).collect();
    assert_eq!(slots, ["listen", "admin_listen"]);
    assert_eq!(
        port.facts() & (FB_SERVER | FB_CLIENT),
        FB_SERVER | FB_CLIENT
    );
    assert_eq!(port.facts() & FB_DATAGRAM, 0);
    assert!(
        port.protocols().is_empty(),
        "no upgrade protocol is claimed"
    );
    let server_alpn: Vec<&str> = port.alpn(ROLE_SERVER).iter().map(AsRef::as_ref).collect();
    let client_alpn: Vec<&str> = port.alpn(ROLE_CLIENT).iter().map(AsRef::as_ref).collect();
    assert_eq!(server_alpn, ["h2", "http/1.1"]);
    assert_eq!(client_alpn, ["http/1.1"]);
    assert!(port.defaults(ROLE_SERVER).is_empty());
    assert_eq!(port.defaults(ROLE_CLIENT).len(), 1);
    assert_eq!(port.defaults(ROLE_CLIENT)[0].0.as_ref(), "accept");
    assert_eq!(port.defaults(ROLE_CLIENT)[0].1.as_ref(), "*/*");
}

/// The image states both roles and nothing else: labelling every byte is what transport 2.0 is, not a fact
/// to state (bit 8, the old FB_WIRE_PROVENANCE, is retired and must stay clear), and a transport that states
/// FB_CLIENT takes sealed head records.
#[test]
fn the_image_states_both_roles_and_no_retired_fact() {
    use busbar_plugin_abi::transport::{FB_CLIENT, FB_SERVER};
    use busbar_plugin_test::suites::harness::Harness;

    let harness = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("HTTP image admitted");
    let port = harness
        .open_transport("roles", b"{}")
        .expect("HTTP instance opened");
    assert_eq!(port.facts(), FB_SERVER | FB_CLIENT);
}

/// The image declares the two URL schemes it speaks, with their default ports and TLS.
#[test]
fn the_image_declares_http_and_https() {
    use busbar_plugin_test::suites::harness::Harness;

    let harness = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("HTTP image admitted");
    let port = harness
        .open_transport("schemes", b"{}")
        .expect("HTTP instance opened");
    let schemes: Vec<(&str, u16, bool)> = port
        .schemes()
        .iter()
        .map(|s| (&*s.scheme, s.default_port, s.tls))
        .collect();
    assert_eq!(schemes, [("http", 80, false), ("https", 443, true)]);
}

/// The client's ALPN offer follows the bag: h2 then http/1.1 by default, h2 alone with prior knowledge.
#[test]
fn the_client_alpn_offer_follows_the_bag() {
    use busbar_plugin_abi::transport::ROLE_CLIENT;
    use busbar_plugin_test::suites::harness::Harness;

    for (name, bag, want) in [
        ("alpn-default", &b"{}"[..], &["h2", "http/1.1"][..]),
        (
            "alpn-prior",
            &br#"{"advanced.upstream_h2_prior_knowledge":true}"#[..],
            &["h2"][..],
        ),
    ] {
        let harness = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("HTTP image admitted");
        let port = harness
            .open_transport(name, bag)
            .expect("HTTP instance opened");
        let got: Vec<&str> = port.alpn(ROLE_CLIENT).iter().map(AsRef::as_ref).collect();
        assert_eq!(got, want, "{name}");
    }
}

/// The transport suite over the empty bag (the defaults), one case per way a request arrives.
#[test]
fn the_transport_suite_passes() {
    suites::transport(
        &PLUGIN,
        b"{}",
        &[
            TransportCase {
                role: ROLE_SERVER,
                alpn: "http/1.1",
                input: &[GET],
                expect_streams: 1,
            },
            TransportCase {
                role: ROLE_SERVER,
                alpn: "http/1.1",
                input: &[POST_HEAD, b"hi"],
                expect_streams: 1,
            },
            TransportCase {
                role: ROLE_SERVER,
                alpn: "h2",
                input: &[H2_GET],
                expect_streams: 1,
            },
        ],
    );
}

/// The suite over a bag that sets every key.
#[test]
fn the_transport_suite_passes_with_every_key_set() {
    suites::transport(
        &PLUGIN,
        br#"{"advanced.upstream_http1_only":true,"limits.upstream_request_timeout_secs":30,"limits.request_body_max_bytes":1048576}"#,
        &[TransportCase {
            role: ROLE_SERVER,
            alpn: "http/1.1",
            input: &[GET],
            expect_streams: 1,
        }],
    );
}

/// A current bag is canonical already: `open` writes nothing back (this plugin has no older shape: no 1.5.5
/// config can hold a transport instance).
#[test]
fn a_current_bag_settles_nothing() {
    for bag in [
        &b"{}"[..],
        br#"{"advanced.upstream_h2_prior_knowledge":true}"#,
        br#"{"limits.request_body_max_bytes":4096}"#,
    ] {
        suites::migrate(
            &PLUGIN,
            bag,
            FakeNeeds::new(),
            MigrateExpect::Settled {
                config: None,
                core_cfg: &[],
            },
        );
    }
}

/// A key this plugin does not know is an unknown setting (REFUSED R_CONFIG), never a newer one to convert.
#[test]
fn an_unknown_key_is_refused() {
    suites::migrate(
        &PLUGIN,
        br#"{"policy":"cheapest"}"#,
        FakeNeeds::new(),
        MigrateExpect::Refused(R_CONFIG),
    );
}
