// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `http` transport states the URL schemes it serves (D_SCHEME) instead of core knowing them: `http` and a
//! secured `https`, each with its default port, within the interface's limits.

use busbar_transport_http::SCHEMES;

#[test]
fn the_schemes_are_http_and_a_secured_https() {
    let names: Vec<&str> = SCHEMES.iter().map(|s| s.0).collect();
    assert_eq!(names, ["http", "https"]);
    assert_eq!((SCHEMES[0].1, SCHEMES[0].2), (80, 0));
    assert_eq!(
        (SCHEMES[1].1, SCHEMES[1].2),
        (443, busbar_plugin_abi::transport::SCH_TLS)
    );
}

#[test]
fn every_declared_scheme_is_within_the_interface_limits() {
    assert!(SCHEMES.len() <= 8);
    for (scheme, port, _) in SCHEMES {
        let mut chars = scheme.chars();
        assert!(chars.next().is_some_and(|c| c.is_ascii_lowercase()));
        assert!(scheme.len() <= 32);
        assert!(chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+.-".contains(c)));
        assert!(port != 0 && port <= 65535);
    }
}
