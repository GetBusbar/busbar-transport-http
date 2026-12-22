// SPDX-License-Identifier: Apache-2.0
//! Exercise both build scripts with the same dependency graph fixtures.

#[path = "../build.rs"]
mod transport;

#[path = "../../transport-http-plugin/build.rs"]
mod plugin;

// The fixtures above reach the reference transport's gate only while it is the same file.
#[test]
fn the_reference_transport_runs_the_same_crypto_gate() {
    let gate = std::hint::black_box(include_str!("../build.rs"));
    let reference = std::hint::black_box(include_str!("../../transport-reference/build.rs"));
    assert!(
        reference == gate,
        "transport-reference/build.rs differs from transport-http/build.rs"
    );
}
