// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies `testssl.sh` resolves CAA (type257) via staged `drill` rather than BusyBox `nslookup`.

use std::path::PathBuf;

#[test]
fn testssls_caa_lookup_uses_the_staged_drill_not_busybox_nslookup() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testing/conformance/testssl.sh");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let code: Vec<&str> = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    assert!(
        code.iter()
            .any(|l| l.contains("[ -x \"$T/drill/drill\" ]") && l.contains("verdict not-run")),
        "an instrument without the staged drill is not run"
    );
    assert!(
        code.iter()
            .any(|l| l.contains("\"$T/drill/lib/ld-linux-x86-64.so.2\"")
                && l.contains("\"$T/drill/lib\"")
                && l.contains("\"$T/drill/drill\"")
                && l.contains("> \"$W/bin/drill\"")),
        "testssl's PATH has drill, run by the testssl image's own loader"
    );
    assert!(
        code.iter().any(|l| l.contains("for applet in hexdump; do")),
        "BusyBox provides hexdump only, never the resolver"
    );
    assert!(
        !code.iter().any(|l| l.contains("nslookup")),
        "no BusyBox nslookup stands in for the resolver"
    );
}
