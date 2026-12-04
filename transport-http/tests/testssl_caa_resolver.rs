// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! testssl's CAA check (DNS_CAArecord) asks dig, drill, host or nslookup for type257. The runner has none of the first
//! three, and the pinned BusyBox's nslookup rejects that type ("invalid query type"), so pipeline 77733 (job 329544)
//! reported LOW DNS_CAArecord "--" on the subject and on the nginx control alike, though the lab name's zone
//! (forge.example) publishes CAA. testssl.sh puts the drill busbar-release stages from the pinned testssl image (with that
//! image's glibc loader) on testssl's PATH, and BusyBox no longer stands in for the resolver.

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
