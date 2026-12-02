// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! h2spec 3.5/2 ("Sends invalid connection preface") sends `INVALID CONNECTION PREFACE\r\n\r\n`
//! (h2spec v2.6.0 http2/3_5_http2_connection_preface.go). The cleartext leg is a dual-protocol listener: HTTP/1.1 and
//! h2c prior knowledge on one port, auto-detected. A stream that does not begin with the h2 preface prefix
//! `PRI * HTTP/2.0` never committed to HTTP/2, so it is HTTP/1.1 and the listener rightly answers 400 (RFC 9112); RFC
//! 9113 §3.4 applies only once the client has sent that prefix (PM ruling, 1 Dec). So on the cleartext leg 3.5/2 is NOT
//! APPLICABLE, counted as not-run, and only while the subject gives that 400 to h2spec's own bytes; it stays applicable
//! on the tls leg (ALPN h2 only). The upstream JUnit stays pristine (#39.2).

use std::path::PathBuf;

const H2_PREFIX: &str = "PRI * HTTP/2.0";

fn conformance(file: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../testing/conformance")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn rows(table: &str) -> Vec<Vec<&str>> {
    table
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split('\t').collect())
        .collect()
}

#[test]
fn h2spec_invalid_preface_is_not_applicable_only_on_the_dual_protocol_cleartext_leg() {
    let table = conformance("h2spec-applicability.tsv");
    let rows = rows(&table);
    assert!(
        rows.iter().all(|r| r.len() == 6),
        "every row is leg, package, classname, probe, expect, reason: {rows:?}"
    );
    assert!(
        rows.iter().all(|r| r[0] != "tls"),
        "no case is NOT APPLICABLE on the tls (ALPN h2 only) leg: {rows:?}"
    );
    let row = rows
        .iter()
        .find(|r| r[1] == "http2/3.5" && r[2] == "Sends invalid connection preface")
        .unwrap_or_else(|| panic!("3.5/2 has its row: {rows:?}"));
    assert_eq!(
        row[0], "cleartext",
        "only on the dual-protocol cleartext leg"
    );
    assert_eq!(
        row[3], "INVALID CONNECTION PREFACE\\r\\n\\r\\n",
        "the probe is h2spec's own bytes"
    );
    assert!(
        !row[3].starts_with(H2_PREFIX),
        "a PRI-prefixed malformed preface is an HTTP/2 connection error, never NOT APPLICABLE"
    );
    assert_eq!(row[4], "HTTP/1.1 400 ", "the refusal is HTTP/1.1's 400");
    assert!(
        row[5].starts_with("NOT APPLICABLE") && row[5].contains(H2_PREFIX),
        "the reason names the h2 preface prefix rule: {}",
        row[5]
    );
}

#[test]
fn h2spec_counts_a_not_applicable_case_as_not_run_only_after_the_subject_refuses_it() {
    let text = conformance("h2spec.sh");
    let code: Vec<&str> = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    let has = |needle: &str| code.iter().any(|l| l.contains(needle));
    assert!(
        has("NA=testing/conformance/h2spec-applicability.tsv"),
        "h2spec.sh reads the applicability table"
    );
    assert!(
        has("refuses \"$2\" \"$probe\" \"$expect\" || continue"),
        "a row applies only when the subject gives its refusal"
    );
    assert!(
        has("upstream/h2spec-not-applicable.tsv"),
        "NOT APPLICABLE cases are published"
    );
    assert!(
        has("c=$(applicable \"$leg\" \"$port\" \"$c\")"),
        "each subject leg grades on its applicable cases"
    );
}
