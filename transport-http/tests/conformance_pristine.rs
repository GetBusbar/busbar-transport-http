// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The third-party suites this repository owns run pristine (owner rulings M1, M3, M4; K-AUDIT-tls/h2). This replaces
//! the engine's tools/ci-checks conformance_pristine_tests.rs, retired with the engine's TLS rigs (engine !3477), over
//! this repository's own launchers in testing/conformance/:
//! - tls (testssl.sh): the default full check set. The invocation carries only output, batch, trust and target options,
//!   never a check selection (`-p -e -E -S -P -h -U ...`), and no threshold of ours decides the row (that is tls-assert, OURS).
//! - h2 (h2spec): every test group at upstream's default timeout. No `--timeout`, no group selection, no allow-list on
//!   the subject (the control baseline is the control's only).
//!
//! TLSfuzzer protocol conformance moved to GetBusbar/busbar (busbar-host owns the production TLS listener and carrier).

use std::fs;
use std::path::PathBuf;

fn conformance(file: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../testing/conformance")
        .join(file);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The shell lines that are not comments.
fn code(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect()
}

/// The option words (`-x`, `--long`, `--long=value` as `--long`) of the first code line holding `marker`, together with
/// its backslash continuation lines.
fn options_of(text: &str, marker: &str) -> Vec<String> {
    let lines = code(text);
    let at = lines
        .iter()
        .position(|l| l.contains(marker))
        .unwrap_or_else(|| panic!("no invocation holding {marker}"));
    let mut call = String::new();
    for l in &lines[at..] {
        call.push_str(l.trim_end_matches('\\'));
        call.push(' ');
        if !l.trim_end().ends_with('\\') {
            break;
        }
    }
    let after = &call[call.find(marker).expect("marker") + marker.len()..];
    after
        .split_whitespace()
        .take_while(|w| !w.starts_with('>') && *w != "2>&1;")
        .filter(|w| w.starts_with('-'))
        .map(|w| w.split('=').next().unwrap_or(w).to_string())
        .collect()
}

#[test]
fn testssl_runs_its_default_full_check_set() {
    let text = conformance("testssl.sh");
    let allowed = [
        "--add-ca",
        "--wide",
        "--ip",
        "--warnings",
        "--color",
        "--jsonfile",
    ];
    for opt in options_of(&text, "NO_ENGINE=true \"$T/testssl.sh\"") {
        assert!(
            allowed.contains(&opt.as_str()),
            "testssl.sh passes {opt}: only output, batch, trust and target options may be set; a check selection is a subset (M1)"
        );
    }
    for line in code(&text) {
        assert!(
            !line.contains("tls-assert.json") && !line.contains("--severity"),
            "the tls row applies a threshold of ours: {line}"
        );
    }
}

#[test]
fn the_tls_threshold_is_its_own_ours_row() {
    let suites = conformance("suites.tsv");
    let rows: Vec<&str> = code(&suites)
        .into_iter()
        .filter(|l| !l.trim().is_empty())
        .collect();
    let ids: Vec<&str> = rows
        .iter()
        .map(|l| l.split('\t').next().unwrap_or(""))
        .collect();
    assert_eq!(ids, ["tls", "tls-assert", "h2"]);
    let before = suites
        .split("\ntls-assert\t")
        .next()
        .expect("tls-assert row");
    let label = before.lines().last().unwrap_or("");
    assert!(
        label.starts_with('#') && label.contains("OURS"),
        "the tls-assert row is labelled OURS: {label}"
    );
    assert!(conformance("tls-assert.sh").contains("OURS"));
}

#[test]
fn h2spec_runs_every_group_at_its_default_timeout() {
    let text = conformance("h2spec.sh");
    for opt in options_of(&text, "\"$H\" -t") {
        assert!(
            ["-t", "-k", "-h", "-p", "-j"].contains(&opt.as_str()),
            "h2spec.sh passes {opt}: no --timeout and no other option (M3)"
        );
    }
    let call = code(&text)
        .into_iter()
        .find(|l| l.contains("\"$H\" -t"))
        .expect("the h2spec call");
    let words: Vec<&str> = call.split_whitespace().collect();
    let tail = &words[words
        .iter()
        .position(|w| *w == "\"$1\"")
        .expect("-j \"$1\"")
        + 1..];
    assert!(
        tail.first().is_some_and(|w| w.starts_with('>')),
        "h2spec must be given no test group selection (M3): {call}"
    );
    assert!(
        !text.contains("CONTROL_KNOWN"),
        "no control allow-list (M3)"
    );
    // The baseline file is read only by the control leg and named in the report's control field.
    for line in code(&text).into_iter().filter(|l| l.contains("$BASE")) {
        assert!(
            line.contains("BASE=")
                || line.contains("base_cases=")
                || line.contains("diff -u")
                || line.starts_with("report "),
            "the control baseline reaches something other than the control: {line}"
        );
    }
}
