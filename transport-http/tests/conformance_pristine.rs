// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The third-party suites this repository owns run pristine (owner rulings M1, M3, M4; K-AUDIT-tls/h2). This replaces
//! the engine's tools/ci-checks conformance_pristine_tests.rs, retired with the engine's TLS rigs (engine !3477), over
//! this repository's own launchers in testing/conformance/:
//! - tls (testssl.sh): the default full check set. The invocation carries only output, batch, trust and target options,
//!   never a check selection (`-p -e -E -S -P -h -U ...`), and no threshold of ours decides the row (that is tls-assert, OURS).
//! - h2 (h2spec): every test group at upstream's default timeout. No `--timeout`, no group selection, no allow-list on
//!   the subject (the control baseline is the control's only).
//! - tlsfuzzer: every applicable upstream script with every probe. No `-e`/`-x` reaches a script, upstream's are
//!   stripped, and every exclusion in tlsfuzzer-applicability.tsv carries its reason.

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
    // TLSfuzzer runs as 4 shard rows, one per parallel gate node (busbar-ci conformance-nodes.yml, parallel: 4;
    // busbar-conformance gate --node deals shard row tlsfuzzer-k to node k, the whole rows to node 1).
    assert_eq!(
        ids,
        [
            "tls",
            "tls-assert",
            "tlsfuzzer-1",
            "tlsfuzzer-2",
            "tlsfuzzer-3",
            "tlsfuzzer-4",
            "h2"
        ]
    );
    for k in 1..=4 {
        let row = format!("tlsfuzzer-{k}\tbash testing/conformance/tlsfuzzer.sh {k}/4");
        assert!(rows.contains(&row.as_str()), "shard row {k}: {row}");
    }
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

#[test]
fn tlsfuzzer_runs_every_probe_of_every_applicable_script() {
    // The launcher is tlsfuzzer.sh with its selection functions, tlsfuzzer-deal.sh.
    let text = conformance("tlsfuzzer.sh") + &conformance("tlsfuzzer-deal.sh");
    for marker in [
        "\"scripts/$name\"",
        "scripts/test-tls13-certificate-verify.py",
    ] {
        for opt in options_of(&text, marker) {
            assert!(
                ["-h", "-p", "-k", "-c", "-n"].contains(&opt.as_str()),
                "a TLSfuzzer script is run with {opt}: no probe is excluded or expected to fail (M4)"
            );
        }
    }
    assert!(
        text.contains(r#"IN("-e", "-x", "-X", "--exc", "-h", "-p")"#),
        "upstream's per-script exclusions and expected failures are stripped"
    );
    assert!(
        text.contains("tests/tlslite-ng.json"),
        "the selection is upstream's own metadata"
    );
}

#[test]
fn every_tlsfuzzer_exclusion_has_its_reason() {
    let table = conformance("tlsfuzzer-applicability.tsv");
    let mut profiles = Vec::new();
    for row in code(&table).into_iter().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = row.split('\t').collect();
        let columns = if f[0] == "probe" || f[0] == "check" {
            6
        } else {
            5
        };
        assert_eq!(f.len(), columns, "{columns} columns: {row}");
        let reason = f[columns - 1].trim();
        match f[0] {
            "profile" => {
                profiles.push(f[1].parse::<usize>().expect("profile index"));
                assert!(
                    !f[3].trim().is_empty(),
                    "the profile's upstream server command: {row}"
                );
                if f[2] == "-" {
                    assert!(
                        reason.starts_with("NOT APPLICABLE: ") && reason.len() > 40,
                        "a reason: {row}"
                    );
                } else {
                    assert!(reason.starts_with("RUN: "), "{row}");
                }
            }
            "script" | "argfile" => {
                assert!(
                    (reason.starts_with("NOT APPLICABLE")
                        || (f[0] == "argfile"
                            && f[1] == "tests/serverMldsa65Key.pem"
                            && reason.starts_with("LAB GAP:")))
                        && reason.len() > 40,
                    "a reason: {row}"
                );
            }
            "entry" => {
                assert!(
                    f[2] == "*" || f[2].parse::<usize>().is_ok(),
                    "an entry names a profile or *: {row}"
                );
                assert!(
                    reason.starts_with("NOT APPLICABLE") && reason.len() > 40,
                    "a reason: {row}"
                );
            }
            "arg" => {
                assert!(
                    f[2] == "*" || f[2].parse::<usize>().is_ok(),
                    "an argument row names a profile or *: {row}"
                );
                let flag = f[3].split(' ').next().unwrap_or_default();
                assert!(
                    ["-C", "-s", "-T", "-E", "-d", "--cookie", "--groups", "--kems", "--tls1.2-cipher", "--coalescing"].contains(&flag) || (f[1] == "test-tls13-certificate-verify.py" && f[3] == "-n 0"),
                    "an argument row only describes the subject, it never selects or expects probes: {row}"
                );
                assert!(
                    !reason.starts_with("NOT APPLICABLE") && reason.len() > 20,
                    "why this argument describes the subject: {row}"
                );
            }
            "probe" | "check" => {
                assert!(
                    f[2] == "*" || f[2].parse::<usize>().is_ok(),
                    "a probe or check row names a profile or *: {row}"
                );
                assert!(
                    !f[3].trim().is_empty() && !f[4].trim().is_empty(),
                    "a probe row names its probe and the refusal the subject gives it: {row}"
                );
                assert!(
                    reason.starts_with("NOT APPLICABLE") && reason.len() > 40,
                    "a reason: {row}"
                );
            }
            other => panic!("unknown row kind {other}: {row}"),
        }
    }
    assert_eq!(
        profiles,
        (0..profiles.len()).collect::<Vec<_>>(),
        "every upstream profile once, in order"
    );
}

/// The rows of the applicability table of `kind` whose key is `key`.
fn rows<'a>(table: &'a str, kind: &str, key: &str) -> Vec<Vec<&'a str>> {
    code(table)
        .into_iter()
        .map(|row| row.split('\t').collect::<Vec<_>>())
        .filter(|f| f.len() == 5 && f[0] == kind && f[1] == key)
        .collect()
}

#[test]
fn tlsfuzzer_passes_arguments_that_describe_the_subject_not_tlslite_ng() {
    let table = conformance("tlsfuzzer-applicability.tsv");
    // tlslite-ng sends a cookie in HelloRetryRequest; the subject does not.
    let cookie = rows(&table, "arg", "test-tls13-hrr.py");
    assert!(
        cookie.iter().any(|f| f[3] == "--cookie -"),
        "--cookie is dropped for the subject: {cookie:?}"
    );
    // The CertificateRequest signature algorithms the scripts compare are the subject's, not tlslite-ng's
    // (no Ed448, brainpool, DSA or rsa_pss_pss scheme, none of which the subject's verifier has).
    for script in [
        "test-tls13-certificate-request.py",
        "test-tls13-certificate-verify.py",
        "test-certificate-request.py",
    ] {
        let s = rows(&table, "arg", script)
            .into_iter()
            .find(|f| f[3].starts_with("-s "))
            .unwrap_or_else(|| panic!("{script} is given the subject's -s"));
        for algorithm in s[3].split_whitespace().skip(1) {
            assert!(
                algorithm != "ed448"
                    && !algorithm.contains("brainpool")
                    && !algorithm.starts_with("dsa_")
                    && !algorithm.starts_with("rsa_pss_pss"),
                "{script}: unsupported signature algorithm {algorithm}"
            );
        }
    }
    let launcher = conformance("tlsfuzzer.sh") + &conformance("tlsfuzzer-deal.sh");
    assert!(
        launcher.contains(r#"$1 == "arg""#) && launcher.contains(r#"$1 == "entry""#),
        "the launcher applies the table's arg and entry rows"
    );
}

#[test]
fn tlsfuzzer_scripts_for_suites_and_features_the_subject_does_not_offer_are_not_applicable() {
    let table = conformance("tlsfuzzer-applicability.tsv");
    for script in [
        "test-lucky13.py",
        "test-bleichenbacher-workaround.py",
        "test-sslv2-connection.py",
        "test-legacy-renegotiation.py",
        "test-dhe-rsa-key-exchange.py",
        "test-tls13-certificate-compression.py",
    ] {
        let named = rows(&table, "script", script);
        assert!(
            named.len() == 1 && named[0][4].starts_with("NOT APPLICABLE"),
            "{script} is named NOT APPLICABLE with its reason (it counts as not-run)"
        );
    }
}
