// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies `ports.sh` `free_port` never hands out the same port twice in one run and `boot.sh`
//! `wait_port` only succeeds while the target PID is alive.

use std::path::PathBuf;
use std::process::Command;

fn conformance(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../testing/conformance")
        .join(file)
}

#[test]
fn a_port_drawn_twice_is_handed_out_once() {
    // Hold two client-side loopback ports so free_port's probe sees them closed without colliding
    // with the 20000-29999 test range.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
    let to = listener.local_addr().expect("listener address");
    let held = [
        std::net::TcpStream::connect(to).expect("first held port"),
        std::net::TcpStream::connect(to).expect("second held port"),
    ];
    let [a, b] = held
        .each_ref()
        .map(|s| s.local_addr().expect("held port").port());
    let dir = std::env::temp_dir().join(format!("busbar-ports-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).expect("scratch");
    // Emit a, a, b then fail so a broken free_port terminates instead of looping forever.
    let shuf = bin.join("shuf");
    std::fs::write(
        &shuf,
        format!(
            "#!/bin/sh\nn=$(cat \"$W/draws\" 2>/dev/null || echo 0); echo $((n + 1)) > \"$W/draws\"\n\
             case $n in 0|1) echo {a} ;; 2) echo {b} ;; *) exit 1 ;; esac\n"
        ),
    )
    .expect("shuf");
    let mut perm = std::fs::metadata(&shuf).expect("shuf").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o755);
    std::fs::set_permissions(&shuf, perm).expect("shuf mode");
    let out = Command::new("bash")
        .arg("-c")
        .arg(r#". "$0" && a=$(free_port) && b=$(free_port) && echo "$a $b""#)
        .arg(conformance("ports.sh"))
        .env("W", &dir)
        .env(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .output()
        .expect("bash runs");
    let got = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(got, format!("{a} {b}"), "the second port repeats the first");
    std::fs::remove_dir_all(&dir).expect("scratch removed");
    drop((held, listener));
}

// Runs `boot.sh`'s own digest check line, so it needs GNU `sha256sum`.
#[test]
fn an_empty_or_malformed_artifact_digest_fails_the_digest_gate() {
    // sha256("a") and sha256("b").
    const SUBJECT: &str = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb";
    const PLUGIN: &str = "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d";
    let dir = std::env::temp_dir().join(format!("busbar-digests-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    let (subject, plugin) = (dir.join("subject"), dir.join("plugin"));
    std::fs::write(&subject, b"a").expect("subject");
    std::fs::write(&plugin, b"b").expect("plugin");
    let passes = |subject_sha: &str, plugin_sha: &str| {
        Command::new("bash")
            .arg("-c")
            .arg(r#"eval "$(grep "sha256sum -c" "$0")""#)
            .arg(conformance("boot.sh"))
            .env("BUSBAR_CONFORMANCE_SUBJECT", &subject)
            .env("BUSBAR_CONFORMANCE_SUBJECT_SHA256", subject_sha)
            .env("BUSBAR_CONFORMANCE_SUBJECT_PLUGIN", &plugin)
            .env("BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256", plugin_sha)
            .output()
            .expect("bash runs")
            .status
            .success()
    };
    assert!(passes(SUBJECT, PLUGIN), "both digests match");
    assert!(!passes(SUBJECT, SUBJECT), "the plugin digest differs");
    for bad in [String::new(), format!("sha256:{PLUGIN}")] {
        assert!(
            !passes(SUBJECT, &bad),
            "an unverified plugin passed under digest {bad:?}"
        );
    }
    for bad in [String::new(), format!("sha256:{SUBJECT}")] {
        assert!(
            !passes(&bad, PLUGIN),
            "an unverified subject passed under digest {bad:?}"
        );
    }
    std::fs::remove_dir_all(&dir).expect("scratch removed");
}

#[test]
fn a_port_another_process_holds_is_not_the_subject_serving() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("listener address").port();
    let mut gone = Command::new("true").spawn().expect("true runs");
    let pid = gone.id();
    gone.wait().expect("true exits");
    let out = Command::new("bash")
        .arg("-c")
        .arg(r#"eval "$(grep '^wait_port()' "$0")" && { wait_port "$1" "$2"; echo $?; }"#)
        .arg(conformance("boot.sh"))
        .arg(port.to_string())
        .arg(pid.to_string())
        .output()
        .expect("bash runs");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "1",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    drop(listener);
}
