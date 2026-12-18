// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The loopback ports boot.sh hands its subjects and peers (testing/conformance/ports.sh `free_port`): a port once
//! handed out is never handed out again in the same run, even before anything listens on it. boot_subject takes the
//! listener port and the admin port back to back, before the core binds either; when both draws were the same number
//! the core refused to start (BUSBAR-9007 "native listener binds share the same socket address", transport-http
//! pipeline 76349 job 318635: the profile 9 ec subject did not serve, so test-conversation and test-tls13-ecdsa-support
//! ended with no summary). Run under bash with a stand-in `shuf` that repeats its first draw.

use std::path::PathBuf;
use std::process::Command;

fn conformance(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../testing/conformance")
        .join(file)
}

#[test]
fn a_port_drawn_twice_is_handed_out_once() {
    // Two loopback ports this test holds bound and nothing accepts on: the local ends of two connections to a
    // listener of its own. free_port's probe finds both closed whatever else the host runs, and neither is in
    // the 20000-29999 range other runs draw from.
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
    // Draws a, a, b, then no draw at all: the second port must skip the repeated draw, and a free_port that
    // looped on would get an empty draw and end instead of hanging.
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

/// wait_port (boot.sh) reports a subject served only while the subject lives: a port that accepts for another
/// process after the subject died (a draw another process bound first) is not the subject serving.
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
