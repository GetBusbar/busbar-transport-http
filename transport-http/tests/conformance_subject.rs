// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The configuration boot.sh gives each subject (testing/conformance/subject-config.sh `subject_config`), run under
//! bash and read back with jq: the engine's current config format, stamped `config_version: 1` (engine-green
//! busbar-contract src/upgrade.rs:29 CONFIG_FORMAT). Unstamped, the engine took it for a 1.5.5 config and ran its
//! one-time upgrade, which refused (BUSBAR-9007, transport-http pipeline 70106: no subject served). Format 1: the
//! operator credential as admin-tokens' settings digest, a non-empty chain, no legacy keys, no stand-in catalog file.

use std::path::{Path, PathBuf};
use std::process::Command;

fn conformance(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../testing/conformance")
        .join(file)
}

/// `subject_config` with `args`, then `check` (a jq filter over config.yaml) under bash: exit ok and stderr.
fn configure(dir: &Path, args: &[&str], check: &str) -> (bool, String) {
    let out = Command::new("bash")
        .arg("-c")
        .arg(r#". "$0" && d=$1 && shift && subject_config "$d" "$@" && jq -e "$CHECK" "$d/config.yaml" > /dev/null"#)
        .arg(conformance("subject-config.sh"))
        .arg(dir)
        .args(args)
        .env("CHECK", check)
        .output()
        .expect("bash runs");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("busbar-subject-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn every_subject_config_is_stamped_in_the_engines_current_format() {
    let dir = scratch("tls");
    let (ok, err) = configure(
        &dir,
        &[
            "20001",
            "20002",
            "/lab/plugins",
            DIGEST,
            "/lab/cert.pem",
            "/lab/key.pem",
            "/lab/ca.pem",
            "optional",
        ],
        r#"(keys_unsorted | first) == "config_version" and .config_version == 1
           and .listen == "127.0.0.1:20001" and .admin_listen == "127.0.0.1:20002" and .plugins.dir == "/lab/plugins"
           and .["identity-providers"]["admin-tokens"] == {module: "admin-tokens", settings: {sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}
           and .auth.chain == ["keys"] and .auth.admin_auth == ["admin-tokens"]
           and (has("models") | not) and (has("listen_insecure_transport") | not)
           and .tls == {cert: {file: "/lab/cert.pem"}, key: {file: "/lab/key.pem"}, client_ca: {file: "/lab/ca.pem"}, client_auth: "optional"}"#,
    );
    assert!(ok, "{err}");
    assert!(
        !dir.join("providers.yaml").exists(),
        "no stand-in catalog: a stamped config needs none"
    );
    std::fs::remove_dir_all(&dir).expect("scratch removed");
}

#[test]
fn a_cleartext_subject_is_stamped_and_states_its_plaintext() {
    let dir = scratch("cleartext");
    let (ok, err) = configure(
        &dir,
        &["20003", "20004", "/lab/plugins", DIGEST, "", ""],
        r#".config_version == 1 and (has("tls") | not) and .listen_insecure_transport.accept == ["plaintext"]"#,
    );
    assert!(ok, "{err}");
    std::fs::remove_dir_all(&dir).expect("scratch removed");
}

/// The subject's TLS certificate and key are `{file: …}` secret references, which the core resolves only through an
/// admitted secret module declaring `file` (BUSBAR-3121, transport-http pipeline 70997: no subject served). The
/// companions the gate loads beside the candidate (testing/conformance/plugins) carry it: busbar-secret-file.
#[test]
fn the_secret_module_the_subjects_tls_references_name_is_a_companion() {
    let dir = scratch("secret-ref");
    let (ok, err) = configure(
        &dir,
        &[
            "20005",
            "20006",
            "/lab/plugins",
            DIGEST,
            "/lab/cert.pem",
            "/lab/key.pem",
        ],
        r#"(.tls.cert | keys) == ["file"] and (.tls.key | keys) == ["file"]"#,
    );
    assert!(ok, "{err}");
    std::fs::remove_dir_all(&dir).expect("scratch removed");
    let companions =
        std::fs::read_to_string(conformance("plugins")).expect("testing/conformance/plugins");
    assert!(
        companions.lines().any(|l| l.trim() == "busbar-secret-file"),
        "busbar-secret-file resolves the subject's `file` references: {companions}"
    );
}

/// The subject loads its candidate pack and companions: `plugins.enabled` is the engine's master switch, default
/// false, under which every tarball in plugins.dir is inert (kernel config/mod.rs PluginsCfg::enabled; pipeline
/// 71274: the sealed busbar-secret-file never loaded, so `{file: …}` stayed undeclared, BUSBAR-3121).
#[test]
fn the_subject_enables_its_plugins() {
    let dir = scratch("plugins-enabled");
    let (ok, err) = configure(
        &dir,
        &[
            "20007",
            "20008",
            "/lab/plugins",
            DIGEST,
            "/lab/cert.pem",
            "/lab/key.pem",
        ],
        r#".plugins.enabled == true and .plugins.dir == "/lab/plugins""#,
    );
    assert!(ok, "{err}");
    std::fs::remove_dir_all(&dir).expect("scratch removed");
}

/// Each plugin archive the gate staged in the subject's plugins.dir is pinned by its exact SHA-256 in
/// `plugins.fetch`: with plugins enabled, the engine opens a native bootstrap dependency only when the operator's base
/// config pins its archive (kernel appbuild.rs validate_bootstrap_archive; pipeline 71557: admin-tokens refused,
/// BUSBAR-6013). A pinned file already present and hashing to its pin is used with no network (preflight.rs).
#[test]
fn every_staged_plugin_archive_is_pinned_by_its_sha256() {
    let dir = scratch("fetch-pins");
    let plugins = dir.join("plugins");
    std::fs::create_dir_all(&plugins).expect("plugins dir");
    std::fs::write(plugins.join("busbar-auth-admin-tokens.tar.gz"), b"a").expect("archive");
    std::fs::write(plugins.join("busbar-transport-http.tar.gz"), b"b").expect("archive");
    std::fs::write(plugins.join("README"), b"not an archive").expect("other file");
    let (ok, err) = configure(
        &dir.join("subject"),
        &[
            "20009",
            "20010",
            plugins.to_str().expect("utf-8"),
            DIGEST,
            "/lab/cert.pem",
            "/lab/key.pem",
        ],
        // sha256("a") and sha256("b").
        r#"[.plugins.fetch[] | {file: (.url | split("/") | last), sha256}] | sort_by(.file) == [
             {file: "busbar-auth-admin-tokens.tar.gz", sha256: "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"},
             {file: "busbar-transport-http.tar.gz", sha256: "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d"}]"#,
    );
    assert!(ok, "{err}");
    std::fs::remove_dir_all(&dir).expect("scratch removed");
}

/// The chain names the built-in `keys` verifier, which needs `auth.signing_key` (BUSBAR-3115; there is no default key,
/// pipeline 71738: every subject refused). The subject gets a fresh ed25519 key per run: 64 hex characters, the
/// format `busbar --generate-signing-key` prints (busbar root/cli.rs), with no trailing newline (a `file` secret is
/// its bytes untouched), in the subject's own directory, referenced as a `file` secret.
#[test]
fn the_subject_signs_its_keys_with_a_fresh_key_of_its_own() {
    let dir = scratch("signing-key");
    let subject = dir.join("subject");
    let (ok, err) = configure(
        &subject,
        &[
            "20011",
            "20012",
            "/lab/plugins",
            DIGEST,
            "/lab/cert.pem",
            "/lab/key.pem",
        ],
        &format!(
            r#".auth.signing_key == {{file: "{}/signing.key"}}"#,
            subject.display()
        ),
    );
    assert!(ok, "{err}");
    let key = std::fs::read_to_string(subject.join("signing.key")).expect("signing.key");
    assert!(
        key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()),
        "64 hex characters and nothing else: {key:?}"
    );
    std::fs::remove_dir_all(&dir).expect("scratch removed");
}
