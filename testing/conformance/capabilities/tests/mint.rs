// SPDX-License-Identifier: Apache-2.0
//! The conformance lab's ML-DSA-65 credentials (busbar-conformance-mint, rcgen over aws-lc-rs, the engine's minter), held
//! to what TLSfuzzer needs. The test runs the minter binary exactly as tlsfuzzer.sh does and reads the minted files back
//! with its own small DER reader (an oracle independent of the minter's):
//! - profile 1's client leaf: issued by the lab client CA that tlsfuzzer.sh makes with host openssl (its issuer is that
//!   CA's subject, byte for byte, and its signature that CA's sha256WithRSAEncryption), CA:FALSE, clientAuth, an
//!   ML-DSA-65 public key and an ML-DSA-65 PKCS#8 private key;
//! - profile 14's server certificate: self-issued, CA:FALSE, serverAuth, the lab name and 127.0.0.1, ML-DSA-65;
//! - a minting failure exits 1 with its reason (the launcher records a LAB GAP), never a panic or a partial success.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// id-ml-dsa-65 (2.16.840.1.101.3.4.3.18), the OID's content octets.
const ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
/// sha256WithRSAEncryption (1.2.840.113549.1.1.11).
const SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
/// id-ce-basicConstraints, id-ce-extKeyUsage, id-ce-subjectAltName.
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
/// id-kp-clientAuth and id-kp-serverAuth, as DER OIDs.
const CLIENT_AUTH: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
const SERVER_AUTH: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

/// One TLV: (tag, contents, whole encoding), and what follows it.
fn tlv(input: &[u8]) -> (u8, &[u8], &[u8], &[u8]) {
    let tag = input[0];
    let (len, head) = match input[1] {
        n if n < 0x80 => (usize::from(n), 2),
        n => {
            let k = usize::from(n & 0x7f);
            let len = input[2..2 + k]
                .iter()
                .fold(0usize, |a, b| (a << 8) | usize::from(*b));
            (len, 2 + k)
        }
    };
    let end = head + len;
    (tag, &input[head..end], &input[..end], &input[end..])
}

fn children(mut content: &[u8]) -> Vec<(u8, &[u8], &[u8])> {
    let mut out = Vec::new();
    while !content.is_empty() {
        let (tag, c, raw, rest) = tlv(content);
        out.push((tag, c, raw));
        content = rest;
    }
    out
}

/// Standard base64, as PEM bodies use it.
fn base64(text: &str) -> Vec<u8> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => u32::from(c - b'A'),
        b'a'..=b'z' => u32::from(c - b'a') + 26,
        b'0'..=b'9' => u32::from(c - b'0') + 52,
        b'+' => 62,
        b'/' => 63,
        other => panic!("not base64: {other}"),
    };
    let digits: Vec<u8> = text
        .bytes()
        .filter(|c| !c.is_ascii_whitespace() && *c != b'=')
        .collect();
    let mut out = Vec::new();
    for chunk in digits.chunks(4) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, c)| a | (value(*c) << (18 - 6 * i)));
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    out
}

/// The DER of the PEM block `label` in the file `path`.
fn pem(path: &Path, label: &str) -> Vec<u8> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let begin = format!("-----BEGIN {label}-----");
    let start = text
        .find(&begin)
        .unwrap_or_else(|| panic!("{}: no {label}", path.display()))
        + begin.len();
    let stop = text[start..].find("-----END").expect("PEM end") + start;
    base64(&text[start..stop])
}

/// The fields of a certificate this test checks.
struct Cert {
    issuer: Vec<u8>,
    subject: Vec<u8>,
    signature_algorithm: Vec<u8>,
    public_key_algorithm: Vec<u8>,
    extensions: Vec<(Vec<u8>, Vec<u8>)>,
}

fn cert(der: &[u8]) -> Cert {
    let (_, outer, _, _) = tlv(der);
    let parts = children(outer);
    let tbs = children(parts[0].1);
    let at = usize::from(tbs[0].0 == 0xa0);
    let algorithm = |identifier: &[u8]| children(identifier)[0].1.to_vec();
    let mut extensions = Vec::new();
    for (tag, content, _) in tbs.iter().skip(at + 6) {
        if *tag != 0xa3 {
            continue;
        }
        let (_, list, _, _) = tlv(content);
        for (_, ext, _) in children(list) {
            let f = children(ext);
            extensions.push((f[0].1.to_vec(), f[f.len() - 1].1.to_vec()));
        }
    }
    Cert {
        issuer: tbs[at + 2].2.to_vec(),
        subject: tbs[at + 4].2.to_vec(),
        signature_algorithm: algorithm(parts[1].1),
        public_key_algorithm: algorithm(children(tbs[at + 5].1)[0].1),
        extensions,
    }
}

impl Cert {
    fn extension(&self, oid: &[u8]) -> &[u8] {
        &self
            .extensions
            .iter()
            .find(|(o, _)| o == oid)
            .unwrap_or_else(|| panic!("no extension {oid:02x?}"))
            .1
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The algorithm OID of a PKCS#8 private key (PrivateKeyInfo.privateKeyAlgorithm.algorithm).
fn pkcs8_algorithm(path: &Path) -> Vec<u8> {
    let der = pem(path, "PRIVATE KEY");
    let (_, info, _, _) = tlv(&der);
    children(children(info)[1].1)[0].1.to_vec()
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("busbar-mint-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// The lab client CA exactly as tlsfuzzer.sh makes it: host openssl, RSA 2048, /CN=tlsfuzzer-lab-client-ca.
fn lab_ca(dir: &Path) {
    let out = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "90",
        ])
        .args(["-subj", "/CN=tlsfuzzer-lab-client-ca", "-keyout"])
        .arg(dir.join("ca.key"))
        .arg("-out")
        .arg(dir.join("ca.pem"))
        .output()
        .expect("openssl runs");
    assert!(
        out.status.success(),
        "openssl: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// busbar-conformance-mint with tlsfuzzer.sh's arguments.
fn mint(dir: &Path, ca_key: &Path, not_before: &str) -> Output {
    // option_env!, not env!: at a revision without the binary this test compiles and fails, it does not refuse to build.
    let Some(minter) = option_env!("CARGO_BIN_EXE_busbar-conformance-mint") else {
        panic!("this package builds no busbar-conformance-mint binary");
    };
    Command::new(minter)
        .arg(dir.join("ca.pem"))
        .arg(ca_key)
        .arg(dir.join("c-mldsa65"))
        .arg(dir.join("s-mldsa65"))
        .args(["conformance.forge.example", not_before, "2027-03-01"])
        .output()
        .expect("the minter runs")
}

#[test]
fn the_ml_dsa_65_client_leaf_is_issued_by_the_lab_client_ca_for_client_auth() {
    let dir = scratch("client");
    lab_ca(&dir);
    let out = mint(&dir, &dir.join("ca.key"), "2026-12-01");
    assert!(
        out.status.success(),
        "minter: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ca = cert(&pem(&dir.join("ca.pem"), "CERTIFICATE"));
    let leaf = cert(&pem(&dir.join("c-mldsa65.pem"), "CERTIFICATE"));
    assert_eq!(
        leaf.issuer, ca.subject,
        "issued by the lab client CA (the subject's client_ca), byte for byte"
    );
    assert_ne!(leaf.subject, ca.subject, "a leaf, not the CA");
    assert_eq!(
        leaf.signature_algorithm, SHA256_RSA,
        "signed by the CA's RSA key"
    );
    assert_eq!(leaf.public_key_algorithm, ML_DSA_65, "an ML-DSA-65 key");
    assert_eq!(leaf.extension(BASIC_CONSTRAINTS), [0x30, 0x00], "CA:FALSE");
    let eku = leaf.extension(EXT_KEY_USAGE);
    assert!(
        contains(eku, CLIENT_AUTH) && !contains(eku, SERVER_AUTH),
        "clientAuth only"
    );
    assert_eq!(
        pkcs8_algorithm(&dir.join("c-mldsa65.key")),
        ML_DSA_65,
        "an ML-DSA-65 PKCS#8 key"
    );
    std::fs::remove_dir_all(&dir).expect("scratch removed");
}

#[test]
fn the_ml_dsa_65_server_certificate_names_the_lab_server_for_server_auth() {
    let dir = scratch("server");
    lab_ca(&dir);
    let out = mint(&dir, &dir.join("ca.key"), "2026-12-01");
    assert!(
        out.status.success(),
        "minter: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let server = cert(&pem(&dir.join("s-mldsa65/cert.pem"), "CERTIFICATE"));
    assert_eq!(server.issuer, server.subject, "self-issued");
    assert_eq!(server.public_key_algorithm, ML_DSA_65);
    assert_eq!(
        server.signature_algorithm, ML_DSA_65,
        "self-signed with ML-DSA-65"
    );
    assert_eq!(
        server.extension(BASIC_CONSTRAINTS),
        [0x30, 0x00],
        "CA:FALSE"
    );
    let eku = server.extension(EXT_KEY_USAGE);
    assert!(
        contains(eku, SERVER_AUTH) && !contains(eku, CLIENT_AUTH),
        "serverAuth only"
    );
    let san = server.extension(SUBJECT_ALT_NAME);
    assert!(contains(san, b"conformance.forge.example"), "the lab name");
    assert!(contains(san, &[0x87, 0x04, 127, 0, 0, 1]), "127.0.0.1");
    assert_eq!(pkcs8_algorithm(&dir.join("s-mldsa65/key.pem")), ML_DSA_65);
    std::fs::remove_dir_all(&dir).expect("scratch removed");
}

#[test]
fn a_minting_failure_exits_with_its_reason_never_a_panic() {
    let dir = scratch("failure");
    lab_ca(&dir);
    let (bogus, ca_key) = (dir.join("bogus.key"), dir.join("ca.key"));
    std::fs::write(
        &bogus,
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
    )
    .expect("bogus key");
    for (key, date) in [
        (bogus.as_path(), "2026-12-01"),
        (ca_key.as_path(), "2026-13-01"),
        (ca_key.as_path(), "2026-02-30"),
    ] {
        let out = mint(&dir, key, date);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let why = String::from_utf8_lossy(&out.stderr);
        assert!(
            why.starts_with("busbar-conformance-mint: ") && !why.contains("panicked"),
            "{why}"
        );
    }
    std::fs::remove_dir_all(&dir).expect("scratch removed");
}
