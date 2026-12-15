// SPDX-License-Identifier: Apache-2.0
//! busbar-conformance-mint: TLSfuzzer's ML-DSA-65 lab credentials for one run (testing/conformance/tlsfuzzer.sh).
//!
//! Usage: `busbar-conformance-mint <ca.pem> <ca.key> <client prefix> <server dir> <lab name> <not-before> <not-after>`
//! (dates `YYYY-MM-DD`). Writes `<client prefix>.pem` and `.key` (profile 1's client leaf, issued by the lab client CA)
//! and `<server dir>/cert.pem` and `key.pem` (profile 14's server certificate). Any failure exits 1 with the reason on
//! stderr; the launcher then removes any partial output and records the entries that need them as a LAB GAP.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

mod der;
mod mint;

use mint::{Minted, Validity};

fn write(cert: &Path, key: &Path, minted: &Minted) -> Result<(), String> {
    std::fs::write(key, &minted.key_pem).map_err(|e| format!("{}: {e}", key.display()))?;
    std::fs::write(cert, &minted.cert_pem).map_err(|e| format!("{}: {e}", cert.display()))
}

fn run(args: &[String]) -> Result<(), String> {
    let [ca_cert, ca_key, client, server, name, not_before, not_after] = args else {
        return Err("usage: busbar-conformance-mint <ca.pem> <ca.key> <client prefix> <server dir> <lab name> <not-before> <not-after>".into());
    };
    let validity = Validity {
        not_before: mint::date(not_before)?,
        not_after: mint::date(not_after)?,
    };
    let read = |p: &String| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
    let leaf = mint::ml_dsa_65_client_leaf(
        &read(ca_cert)?,
        &read(ca_key)?,
        "tlsfuzzer-client-mldsa65",
        &validity,
    )?;
    let server_cert = mint::ml_dsa_65_server_cert(name, &validity)?;
    write(
        Path::new(&format!("{client}.pem")),
        Path::new(&format!("{client}.key")),
        &leaf,
    )?;
    let dir = Path::new(server);
    std::fs::create_dir_all(dir).map_err(|e| format!("{server}: {e}"))?;
    write(&dir.join("cert.pem"), &dir.join("key.pem"), &server_cert)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("busbar-conformance-mint: {why}");
            ExitCode::FAILURE
        }
    }
}
