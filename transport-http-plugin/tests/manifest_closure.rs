// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies workspace manifests never take git dependencies on other `busbar-*` plugin repos.

use std::fs;
use std::path::Path;

fn git_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for line in text.lines() {
        let mut from = 0;
        while let Some(found) = line[from..].find("git") {
            let at = from + found;
            from = at + "git".len();
            let before = line[..at].chars().next_back();
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                continue;
            }
            // A quoted key closes with the quote it opened with.
            let key_end = match before {
                Some(quote @ ('"' | '\'')) => line[from..].strip_prefix(quote),
                _ => Some(&line[from..]),
            };
            let Some(rest) = key_end.and_then(|rest| rest.trim_start().strip_prefix('=')) else {
                continue;
            };
            let rest = rest.trim_start();
            let Some(quote) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') else {
                continue;
            };
            let after = &rest[1..];
            let Some(end) = after.find(quote) else { break };
            urls.push(after[..end].to_owned());
            from = line.len() - after.len() + end;
        }
    }
    urls
}

#[test]
fn a_git_url_is_found_in_every_spelling_of_the_key() {
    let text = "a = { git = \"https://h/a.git\" }\n\
        b = { git=\"https://h/b.git\", rev = \"1\" }\n\
        c = { git = 'https://h/c.git' }\n\
        d = { git='https://h/d.git' }\n\
        e = { xgit = \"https://h/e.git\" }\n\
        f = { my-git = \"https://h/f.git\" }\n";
    assert_eq!(
        git_urls(text),
        [
            "https://h/a.git",
            "https://h/b.git",
            "https://h/c.git",
            "https://h/d.git"
        ]
    );
}

#[test]
fn a_git_url_is_found_under_a_quoted_key() {
    let text = "g = { \"git\" = \"https://h/g.git\" }\n\
        h = { 'git' = 'https://h/h.git' }\n\
        i = { \"xgit\" = \"https://h/i.git\" }\n";
    assert_eq!(git_urls(text), ["https://h/g.git", "https://h/h.git"]);
}

fn repo_name(url: &str) -> &str {
    let last = url.trim_end_matches('/').rsplit('/').next().unwrap_or(url);
    last.strip_suffix(".git").unwrap_or(last)
}

#[test]
fn no_manifest_depends_on_another_plugin_repository() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut manifests = vec![root.join("Cargo.toml")];
    for entry in fs::read_dir(&root).expect("read the workspace root") {
        let member = entry.expect("entry").path().join("Cargo.toml");
        if member.is_file() {
            manifests.push(member);
        }
    }
    assert!(
        manifests.len() >= 3,
        "the workspace root and its members are read"
    );
    let mut offending = Vec::new();
    for manifest in &manifests {
        let text = fs::read_to_string(manifest).expect("read a manifest");
        for url in git_urls(&text) {
            let name = repo_name(&url);
            if name.starts_with("busbar-") {
                offending.push(format!("{}: {url}", manifest.display()));
            }
        }
    }
    assert!(
        offending.is_empty(),
        "a manifest depends on another plugin's repository (the SDK is core's `busbar.git`):\n{}",
        offending.join("\n")
    );
}

#[test]
fn a_repository_name_is_its_last_segment() {
    assert_eq!(
        repo_name("https://github.com/GetBusbar/busbar.git"),
        "busbar"
    );
    assert_eq!(
        repo_name("https://github.com/GetBusbar/busbar-transport-http.git"),
        "busbar-transport-http"
    );
}
