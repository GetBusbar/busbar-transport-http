// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Compile-time Zero-Shadow-Crypto gate (Layer 1B).
//!
//! Fails compilation if any banned crypto or TLS crate enters this plugin via:
//! 1. Direct `[dependencies]` or `[build-dependencies]` in `Cargo.toml` (plus `[dev-dependencies]`
//!    when `BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV=1`),
//! 2. Transitive normal/build dependency edges in the workspace `Cargo.lock`, or
//! 3. Production source imports under `src/**/*.rs` outside `#[cfg(test)]`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const BANNED_CRYPTO: &[&str] = &[
    "rustls",
    "rustls-webpki",
    "tokio-rustls",
    "hyper-rustls",
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "aws-lc-fips-sys",
    "openssl",
    "openssl-sys",
    "native-tls",
    "boring",
    "boring-sys",
    "libsodium-sys",
    "sodiumoxide",
    "sha1",
    "sha2",
    "sha3",
    "md-5",
    "md5",
    "hmac",
    "aes",
    "aes-gcm",
    "chacha20",
    "chacha20poly1305",
    "cipher",
    "digest",
    "hkdf",
    "pbkdf2",
    "p256",
    "p384",
    "p521",
    "rsa",
    "ed25519",
    "ed25519-dalek",
    "curve25519-dalek",
    "x25519-dalek",
    "blake2",
    "blake3",
    "aead",
    "rcgen",
    "x509-parser",
    "str0m-aws-lc-rs",
    "str0m-rust-crypto",
    "str0m-openssl",
    "str0m-apple-crypto",
    "str0m-wincrypto",
];

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let pkg_name = env::var("CARGO_PKG_NAME").expect("CARGO_PKG_NAME");
    let include_dev = env::var("BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV").as_deref() == Ok("1");

    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-env-changed=BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV");

    let manifest_path = manifest_dir.join("Cargo.toml");
    let manifest_text = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", manifest_path.display()));
    let direct_deps = parse_manifest_deps(&manifest_text, include_dev);

    for dep in &direct_deps {
        if is_banned(dep) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{dep}' declared directly \
                 in {pkg_name}/Cargo.toml"
            );
        }
    }

    if let Some(lock_path) = find_lockfile(&manifest_dir) {
        println!("cargo:rerun-if-changed={}", lock_path.display());
        let lock_text = fs::read_to_string(&lock_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", lock_path.display()));
        let root = lock_path.parent().expect("workspace lockfile directory");
        let graph = workspace_graph(root, &lock_text, include_dev);
        check_lockfile_graph(&pkg_name, &direct_deps, &graph);
    }

    let src_dir = manifest_dir.join("src");
    if src_dir.is_dir() {
        scan_source_tree(&src_dir);
    }
}

fn is_banned(crate_name: &str) -> bool {
    BANNED_CRYPTO.contains(&crate_name)
}

fn is_banned_ident(ident: &str) -> bool {
    BANNED_CRYPTO.iter().any(|c| {
        c.len() == ident.len()
            && c.bytes()
                .zip(ident.bytes())
                .all(|(a, b)| a == b || (a == b'-' && b == b'_'))
    })
}

fn find_lockfile(start: &Path) -> Option<PathBuf> {
    let mut dir = Some(start);
    for _ in 0..5 {
        let current = dir?;
        let candidate = current.join("Cargo.lock");
        if candidate.is_file() {
            return Some(candidate);
        }
        dir = current.parent();
    }
    None
}

/// Decode only after tokenization: escaped punctuation is part of a key
/// or value, and literal strings never interpret backslashes.
fn unquote(token: &str) -> String {
    let token = token.trim();
    let Some(quote @ (b'"' | b'\'')) = token.bytes().next() else {
        return token.to_owned();
    };
    let multiline = token.as_bytes().starts_with(&[quote; 3]);
    let width = if multiline { 3 } else { 1 };
    let mut body = &token[width..token.len() - width];
    if multiline {
        body = body.strip_prefix('\n').unwrap_or(body);
    }
    if quote == b'\'' || !body.contains('\\') {
        return body.to_owned();
    }

    let mut decoded = String::with_capacity(body.len());
    let mut chars = body.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            decoded.push(ch);
            continue;
        }
        let escape = chars.next().expect("incomplete TOML escape");
        decoded.push(match escape {
            '"' | '\\' => escape,
            'b' => '\u{8}',
            't' => '\t',
            'n' => '\n',
            'f' => '\u{c}',
            'r' => '\r',
            'e' => '\u{1b}',
            'x' | 'u' | 'U' => {
                let digits = match escape {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let mut code = 0;
                for _ in 0..digits {
                    let digit = chars.next().and_then(|c| c.to_digit(16));
                    code = code * 16 + digit.expect("invalid TOML hex escape");
                }
                char::from_u32(code).expect("invalid TOML Unicode scalar")
            }
            ' ' | '\t' | '\n' if multiline => {
                if escape != '\n' {
                    while chars.next_if(|&c| matches!(c, ' ' | '\t')).is_some() {}
                    assert_eq!(chars.next(), Some('\n'), "invalid TOML line ending");
                }
                while chars.next_if(|&c| matches!(c, ' ' | '\t' | '\n')).is_some() {}
                continue;
            }
            _ => panic!("invalid TOML escape: \\{escape}"),
        });
    }
    decoded
}

#[derive(Default)]
struct Dependency {
    package: Option<String>,
    inherited: bool,
}

impl Dependency {
    fn property(&mut self, key: &str, value: &str) {
        match key {
            "package" => self.package = Some(unquote(value)),
            "workspace" => self.inherited = value.trim() == "true",
            _ => {}
        }
    }
}

/// Skip one basic or literal string, including multiline delimiters. A run
/// of four or five closing quotes includes one or two final content quotes.
fn string_len(bytes: &[u8]) -> usize {
    let quote = bytes[0];
    let multiline = bytes.starts_with(&[quote; 3]);
    let mut i = if multiline { 3 } else { 1 };
    while i < bytes.len() {
        if quote == b'"' && bytes[i] == b'\\' {
            i += 2;
        } else if bytes[i] == quote {
            if !multiline {
                return i + 1;
            }
            let start = i;
            while bytes.get(i) == Some(&quote) {
                i += 1;
            }
            if i - start >= 3 {
                return i;
            }
        } else {
            i += 1;
        }
    }
    panic!("unterminated TOML string in manifest")
}

/// Split at unquoted punctuation. For '#' return the non-comment spans
/// of the whole document, retaining newlines even inside nested values.
fn split_toml(text: &str, separator: u8) -> impl Iterator<Item = &str> {
    let bytes = text.as_bytes();
    let mut i = 0;
    std::iter::from_fn(move || {
        let start = i;
        let mut depth = 0usize;
        while i < bytes.len() {
            let ch = bytes[i];
            if ch == separator && (depth == 0 || ch == b'#') {
                let part = &text[start..i];
                i += 1;
                if ch == b'#' {
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                }
                return Some(part);
            }
            match ch {
                b'"' | b'\'' => {
                    i += string_len(&bytes[i..]);
                    continue;
                }
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
            i += 1;
        }
        (start < i).then(|| &text[start..i])
    })
}

/// Inline tables introduce the same paths as dotted keys and sections.
/// Visit the table itself too: a dependency can have only a version or
/// features, without a package rename or workspace flag.
fn assignment(field: &str, path: &mut Vec<String>, visit: &mut impl FnMut(&[String], &str)) {
    let mut parts = split_toml(field, b'=');
    let Some((key, value)) = parts.next().zip(parts.next()) else {
        return;
    };
    let prefix = path.len();
    path.extend(split_toml(key, b'.').map(unquote));
    let value = value.trim();
    visit(path, value);
    if let Some(fields) = value.strip_prefix('{').and_then(|v| v.strip_suffix('}')) {
        for entry in split_toml(fields, b',') {
            assignment(entry, path, visit);
        }
    }
    path.truncate(prefix);
}

fn visit_manifest(manifest: &str, mut visit: impl FnMut(&[String], &str)) {
    let text = split_toml(manifest, b'#')
        .collect::<String>()
        .replace("\r\n", "\n");
    let mut table = Vec::new();
    for line in split_toml(&text, b'\n').map(str::trim) {
        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            table = split_toml(header, b'.').map(unquote).collect();
            visit(&table, "");
        } else {
            assignment(line, &mut table, &mut visit);
        }
    }
}

/// Include the target and kind in the key so aliases on distinct edges
/// cannot overwrite one another.
fn declarations(manifest: &str, include_dev: bool, workspace: bool) -> Vec<(String, Dependency)> {
    let mut deps = BTreeMap::<Vec<String>, Dependency>::new();
    visit_manifest(manifest, |path, value| {
        let edge = match path {
            [root, rest @ ..] if workspace && root == "workspace" => rest,
            [root, _, rest @ ..] if !workspace && root == "target" => rest,
            _ if !workspace => path,
            _ => return,
        };
        let [kind, _, properties @ ..] = edge else {
            return;
        };
        match kind.as_str() {
            "dependencies" | "build-dependencies" | "build_dependencies" => {}
            "dev-dependencies" | "dev_dependencies" if include_dev => {}
            _ => return,
        }
        let dep = deps
            .entry(path[..path.len() - properties.len()].to_vec())
            .or_default();
        if let [property] = properties {
            dep.property(property, value);
        }
    });
    deps.into_iter()
        .map(|(mut path, dep)| (path.pop().expect("dependency name"), dep))
        .collect()
}

fn workspace_aliases(workspace: &str) -> BTreeMap<String, String> {
    declarations(workspace, false, true)
        .into_iter()
        .filter_map(|(name, dep)| dep.package.map(|package| (name, package)))
        .collect()
}

fn resolved_deps(
    manifest: &str,
    include_dev: bool,
    aliases: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    declarations(manifest, include_dev, false)
        .into_iter()
        .map(|(name, dep)| {
            if dep.inherited {
                aliases.get(&name).cloned().unwrap_or(name)
            } else {
                dep.package.unwrap_or(name)
            }
        })
        .collect()
}

fn parse_manifest_deps(manifest: &str, include_dev: bool) -> BTreeSet<String> {
    let aliases = workspace_aliases(include_str!("../Cargo.toml"));
    resolved_deps(manifest, include_dev, &aliases)
}

fn parse_lockfile_adj(lock_text: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut current_name: Option<String> = None;
    let mut in_deps = false;

    for raw_line in lock_text.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            current_name = None;
            in_deps = false;
            continue;
        }
        if current_name.is_none() {
            current_name = line
                .strip_prefix("name = \"")
                .and_then(|rest| rest.find('"').map(|end| rest[..end].to_owned()));
            continue;
        }
        if let Some(rest) = line.strip_prefix("dependencies = [") {
            if let Some(pkg) = current_name.as_ref() {
                let entry = adj.entry(pkg.clone()).or_default();
                for item in rest.split('"').skip(1).step_by(2) {
                    if let Some(dep_name) = item.split_whitespace().next() {
                        entry.insert(dep_name.to_owned());
                    }
                }
            }
            in_deps = !rest.contains(']');
            continue;
        }
        if in_deps {
            if let Some(pkg) = current_name.as_ref() {
                let entry = adj.entry(pkg.clone()).or_default();
                for item in line.split('"').skip(1).step_by(2) {
                    if let Some(dep_name) = item.split_whitespace().next() {
                        entry.insert(dep_name.to_owned());
                    }
                }
            }
            if line.contains(']') {
                in_deps = false;
            }
        }
    }
    adj
}

/// This workspace lists literal paths. Split the array only outside strings,
/// so punctuation in a directory name cannot change the set of members.
fn workspace_members(manifest: &str) -> Vec<String> {
    let mut members = Vec::new();
    visit_manifest(manifest, |path, value| {
        if path == ["workspace", "members"] {
            let items = value
                .strip_prefix('[')
                .and_then(|v| v.strip_suffix(']'))
                .expect("workspace.members array");
            members.extend(
                split_toml(items, b',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(unquote),
            );
        }
    });
    members
}

fn package_name(manifest: &str) -> Option<String> {
    let mut name = None;
    visit_manifest(manifest, |path, value| {
        if path == ["package", "name"] {
            name = Some(unquote(value));
        }
    });
    name
}

/// Cargo.lock merges dependency kinds for workspace packages. Subtract only edges
/// declared exclusively for development, keeping shared normal/build edges and
/// the locked graph of external packages intact.
fn workspace_graph(
    root: &Path,
    lock: &str,
    include_dev: bool,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut graph = parse_lockfile_adj(lock);
    if include_dev {
        return graph;
    }
    let manifest = root.join("Cargo.toml");
    println!("cargo:rerun-if-changed={}", manifest.display());
    let workspace = fs::read_to_string(&manifest)
        .unwrap_or_else(|e| panic!("read {}: {e}", manifest.display()));
    let aliases = workspace_aliases(&workspace);
    for member in workspace_members(&workspace) {
        let path = root.join(member).join("Cargo.toml");
        println!("cargo:rerun-if-changed={}", path.display());
        let text =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let name = package_name(&text)
            .unwrap_or_else(|| panic!("missing package name in {}", path.display()));
        if let Some(edges) = graph.get_mut(&name) {
            let production = resolved_deps(&text, false, &aliases);
            for dev_only in resolved_deps(&text, true, &aliases).difference(&production) {
                edges.remove(dev_only);
            }
        }
    }
    graph
}

#[cfg(test)]
#[path = "../transport-http/tests/support/dependency_cases.rs"]
mod dependency_cases;

fn check_lockfile_graph(
    pkg_name: &str,
    direct_deps: &BTreeSet<String>,
    adj: &BTreeMap<String, BTreeSet<String>>,
) {
    let mut visited = BTreeSet::new();
    let mut parent: BTreeMap<String, String> = BTreeMap::new();
    let mut queue = VecDeque::new();

    for dep in direct_deps {
        if visited.insert(dep.clone()) {
            parent.insert(dep.clone(), pkg_name.to_owned());
            queue.push_back(dep.clone());
        }
    }

    while let Some(cur) = queue.pop_front() {
        if is_banned(&cur) {
            let mut chain = vec![cur.clone()];
            let mut node = cur.as_str();
            while let Some(prev) = parent.get(node) {
                chain.push(prev.clone());
                node = prev.as_str();
            }
            chain.reverse();
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{cur}' reachable via {}",
                chain.join(" -> ")
            );
        }
        if let Some(neighbors) = adj.get(&cur) {
            for next in neighbors {
                if visited.insert(next.clone()) {
                    parent.insert(next.clone(), cur.clone());
                    queue.push_back(next.clone());
                }
            }
        }
    }
}

fn scan_source_tree(dir: &Path) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("tests") {
                continue;
            }
            scan_source_tree(&path);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            scan_source_file(&path);
        }
    }
}

fn strip_comments_and_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    let mut in_str = false;
    while let Some(ch) = chars.next() {
        if !in_str && ch == '/' && chars.peek() == Some(&'/') {
            break;
        }
        if ch == '"' {
            in_str = !in_str;
            out.push(' ');
            continue;
        }
        if in_str {
            if ch == '\\' {
                let _ = chars.next();
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn scan_source_file(path: &Path) {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut pending_cfg_test = false;
    let mut skip_brace_depth: usize = 0;

    for (idx, raw_line) in text.lines().enumerate() {
        let code = strip_comments_and_strings(raw_line);
        let trimmed = code.trim();
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();

        if skip_brace_depth > 0 {
            for ch in code.chars() {
                if ch == '{' {
                    skip_brace_depth += 1;
                } else if ch == '}' {
                    skip_brace_depth = skip_brace_depth.saturating_sub(1);
                }
            }
            continue;
        }

        if compact.starts_with("#[cfg(test)]") || compact.starts_with("#[cfg(all(test,") {
            pending_cfg_test = true;
            continue;
        }

        if pending_cfg_test {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let opens = code.chars().filter(|&c| c == '{').count();
            let closes = code.chars().filter(|&c| c == '}').count();
            if opens > 0 {
                pending_cfg_test = false;
                skip_brace_depth = opens.saturating_sub(closes);
                continue;
            }
            if trimmed.ends_with(';') {
                pending_cfg_test = false;
            }
            continue;
        }

        if let Some(ident) = find_banned_import_in_code(&code) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate import '{ident}' in {}:{}",
                path.display(),
                idx + 1
            );
        }
    }
}

fn find_banned_import_in_code(code: &str) -> Option<String> {
    let trimmed = code.trim();
    if let Some(rest) = trimmed.strip_prefix("extern crate ") {
        let ident: String = rest
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !ident.is_empty() && is_banned_ident(&ident) {
            return Some(ident);
        }
    }

    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &code[start..i];
            let followed_by_colons =
                i + 1 < bytes.len() && bytes[i] == b':' && bytes[i + 1] == b':';
            if followed_by_colons && is_banned_ident(ident) {
                let before = code[..start].trim_end();
                let preceded_by_path_sep = before.ends_with("::") || before.ends_with('.');
                let is_root_path = before.ends_with("use ::")
                    || before.ends_with("pub use ::")
                    || before.ends_with("pub(crate) use ::");
                if !preceded_by_path_sep || is_root_path {
                    return Some(ident.to_owned());
                }
            }
        } else {
            i += 1;
        }
    }
    None
}
