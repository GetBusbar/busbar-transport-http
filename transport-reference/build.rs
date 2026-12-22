// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Compile-time gate rejecting banned crypto/TLS crates in manifests, `Cargo.lock`, and `src/` outside `#[cfg(test)]` items.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

use std::cmp::Ordering;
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
        let version = env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION");
        check_lockfile_graph(&PackageKey::local(pkg_name, version), &graph);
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

// Patch keys identify a repository, independent of the selected Git ref.
// Keep the original locked source (including its precise hash) on PackageKey.
fn git_repository(source: &str) -> String {
    let url = source.strip_prefix("git+").unwrap_or(source);
    canonical_url(url, true)
}

// Serialize the URL path as UTF-8 bytes. Existing escapes are already part
// of the URL: decoding %2F would change the repository's path segments.
fn push_path_segment(path: &mut String, segment: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in segment.bytes() {
        match byte {
            0..=0x20 | b'"' | b'<' | b'>' | b'^' | b'`' | b'{' | b'}' | 0x7f..=0xff => {
                path.push('%');
                path.push(char::from(HEX[usize::from(byte >> 4)]));
                path.push(char::from(HEX[usize::from(byte & 15)]));
            }
            _ => path.push(char::from(byte)),
        }
    }
}

// Git repositories and registry indexes share URL parsing rules. Only Git
// drops selectors, rewrites GitHub URLs and strips the repository suffix.
fn canonical_url(url: &str, git: bool) -> String {
    let cleaned = url
        .trim_matches(|c: char| c <= ' ')
        .replace(['\t', '\r', '\n'], "");
    let (url, suffix) = cleaned.split_at(cleaned.find(['?', '#']).unwrap_or(cleaned.len()));
    let Some((scheme, rest)) = url.split_once("://") else {
        return if git { url.to_owned() } else { cleaned };
    };
    let scheme = scheme.to_ascii_lowercase();
    let special = matches!(
        scheme.as_str(),
        "http" | "https" | "ws" | "wss" | "ftp" | "file"
    );
    let slashes;
    let rest = if special && rest.contains('\\') {
        slashes = rest.replace('\\', "/");
        slashes.as_str()
    } else {
        rest
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (user, host_port) = authority.split_at(authority.rfind('@').map_or(0, |i| i + 1));
    let (host, port) = host_port
        .rsplit_once(':')
        .and_then(|(host, port)| port.parse::<u16>().ok().map(|port| (host, Some(port))))
        .unwrap_or((host_port, None));
    // Non-special schemes (including ssh and git) have case-sensitive hosts.
    let host = if special {
        host.to_ascii_lowercase()
    } else {
        host.to_owned()
    };
    let github = git && host == "github.com" && !scheme.contains('+');
    let port = match (scheme.as_str(), port) {
        ("http" | "ws", Some(80))
        | ("https" | "wss", Some(443))
        | ("ftp", Some(21))
        | (_, None) => String::new(),
        (_, Some(443)) if github => String::new(),
        (_, Some(port)) => format!(":{port}"),
    };
    let scheme = if github { "https" } else { scheme.as_str() };
    // URL parsing removes whole dot segments (including encoded dots) before
    // Cargo strips the repository suffix. Empty interior segments are significant.
    let mut normalized = String::with_capacity(path.len());
    for segment in path.split('/').skip(1) {
        if segment == "." || segment.eq_ignore_ascii_case("%2e") {
            continue;
        }
        if segment == ".."
            || segment.eq_ignore_ascii_case(".%2e")
            || segment.eq_ignore_ascii_case("%2e.")
            || segment.eq_ignore_ascii_case("%2e%2e")
        {
            normalized.truncate(normalized.rfind('/').unwrap_or(0));
        } else {
            normalized.push('/');
            push_path_segment(&mut normalized, segment);
        }
    }
    if github {
        normalized.make_ascii_lowercase();
    }
    let path = normalized.trim_end_matches('/');
    let (path, suffix) = if git {
        (path.strip_suffix(".git").unwrap_or(path), "")
    } else {
        (path, suffix)
    };
    format!("{scheme}://{user}{host}{port}{path}{suffix}")
}

// Cargo.lock encodes selectors as URL query pairs, while the manifest
// contains the literal ref. Neither the ref kind nor its value is case-folded.
fn locked_git_ref(source: &str) -> Option<(String, String)> {
    let url = source.split('#').next()?;
    let (_, query) = url.split_once('?')?;
    query.split('&').find_map(|pair| {
        let (kind, value) = pair.split_once('=')?;
        let kind = match kind {
            "branch" | "ref" => "branch",
            "tag" | "rev" => kind,
            _ => return None,
        };
        let mut bytes = value.bytes();
        let mut decoded = Vec::with_capacity(value.len());
        while let Some(byte) = bytes.next() {
            decoded.push(match byte {
                b'+' => b' ',
                b'%' => {
                    let high = char::from(bytes.next()?).to_digit(16)?;
                    let low = char::from(bytes.next()?).to_digit(16)?;
                    (high * 16 + low) as u8
                }
                _ => byte,
            });
        }
        Some((kind.to_owned(), String::from_utf8(decoded).ok()?))
    })
}

#[derive(Clone, Default, Eq, PartialEq)]
enum SourceKind {
    Path {
        dir: PathBuf,
        version: Option<String>,
    },
    Git(String),
    #[default]
    Registry,
}

type Patches = BTreeMap<(String, String), Dependency>;

const CRATES_IO_INDEX: &str = "https://github.com/rust-lang/crates.io-index";

fn registry_index(source: &str) -> String {
    let index = source.strip_prefix("registry+").unwrap_or(source);
    let Some(sparse) = index.strip_prefix("sparse+") else {
        return canonical_url(index, false);
    };
    match canonical_url(sparse, false).as_str() {
        "https://index.crates.io" => CRATES_IO_INDEX.to_owned(),
        other => format!("sparse+{other}"),
    }
}

fn cargo_patches(text: &str) -> Patches {
    let mut patches = Patches::new();
    visit_manifest(text, |path, value| {
        if let [table, source, alias, properties @ ..] = path {
            if table == "patch" {
                let patch = patches.entry((source.clone(), alias.clone())).or_default();
                patch.package.get_or_insert_with(|| alias.clone());
                match properties {
                    [] if value.starts_with(['\'', '"']) => patch.property("version", value),
                    [property] => patch.property(property, value),
                    _ => {}
                }
            }
        }
    });
    patches
}

fn workspace_config(root: &Path, patches: &mut Patches) -> BTreeMap<String, String> {
    let mut indexes = BTreeMap::new();
    // Cargo prefers the extensionless config when both files exist.
    for file in [".cargo/config", ".cargo/config.toml"] {
        let path = root.join(file);
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        println!("cargo:rerun-if-changed={}", path.display());
        // A configured patch replaces the entire manifest entry with the
        // same upstream and alias. Its paths are relative to the workspace.
        patches.extend(cargo_patches(&text));
        visit_manifest(&text, |path, value| {
            if let [table, name, key] = path {
                if table == "registries" && key == "index" {
                    indexes.insert(name.clone(), unquote(value));
                }
            }
        });
        break;
    }
    indexes
}

#[derive(Default)]
struct Dependency {
    package: Option<String>,
    inherited: bool,
    version: Option<String>,
    source: SourceKind,
    git_ref: Option<(String, String)>,
    registry: Option<String>,
    index: Option<String>,
    dev: bool,
}

impl Dependency {
    fn matches_registry(&self, source: &str) -> bool {
        let index = registry_index(source);
        match self.registry.as_deref() {
            None | Some("crates-io") => index == CRATES_IO_INDEX,
            // A registry configured outside this workspace may have an unknown
            // index. Keep possible private matches without absorbing crates.io.
            Some(_) => self
                .index
                .as_deref()
                .map_or(index != CRATES_IO_INDEX, |url| registry_index(url) == index),
        }
    }

    fn matches_locked(&self, edge: &PackageKey) -> bool {
        match (&self.source, edge.source.as_deref()) {
            (SourceKind::Path { version, .. }, None) => {
                version.as_ref().is_none_or(|v| v == &edge.version)
            }
            (SourceKind::Git(repo), Some(id)) if id.starts_with("git+") => {
                *repo == git_repository(id) && self.git_ref == locked_git_ref(id)
            }
            (SourceKind::Registry, Some(id)) if edge.is_registry() => self.matches_registry(id),
            _ => false,
        }
    }

    fn matches_package(&self, edge: &PackageKey) -> bool {
        self.package.as_deref() == Some(edge.name.as_str())
            && permits_version(self.version.as_deref(), &edge.version)
    }

    // Resolve information omitted from Cargo.lock relative to the manifest
    // that declared the source, including inherited dependencies and patches.
    fn resolve_source(
        &mut self,
        base: &Path,
        members: &BTreeSet<PathBuf>,
        workspace_version: Option<&str>,
        registries: &BTreeMap<String, String>,
    ) {
        if let Some(name) = &self.registry {
            let key = name.to_ascii_uppercase().replace('-', "_");
            let var = format!("CARGO_REGISTRIES_{key}_INDEX");
            println!("cargo:rerun-if-env-changed={var}");
            self.index = env::var(var).ok().or_else(|| registries.get(name).cloned());
        }
        let SourceKind::Path { dir, version } = &mut self.source else {
            return;
        };
        let dir = base.join(dir);
        let path = dir.join("Cargo.toml");
        println!("cargo:rerun-if-changed={}", path.display());
        let Ok(text) = fs::read_to_string(path) else {
            return;
        };
        // A sibling reached via ../ can inherit this workspace's version.
        // For other workspaces an unknown version cannot disprove an edge.
        let inherited = workspace_version
            .filter(|_| dir.canonicalize().is_ok_and(|path| members.contains(&path)));
        *version = local_package(&text, inherited)
            .filter(|key| self.package.as_ref() == Some(&key.name))
            .map(|key| key.version);
    }

    fn patched_by(&self, upstream: &str) -> bool {
        match &self.source {
            SourceKind::Path { .. } => false,
            SourceKind::Git(repo) => *repo == git_repository(upstream),
            SourceKind::Registry => {
                upstream == self.registry.as_deref().unwrap_or("crates-io")
                    || (upstream.contains("://") && self.matches_registry(upstream))
            }
        }
    }

    fn resolves_to(&self, edge: &PackageKey, patches: &Patches) -> bool {
        self.matches_package(edge)
            && (self.matches_locked(edge)
                || patches.iter().any(|((upstream, _), patch)| {
                    patch.matches_package(edge)
                        && self.patched_by(upstream)
                        && patch.matches_locked(edge)
                }))
    }

    // Resolve against the member's locked edges; fall back to any matching package
    // when an unseen Cargo override (e.g. --config) may have redirected the source.
    fn locked_edges<'a>(
        &self,
        edges: &'a BTreeSet<PackageKey>,
        patches: &Patches,
    ) -> Vec<&'a PackageKey> {
        let resolved: Vec<_> = edges
            .iter()
            .filter(|edge| self.resolves_to(edge, patches))
            .collect();
        if !resolved.is_empty() || matches!(self.source, SourceKind::Path { .. }) {
            return resolved;
        }
        let possible: Vec<_> = edges
            .iter()
            .filter(|edge| self.matches_package(edge))
            .collect();
        // An ambiguous dev declaration alone cannot justify removing edges.
        if self.dev && possible.len() > 1 {
            return Vec::new();
        }
        possible
    }

    fn property(&mut self, key: &str, value: &str) {
        match key {
            "package" => self.package = Some(unquote(value)),
            "version" => self.version = Some(unquote(value)),
            "path" => {
                self.source = SourceKind::Path {
                    dir: unquote(value).into(),
                    version: None,
                }
            }
            "git" => self.source = SourceKind::Git(git_repository(&unquote(value))),
            "branch" | "tag" | "rev" => self.git_ref = Some((key.to_owned(), unquote(value))),
            "registry" => self.registry = Some(unquote(value)),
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

// Visit the table itself too: a dependency may have only a version or features.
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
    let manifest = manifest.strip_prefix('\u{feff}').unwrap_or(manifest);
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
fn declarations(manifest: &str, workspace: bool) -> Vec<(String, Dependency)> {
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
        let dev = match kind.as_str() {
            "dependencies" | "build-dependencies" | "build_dependencies" => false,
            "dev-dependencies" | "dev_dependencies" if !workspace => true,
            _ => return,
        };
        let dep = deps
            .entry(path[..path.len() - properties.len()].to_vec())
            .or_default();
        dep.dev = dev;
        match properties {
            [] if value.starts_with(['\'', '"']) => dep.property("version", value),
            [property] => dep.property(property, value),
            _ => {}
        }
    });
    deps.into_iter()
        .map(|(mut path, dep)| (path.pop().expect("dependency name"), dep))
        .collect()
}

fn workspace_dependencies(workspace: &str) -> BTreeMap<String, Dependency> {
    declarations(workspace, true).into_iter().collect()
}

fn resolved_declarations(
    manifest: &str,
    workspace: &BTreeMap<String, Dependency>,
) -> Vec<Dependency> {
    declarations(manifest, false)
        .into_iter()
        .map(|(name, mut dep)| {
            if dep.inherited {
                if let Some(shared) = workspace.get(&name) {
                    dep.package.clone_from(&shared.package);
                    dep.version.clone_from(&shared.version);
                    dep.source.clone_from(&shared.source);
                    dep.git_ref.clone_from(&shared.git_ref);
                    dep.registry.clone_from(&shared.registry);
                }
            }
            dep.package.get_or_insert(name);
            dep
        })
        .collect()
}

fn resolved_deps(
    manifest: &str,
    include_dev: bool,
    workspace: &BTreeMap<String, Dependency>,
) -> BTreeSet<String> {
    resolved_declarations(manifest, workspace)
        .into_iter()
        .filter(|dep| include_dev || !dep.dev)
        .filter_map(|dep| dep.package)
        .collect()
}

fn parse_manifest_deps(manifest: &str, include_dev: bool) -> BTreeSet<String> {
    let workspace = workspace_dependencies(include_str!("../Cargo.toml"));
    resolved_deps(manifest, include_dev, &workspace)
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct PackageKey {
    name: String,
    version: String,
    source: Option<String>,
}

impl PackageKey {
    fn is_registry(&self) -> bool {
        self.source
            .as_ref()
            .is_some_and(|id| !id.starts_with("git+"))
    }

    fn local(name: String, version: String) -> Self {
        Self {
            name,
            version,
            source: None,
        }
    }
}

type DependencyGraph = BTreeMap<PackageKey, BTreeSet<PackageKey>>;

/// Cargo omits the version for unique names and the source for unique
/// name/version pairs. Resolve against all records, including leaf packages.
fn resolve_locked<'a>(item: &str, index: &BTreeMap<&str, Vec<&'a PackageKey>>) -> &'a PackageKey {
    let mut parts = item.split_whitespace();
    let name = parts.next().expect("locked dependency name");
    let version = parts.next();
    let source = parts.next().map(|s| s.trim_matches(['(', ')']));
    let candidates: Vec<_> = index[name]
        .iter()
        .copied()
        .filter(|key| version.is_none_or(|v| v == key.version))
        .collect();
    if source.is_none() && candidates.len() == 1 {
        return candidates[0];
    }
    // Path packages have no suffix. Cargo may omit a git source's precise hash.
    candidates
        .into_iter()
        .find(|key| match (key.source.as_deref(), source) {
            (None, None) => true,
            (Some(id), Some(s)) => id == s || id.split_once('#').is_some_and(|(base, _)| base == s),
            _ => false,
        })
        .unwrap_or_else(|| panic!("unresolved lockfile dependency: {item}"))
}

fn parse_lockfile_adj(lock_text: &str) -> DependencyGraph {
    let mut records = Vec::new();
    let lines: Vec<_> = lock_text.lines().map(str::trim).collect();
    // Every table starts a new record, including trailing unused patches.
    for table in lines.chunk_by(|_, next| !next.starts_with('[')) {
        let ["[[package]]", package @ ..] = table else {
            continue;
        };
        let field = |key: &str| {
            package
                .iter()
                .filter_map(|line| line.split_once('='))
                .find_map(|(k, v)| (k.trim() == key).then(|| unquote(v)))
        };
        let key = PackageKey {
            name: field("name").expect("locked package name"),
            version: field("version").expect("locked package version"),
            source: field("source"),
        };
        let mut deps = Vec::new();
        if let Some(start) = package
            .iter()
            .position(|line| line.starts_with("dependencies = ["))
        {
            for line in &package[start..] {
                deps.extend(line.split('"').skip(1).step_by(2));
                if line.ends_with(']') {
                    break;
                }
            }
        }
        records.push((key, deps));
    }

    let mut index = BTreeMap::<&str, Vec<&PackageKey>>::new();
    for (key, _) in &records {
        index.entry(&key.name).or_default().push(key);
    }
    records
        .iter()
        .map(|(key, deps)| {
            let edges = deps
                .iter()
                .map(|item| resolve_locked(item, &index).clone())
                .collect();
            (key.clone(), edges)
        })
        .collect()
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

fn local_package(manifest: &str, workspace_version: Option<&str>) -> Option<PackageKey> {
    let mut name = None;
    let mut version = Some("0.0.0".to_owned());
    visit_manifest(manifest, |path, value| {
        if path == ["package", "name"] {
            name = Some(unquote(value));
        } else if path == ["package", "version"] && value.starts_with(['\'', '"']) {
            version = Some(unquote(value));
        } else if path == ["package", "version", "workspace"] && value == "true" {
            version = workspace_version.map(str::to_owned);
        }
    });
    Some(PackageKey::local(name?, version?))
}

fn member_key(manifest: &str, workspace_version: Option<&str>) -> PackageKey {
    local_package(manifest, workspace_version).expect("member package name and version")
}

fn version_parts(version: &str) -> (&str, &str) {
    let version = version.split_once('+').map_or(version, |(v, _)| v);
    version.split_once('-').unwrap_or((version, ""))
}

fn compare_prereleases(left: &str, right: &str) -> Ordering {
    // A release follows every prerelease of the same version.
    if left.is_empty() || right.is_empty() {
        return left.is_empty().cmp(&right.is_empty());
    }
    // Numeric identifiers come first. They have no leading zeros, so
    // comparing digit counts before bytes works even beyond u64.
    fn identifier(s: &str) -> (bool, usize, &str) {
        if s.bytes().all(|b| b.is_ascii_digit()) {
            (false, s.len(), s)
        } else {
            (true, 0, s)
        }
    }
    left.split('.')
        .map(identifier)
        .cmp(right.split('.').map(identifier))
}

/// All comparators must match. A prerelease also needs an explicit
/// prerelease comparator on the same major, minor and patch.
fn permits_version(requirement: Option<&str>, version: &str) -> bool {
    let Some(requirement) = requirement else {
        return true;
    };
    let numbers = |s: &str| {
        s.split('.')
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()
    };
    let (core, pre) = version_parts(version);
    let Ok(locked) = numbers(core) else {
        return true;
    };
    let mut eligible = pre.is_empty();
    let matches = requirement.split(',').all(|constraint| {
        let constraint = constraint.trim();
        let value = constraint.trim_start_matches(['=', '>', '<', '^', '~']);
        let op = &constraint[..constraint.len() - value.len()];
        let (core, required_pre) = version_parts(value.trim());
        // Only numeric components can be wildcards. A prerelease may end in ".x".
        let mut prefix = core;
        while let Some((rest, "*" | "x" | "X")) = prefix.rsplit_once('.') {
            prefix = rest;
        }
        let Ok(required) = numbers(prefix) else {
            return true;
        };
        let Some(actual) = locked.get(..required.len()) else {
            return true;
        };
        let required = required.as_slice();
        let numeric = actual.cmp(required);
        let order = if required.len() == 3 && numeric.is_eq() {
            eligible |= !required_pre.is_empty();
            compare_prereleases(pre, required_pre)
        } else {
            numeric
        };
        let exact = numeric.is_eq() && pre == required_pre;
        match op {
            "=" => exact,
            ">" => order.is_gt(),
            ">=" => order.is_gt() || exact,
            "<" => order.is_lt(),
            "<=" => order.is_lt() || exact,
            "" if prefix != core => exact,
            "~" => {
                let fixed = required.len().min(2);
                order.is_ge()
                    && actual[..fixed] == required[..fixed]
                    && (required.len() == 3 || pre.is_empty())
            }
            "" | "^" => {
                let fixed = required
                    .iter()
                    .position(|&n| n != 0)
                    .map_or(required.len(), |i| i + 1);
                order.is_ge() && actual[..fixed] == required[..fixed]
            }
            _ => true,
        }
    });
    matches && eligible
}

// Cargo.lock merges dependency kinds; subtract edges declared exclusively as dev-dependencies.
fn workspace_graph(root: &Path, lock: &str, include_dev: bool) -> DependencyGraph {
    let mut graph = parse_lockfile_adj(lock);
    if include_dev {
        return graph;
    }
    let manifest = root.join("Cargo.toml");
    println!("cargo:rerun-if-changed={}", manifest.display());
    let workspace = fs::read_to_string(&manifest)
        .unwrap_or_else(|e| panic!("read {}: {e}", manifest.display()));
    let mut workspace_version = None;
    visit_manifest(&workspace, |path, value| {
        if path == ["workspace", "package", "version"] {
            workspace_version = Some(unquote(value));
        }
    });
    let mut patches = cargo_patches(&workspace);
    let members = workspace_members(&workspace);
    let member_dirs = members
        .iter()
        .filter_map(|member| root.join(member).canonicalize().ok())
        .collect();
    let registries = workspace_config(root, &mut patches);
    let resolve = |dep: &mut Dependency, base: &Path| {
        dep.resolve_source(
            base,
            &member_dirs,
            workspace_version.as_deref(),
            &registries,
        );
    };
    for patch in patches.values_mut() {
        resolve(patch, root);
    }
    let shared = workspace_dependencies(&workspace);
    for member in members {
        let dir = root.join(member);
        let path = dir.join("Cargo.toml");
        println!("cargo:rerun-if-changed={}", path.display());
        let text =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let key = member_key(&text, workspace_version.as_deref());
        // A source-less lock record may also be an external path dependency.
        // Only the member's exact local key owns these declarations.
        let Some(edges) = graph.get_mut(&key) else {
            continue;
        };
        let mut production = BTreeSet::<&PackageKey>::new();
        let mut dev = BTreeSet::<&PackageKey>::new();
        for mut dep in resolved_declarations(&text, &shared) {
            let base = if dep.inherited { root } else { &dir };
            resolve(&mut dep, base);
            let claimed = if dep.dev { &mut dev } else { &mut production };
            claimed.extend(dep.locked_edges(edges, &patches));
        }
        *edges = edges
            .iter()
            .filter(|edge| production.contains(*edge) || !dev.contains(*edge))
            .cloned()
            .collect();
    }
    graph
}

#[cfg(test)]
#[allow(clippy::duplicate_mod)]
#[path = "../transport-http/tests/support/dependency_cases.rs"]
mod dependency_cases;

fn check_lockfile_graph(root: &PackageKey, adj: &DependencyGraph) {
    assert!(
        adj.contains_key(root),
        "missing root package in Cargo.lock: {root:?}"
    );
    let mut visited = BTreeSet::from([root]);
    let mut parent = BTreeMap::<&PackageKey, &PackageKey>::new();
    let mut queue = VecDeque::from([root]);

    while let Some(cur) = queue.pop_front() {
        if is_banned(&cur.name) {
            let mut chain = vec![cur.name.as_str()];
            let mut node = cur;
            while let Some(&prev) = parent.get(node) {
                chain.push(prev.name.as_str());
                node = prev;
            }
            chain.reverse();
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{}' reachable via {}",
                cur.name,
                chain.join(" -> ")
            );
        }
        for next in &adj[cur] {
            if visited.insert(next) {
                parent.insert(next, cur);
                queue.push_back(next);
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
            scan_source_tree(&path);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            scan_source_file(&path);
        }
    }
}

fn scan_source_file(path: &Path) {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let code = without_test_items(&code_only(&text));
    if let Some((at, ident)) = find_banned_import_in_code(&code) {
        panic!(
            "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate import '{ident}' in {}:{}",
            path.display(),
            code[..at].matches('\n').count() + 1
        );
    }
}

fn is_ident(c: char) -> bool {
    c == '_' || c.is_ascii_alphanumeric() || !c.is_ascii()
}

// Blanked text keeps its line breaks, so an offset still gives the source line.
fn blank(c: char) -> char {
    if c == '\n' {
        c
    } else {
        ' '
    }
}

/// Blank the comments and the string and character literals of a whole file.
fn code_only(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < chars.len() {
        let end = literal_end(&chars, at);
        if end == at {
            out.push(chars[at]);
            at += 1;
        } else {
            out.extend(chars[at..end].iter().copied().map(blank));
            at = end;
        }
    }
    out
}

// The end of the comment or literal that starts at `at`, or `at` when code does. An unterminated
// one runs to the end of the file.
fn literal_end(chars: &[char], at: usize) -> usize {
    let rest = &chars[at..];
    let len = match rest {
        ['/', '/', ..] => rest.iter().position(|&c| c == '\n'),
        ['/', '*', ..] => block_comment_len(rest),
        ['"', ..] | ['\'', '\\', ..] => quoted_len(rest),
        // Any other quote starts a lifetime or a loop label.
        ['\'', _, '\'', ..] => Some(3),
        _ if at == 0 || !is_ident(chars[at - 1]) => raw_string_len(rest),
        _ => Some(0),
    };
    at + len.unwrap_or(rest.len())
}

fn block_comment_len(rest: &[char]) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = 0;
    loop {
        match rest.get(i..)? {
            [] => return None,
            ['/', '*', ..] => {
                depth += 1;
                i += 2;
            }
            ['*', '/', ..] => {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => i += 1,
        }
    }
}

fn quoted_len(rest: &[char]) -> Option<usize> {
    let quote = *rest.first()?;
    let mut i = 1;
    loop {
        match *rest.get(i)? {
            '\\' => i += 2,
            c if c == quote => return Some(i + 1),
            _ => i += 1,
        }
    }
}

// Without a quote after the hashes, `r#name` is a raw identifier and therefore code.
fn raw_string_len(rest: &[char]) -> Option<usize> {
    let prefix = match rest {
        ['r', ..] => 1,
        ['b' | 'c', 'r', ..] => 2,
        _ => return Some(0),
    };
    let hashes_at = |i: usize| rest[i..].iter().take_while(|&&c| c == '#').count();
    let hashes = hashes_at(prefix);
    let open = prefix + hashes;
    if rest.get(open) != Some(&'"') {
        return Some(0);
    }
    (open + 1..rest.len())
        .find(|&i| rest[i] == '"' && hashes_at(i + 1) >= hashes)
        .map(|i| i + 1 + hashes)
}

/// Blank each item behind a test-only attribute, and nothing after that item.
fn without_test_items(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut rest = code;
    while let Some(at) = rest.find('#') {
        let (before, from) = rest.split_at(at);
        out.push_str(before);
        let test_only = attribute_len(from).filter(|&len| is_test_only(&from[..len]));
        if let Some(len) = test_only {
            let (item, after) = from.split_at(len + item_len(&from[len..]));
            out.extend(item.chars().map(blank));
            rest = after;
        } else {
            out.push('#');
            rest = &from[1..];
        }
    }
    out.push_str(rest);
    out
}

fn is_test_only(attribute: &str) -> bool {
    let compact: String = attribute.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "#[cfg(test)]" || compact.starts_with("#[cfg(all(test,")
}

// The length of the outer attribute at the start of `code`, if there is one.
fn attribute_len(code: &str) -> Option<usize> {
    let body = code.strip_prefix('#')?.trim_start();
    if !body.starts_with('[') {
        return None;
    }
    let start = code.len() - body.len();
    let mut depth = 0usize;
    for (i, c) in body.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(start + i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

// The length of the item, field or statement at the start of `code`, with its other attributes.
// A comma ends it even between generic parameters: the scan may then read part of a test item,
// but it never skips code that ships.
fn item_len(code: &str) -> usize {
    let mut at = code.len() - code.trim_start().len();
    while let Some(len) = attribute_len(&code[at..]) {
        at += len;
        at += code[at..].len() - code[at..].trim_start().len();
    }
    let mut depth = 0usize;
    for (i, c) in code[at..].char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => return at + i,
            ')' | ']' | '}' => {
                depth -= 1;
                if c == '}' && depth == 0 {
                    return at + i + 1;
                }
            }
            ';' | ',' if depth == 0 => return at + i + 1,
            _ => {}
        }
    }
    code.len()
}

/// Find a banned crate named by a `use`, an `extern crate` or a path, with its byte offset.
/// `code` holds no comments or literals.
fn find_banned_import_in_code(code: &str) -> Option<(usize, &str)> {
    // Inside a `use`: for it and each open brace, whether the names there are crates.
    let mut groups: Vec<bool> = Vec::new();
    let mut root = false;
    let mut at = 0;
    while let Some(c) = code[at..].chars().next() {
        if !is_ident(c) {
            match c {
                '{' if !groups.is_empty() => groups.push(root),
                '}' if groups.len() > 1 => {
                    groups.pop();
                }
                ',' => root = groups.last() == Some(&true),
                ';' => groups.clear(),
                _ => {}
            }
            at += c.len_utf8();
            continue;
        }
        let rest = &code[at..];
        if rest.starts_with("r#") {
            at += 2;
            continue;
        }
        let end = rest.find(|c: char| !is_ident(c)).unwrap_or(rest.len());
        let (word, after) = rest.split_at(end);
        let after = after.trim_start();
        if word == "use" && !after.starts_with('<') {
            groups = vec![true];
            root = true;
        } else {
            if is_banned_ident(word) {
                let before = &code[..at];
                let before = before.strip_suffix("r#").unwrap_or(before);
                let named = if groups.is_empty() {
                    after_extern_crate(before) || (after.starts_with("::") && starts_path(before))
                } else {
                    root
                };
                if named {
                    return Some((at, word));
                }
            }
            root = false;
        }
        at += end;
    }
    None
}

fn after_extern_crate(before: &str) -> bool {
    before
        .trim_end()
        .strip_suffix("crate")
        .is_some_and(|before| before.trim_end().ends_with("extern"))
}

// Whether a name after `before` is the first segment of its path. A `::` continues a path only
// when it touches a real path segment before it; a non-path keyword or `->`/`=>` before `::`
// starts a leading path even without whitespace.
fn starts_path(before: &str) -> bool {
    let before = before.trim_end();
    match before.strip_suffix("::") {
        Some(outer) => {
            if outer.ends_with("->") || outer.ends_with("=>") {
                return true;
            }
            if outer.ends_with('>') {
                return false;
            }
            let word_start = outer.rfind(|c: char| !is_ident(c)).map_or(0, |i| i + 1);
            let word = &outer[word_start..];
            if word.is_empty() {
                return true;
            }
            matches!(
                word,
                "return"
                    | "in"
                    | "as"
                    | "mut"
                    | "dyn"
                    | "else"
                    | "match"
                    | "if"
                    | "while"
                    | "break"
                    | "move"
                    | "ref"
                    | "where"
                    | "impl"
                    | "box"
                    | "yield"
                    | "for"
                    | "let"
                    | "const"
                    | "static"
                    | "unsafe"
                    | "pub"
                    | "fn"
                    | "type"
                    | "struct"
                    | "enum"
                    | "trait"
                    | "mod"
                    | "extern"
                    | "async"
                    | "await"
                    | "loop"
                    | "continue"
            )
        }
        // `x.name::<T>()` is a method call, but `0..name::N` is a range.
        None => !before.ends_with('.') || before.ends_with(".."),
    }
}
