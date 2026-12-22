// SPDX-License-Identifier: Apache-2.0

use super::*;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch_workspace() -> Scratch {
    let dir = env::temp_dir().join(format!(
        "http-workspace-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    fs::create_dir(&dir).unwrap();
    Scratch(dir)
}

fn check_app(root: &Path, lock: &str, include_dev: bool) {
    let graph = workspace_graph(root, lock, include_dev);
    check_lockfile_graph(&PackageKey::local("app".into(), "1.0.0".into()), &graph);
}

fn assert_banned(root: &Path, lock: &str, include_dev: bool, chain: &str) {
    let error = std::panic::catch_unwind(|| check_app(root, lock, include_dev)).unwrap_err();
    let message = error.downcast_ref::<String>().unwrap();
    assert!(message.contains(chain), "{message}");
}

#[test]
fn external_path_package_keeps_its_production_edges() {
    let root = scratch_workspace();
    fs::write(
        root.0.join("Cargo.toml"),
        "[workspace]\nmembers = ['app', 'local']\n[workspace.package]\nversion = '1.0.0'",
    )
    .unwrap();
    for (dir, manifest) in [
        (
            "app",
            "[package]\nname = 'app'\nversion = '1.0.0'\n[dependencies]\nhelper = { path = '../../external' }",
        ),
        (
            "local",
            "[package]\nname = 'helper'\nversion.workspace = true\n[dev-dependencies]\nurl = '2'",
        ),
    ] {
        fs::create_dir(root.0.join(dir)).unwrap();
        fs::write(root.0.join(dir).join("Cargo.toml"), manifest).unwrap();
    }
    let lock = r#"
        [[package]]
        name = "app"
        version = "1.0.0"
        dependencies = ["helper 2.0.0"]
        [[package]]
        name = "helper"
        version = "1.0.0"
        dependencies = ["url"]
        [[package]]
        name = "helper"
        version = "2.0.0"
        dependencies = ["url"]
        [[package]]
        name = "url"
        version = "2.5.0"
        dependencies = ["ring"]
        [[package]]
        name = "ring"
        version = "0.17.0"
    "#;
    let local = lock.replace("helper 2.0.0", "helper 1.0.0");
    check_app(&root.0, &local, false);
    assert_banned(&root.0, lock, false, "app -> helper -> url -> ring");
}

#[test]
fn dev_alias_does_not_add_an_older_helpers_dependencies_to_production() {
    let root = scratch_workspace();
    fs::write(
        root.0.join("Cargo.toml"),
        "[workspace]\nmembers = ['app']\n[workspace.dependencies]\nhelper = '2'",
    )
    .unwrap();
    fs::create_dir(root.0.join("app")).unwrap();
    fs::write(
        root.0.join("app/Cargo.toml"),
        r#"
            [package]
            name = "app"
            version = "1.0.0"
            [dependencies]
            helper.workspace = true
            [dev-dependencies]
            old = { package = "helper", version = "1" }
        "#,
    )
    .unwrap();
    let lock = r#"
        [[package]]
        name = "app"
        version = "1.0.0"
        dependencies = ["helper 1.0.0", "helper 2.0.0"]
        [[package]]
        name = "helper"
        version = "1.0.0"
        dependencies = ["ring"]
        [[package]]
        name = "helper"
        version = "2.0.0"
        [[package]]
        name = "ring"
        version = "0.17.0"
    "#;
    check_app(&root.0, lock, false);
    assert_banned(&root.0, lock, true, "app -> helper -> ring");
    let manifest = root.0.join("app/Cargo.toml");
    let reversed = fs::read_to_string(&manifest)
        .unwrap()
        .replace("helper.workspace = true", "helper = '1'")
        .replace("version = \"1\"", "version = \"2\"");
    fs::write(manifest, reversed).unwrap();
    assert_banned(&root.0, lock, false, "app -> helper -> ring");
}

#[test]
fn shared_package_requirements_preserve_compatible_production_versions() {
    for (req, yes, no) in [
        ("2", "2.4.1", "1.9.9"),
        ("^0.2", "0.2.7", "0.3.0"),
        ("=1.2.3", "1.2.3+build", "1.2.4"),
        ("=2.0.0-rc.1", "2.0.0-rc.1", "1.0.0"),
        (">=1, <2", "1.9.0+build-1", "2.0.0-rc.1"),
        ("*", "1.2.3", "1.2.3-beta"),
        (">=1.2.3-alpha, <2", "1.2.3-beta", "1.2.4-beta"),
        (">=2.0.0-rc.2, <2.0.0", "2.0.0-rc.10", "2.0.0-rc.1"),
        ("=2.0.0-rc.1", "2.0.0-rc.1+build", "2.0.0"),
        ("=1.2.3-rc.x", "1.2.3-rc.x", "1.2.3-rc"),
        ("=1.2.3-rc.X", "1.2.3-rc.X+build", "1.2.3-rc.x"),
        ("~1.2", "1.2.4", "1.3.0"),
        ("1.*", "1.3.0", "2.0.0"),
        (">=1.5, <2", "1.6.0", "2.0.0"),
    ] {
        assert!(permits_version(Some(req), yes), "{req} should permit {yes}");
        assert!(!permits_version(Some(req), no), "{req} should exclude {no}");
    }
    assert!(permits_version(None, "2.0.0"));
    assert!(permits_version(None, "2.0.0-rc.1"));
}

#[test]
fn wildcard_components_preserve_the_entire_numeric_prefix() {
    for req in ["1.*.*", "1.x.X", "1.X.*"] {
        assert!(permits_version(Some(req), "1.9.9"), "{req}");
        assert!(!permits_version(Some(req), "2.0.0"), "{req}");
        assert!(!permits_version(Some(req), "1.2.3-rc.x"), "{req}");
    }
    assert!(permits_version(Some("1.2.X"), "1.2.9"));
    assert!(!permits_version(Some("1.2.X"), "1.3.0"));
}

#[test]
fn prerelease_dev_alias_stays_out_of_a_stable_production_range() {
    let root = scratch_workspace();
    fs::write(root.0.join("Cargo.toml"), "[workspace]\nmembers = ['app']").unwrap();
    fs::create_dir(root.0.join("app")).unwrap();
    fs::write(
        root.0.join("app/Cargo.toml"),
        r#"
            [package]
            name = "app"
            version = "1.0.0"
            [dependencies]
            helper = ">=1, <2"
            [dev-dependencies]
            preview = { package = "helper", version = "=2.0.0-rc.1" }
        "#,
    )
    .unwrap();
    let lock = r#"
        [[package]]
        name = "app"
        version = "1.0.0"
        dependencies = ["helper 1.9.0", "helper 2.0.0-rc.1"]
        [[package]]
        name = "helper"
        version = "1.9.0"
        source = "registry+https://github.com/rust-lang/crates.io-index"
        [[package]]
        name = "helper"
        version = "2.0.0-rc.1"
        source = "registry+https://github.com/rust-lang/crates.io-index"
        dependencies = ["ring"]
        [[package]]
        name = "ring"
        version = "0.17.0"
    "#;
    check_app(&root.0, lock, false);
    assert_banned(&root.0, lock, true, "app -> helper -> ring");
}

#[test]
fn git_patch_keeps_the_production_edge_alongside_a_git_dev_alias() {
    let root = scratch_workspace();
    fs::write(
        root.0.join("Cargo.toml"),
        r#"
            [workspace]
            members = ["app"]
            [patch.crates-io]
            helper = { git = "https://example.org/production.git", branch = "stable" }
        "#,
    )
    .unwrap();
    fs::create_dir(root.0.join("app")).unwrap();
    fs::write(
        root.0.join("app/Cargo.toml"),
        r#"
            [package]
            name = "app"
            version = "1.0.0"
            [dependencies]
            helper = "1"
            [dev-dependencies]
            other = { package = "helper", git = "https://example.org/dev.git" }
        "#,
    )
    .unwrap();
    let lock = r#"
        [[package]]
        name = "app"
        version = "1.0.0"
        dependencies = [
            "helper 1.0.0 (git+https://example.org/production?branch=stable)",
            "helper 1.0.0 (git+https://example.org/dev)",
        ]
        [[package]]
        name = "helper"
        version = "1.0.0"
        source = "git+https://example.org/production?branch=stable#abc"
        dependencies = ["ring"]
        [[package]]
        name = "helper"
        version = "1.0.0"
        source = "git+https://example.org/dev#def"
        [[package]]
        name = "ring"
        version = "0.17.0"
    "#;
    assert_banned(&root.0, lock, false, "app -> helper -> ring");
    let dev_only = lock
        .replace("dependencies = [\"ring\"]", "")
        .replace("dev#def\"", "dev#def\"\ndependencies = [\"ring\"]");
    check_app(&root.0, &dev_only, false);
    assert_banned(&root.0, &dev_only, true, "app -> helper -> ring");

    // A dev alias from another registry doesn't disprove the crates.io patch.
    let manifest = root.0.join("app/Cargo.toml");
    let text = fs::read_to_string(&manifest).unwrap();
    let published = "published = { package = 'helper', version = '1', registry = 'other' }";
    fs::write(&manifest, format!("{text}{published}")).unwrap();
    let mut mixed = lock.replace(
        "dependencies = [\n",
        "dependencies = [\n            \"helper 1.0.0 (registry+https://example.org/index)\",\n",
    );
    mixed.push_str(
        r#"
        [[package]]
        name = "helper"
        version = "1.0.0"
        source = "registry+https://example.org/index"
        "#,
    );
    assert_banned(&root.0, &mixed, false, "app -> helper -> ring");
    let app = PackageKey::local("app".into(), "1.0.0".into());
    assert!(workspace_graph(&root.0, &mixed, false)[&app]
        .iter()
        .all(|edge| edge.source.as_deref() != Some("git+https://example.org/dev#def")));

    // The same locked repositories can come from a direct Git dependency
    // or a patch of a different Git upstream. Only that upstream's patch applies.
    fs::write(
        manifest,
        text.replace("helper = \"1\"", "helper.workspace = true"),
    )
    .unwrap();
    for upstream in ["production", "upstream"] {
        fs::write(
            root.0.join("Cargo.toml"),
            format!(
                r#"
                    [workspace]
                    members = ["app"]
                    [workspace.dependencies]
                    helper = {{ git = "https://example.org/{upstream}.git", branch = "stable" }}
                    [patch."https://example.org/upstream"]
                    helper = {{ git = "https://example.org/production.git", branch = "stable" }}
                    [patch."https://example.org/unrelated"]
                    helper = {{ git = "https://example.org/dev" }}
                "#
            ),
        )
        .unwrap();
        check_app(&root.0, &dev_only, false);
        assert_banned(&root.0, lock, false, "app -> helper -> ring");
    }
}

#[test]
fn canonical_git_sources_keep_shared_production_edges() {
    let root = scratch_workspace();
    fs::write(root.0.join("Cargo.toml"), "[workspace]\nmembers = ['app']").unwrap();
    fs::create_dir(root.0.join("app")).unwrap();
    for (declared, locked) in [
        (
            "HTTP://GitHub.com:80/Org/Helper.GIT/",
            "https://github.com/org/helper",
        ),
        (
            "HTTPS://Example.ORG:443/Org/Helper.git/",
            "https://example.org/Org/Helper",
        ),
        (
            "https://example.org/org/./helper.git",
            "https://example.org/org/helper",
        ),
        (
            "https://example.org/../../org/old/../helper.git/.",
            "https://example.org/org/helper",
        ),
        (
            "https://example.org/org/%2E/old/.%2e/temp/%2e%2E/helper.git",
            "https://example.org/org/helper",
        ),
        (
            "https://example.org/org/my repo",
            "https://example.org/org/my%20repo",
        ),
        (
            "https://example.org/café/%20<foo>^`{}",
            "https://example.org/caf%C3%A9/%20%3Cfoo%3E%5E%60%7B%7D",
        ),
    ] {
        fs::write(
            root.0.join("app/Cargo.toml"),
            format!(
                r#"
                    [package]
                    name = "app"
                    version = "1.0.0"
                    [dependencies]
                    helper = {{ git = "{declared}" }}
                    [dev-dependencies]
                    helper = {{ git = "{locked}", features = ["test"] }}
                "#
            ),
        )
        .unwrap();
        let lock = format!(
            r#"
                [[package]]
                name = "app"
                version = "1.0.0"
                dependencies = ["helper"]
                [[package]]
                name = "helper"
                version = "1.0.0"
                source = "git+{locked}#abc"
                dependencies = ["ring"]
                [[package]]
                name = "ring"
                version = "0.17.0"
            "#
        );
        assert_banned(&root.0, &lock, false, "app -> helper -> ring");
    }
    let repo = git_repository("https://example.org/Org/Helper");
    assert_ne!(repo, git_repository("https://example.org/org/helper"));
    assert_ne!(repo, git_repository("https://example.org:8443/Org/Helper"));
    assert_ne!(repo, git_repository("http://example.org/Org/Helper"));
    assert_ne!(repo, git_repository("https://example.org/Org//Helper"));
    assert_ne!(
        repo,
        git_repository("https://example.org/Org/..hidden/Helper")
    );
}

#[test]
fn git_paths_match_url_serialization_without_decoding_escaped_separators() {
    for raw in [
        "https://Example.org:443/a b/雪/\"<>`{}^",
        "ssh://git@Example.org/a%2Fb/old/../new repo",
        "file:///tmp/a b/é.git",
        "https://example.org/a\\b/%20%25",
    ] {
        let parsed = url::Url::parse(raw).unwrap();
        assert_eq!(
            git_repository(raw),
            git_repository(parsed.as_str()),
            "{raw}"
        );
    }
    assert_ne!(
        git_repository("https://example.org/a%2Fb"),
        git_repository("https://example.org/a/b")
    );
}

#[test]
fn non_special_git_hosts_keep_case_and_do_not_trigger_github_folding() {
    for scheme in ["ssh", "git"] {
        let repo = |host: &str| git_repository(&format!("{scheme}://git@{host}/Org/Repo"));
        assert_ne!(repo("GitHub.com"), repo("github.com"));
        assert_ne!(repo("Example.org"), repo("example.org"));
        assert_eq!(repo("github.com"), "https://git@github.com/org/repo");
    }
}

#[test]
fn git_refs_distinguish_same_version_aliases_and_patch_destinations() {
    let root = scratch_workspace();
    fs::create_dir(root.0.join("app")).unwrap();
    let repo = "https://github.com/org/helper";
    let app = PackageKey::local("app".into(), "1.0.0".into());
    for (selector, query, dev) in [
        (
            "branch = 'release/X',",
            "?branch=release%2FX",
            "branch=release%2Fx",
        ),
        ("tag = 'stable',", "?tag=stable", "tag=next"),
        ("rev = 'abc',", "?rev=abc", "rev=def"),
        ("tag = 'stable',", "?tag=stable", "branch=stable"),
        ("", "", "branch=stable"),
    ] {
        let (kind, value) = dev.split_once('=').unwrap();
        let value = value.replace("%2F", "/");
        fs::write(
            root.0.join("app/Cargo.toml"),
            format!(
                r#"
                    [package]
                    name = "app"
                    version = "1.0.0"
                    [dependencies]
                    helper.workspace = true
                    [dev-dependencies]
                    other = {{ package = "helper", git = "{repo}", {kind} = "{value}" }}
                "#
            ),
        )
        .unwrap();
        let lock = format!(
            r#"
                [[package]]
                name = "app"
                version = "1.0.0"
                dependencies = ["helper 1.0.0 (git+{repo}{query})", "helper 1.0.0 (git+{repo}?{dev})"]
                [[package]]
                name = "helper"
                version = "1.0.0"
                source = "git+{repo}{query}#abc"
                [[package]]
                name = "helper"
                version = "1.0.0"
                source = "git+{repo}?{dev}#def"
                dependencies = ["ring"]
                [[package]]
                name = "ring"
                version = "0.17.0"
            "#
        );
        for prefix in ["", "helper = '1'\n[patch.crates-io]\n"] {
            fs::write(
                root.0.join("Cargo.toml"),
                format!(
                    "[workspace]\nmembers = ['app']\n[workspace.dependencies]\n\
                     {prefix}helper = {{ {selector} git = '{repo}' }}"
                ),
            )
            .unwrap();
            let graph = workspace_graph(&root.0, &lock, false);
            let expected = format!("git+{repo}{query}#abc");
            assert_eq!(graph[&app].len(), 1, "{selector} vs {dev}");
            assert_eq!(
                graph[&app].first().unwrap().source.as_ref(),
                Some(&expected)
            );
            assert_banned(&root.0, &lock, true, "app -> helper -> ring");
        }
    }
}

#[test]
fn git_dependency_patched_to_path_or_registry_survives_a_dev_alias() {
    let root = scratch_workspace();
    fs::create_dir(root.0.join("app")).unwrap();
    for (replacement, alias, source) in [
        ("path = 'vendor/helper'", "path = '../other'", ""),
        (
            "version = '1'",
            "version = '*'",
            "source = \"registry+https://github.com/rust-lang/crates.io-index\"",
        ),
    ] {
        fs::write(
            root.0.join("Cargo.toml"),
            format!(
                r#"
                    [workspace]
                    members = ["app"]
                    [patch."https://github.com/org/helper"]
                    patched = {{ package = "helper", {replacement} }}
                "#
            ),
        )
        .unwrap();
        fs::write(
            root.0.join("app/Cargo.toml"),
            format!(
                r#"
                    [package]
                    name = "app"
                    version = "1.0.0"
                    [dependencies]
                    helper = {{ git = "https://github.com/org/helper.git", tag = "v1" }}
                    [dev-dependencies]
                    other = {{ package = "helper", {alias} }}
                "#
            ),
        )
        .unwrap();
        let lock = format!(
            r#"
                [[package]]
                name = "app"
                version = "1.0.0"
                dependencies = ["helper 1.0.0", "helper 2.0.0"]
                [[package]]
                name = "helper"
                version = "1.0.0"
                {source}
                dependencies = ["ring"]
                [[package]]
                name = "helper"
                version = "2.0.0"
                {source}
                [[package]]
                name = "ring"
                version = "0.17.0"
            "#
        );
        assert_banned(&root.0, &lock, false, "app -> helper -> ring");
        if source.is_empty() {
            // The lock has no path suffix. Resolve the patch relative to the
            // workspace root, then distinguish the dev alias by exact version.
            fs::create_dir_all(root.0.join("vendor/helper")).unwrap();
            fs::write(
                root.0.join("vendor/helper/Cargo.toml"),
                "[package]\nname = 'helper'\nversion = '1.0.0'",
            )
            .unwrap();
            let dev_only = lock.replace("dependencies = [\"ring\"]", "").replace(
                "version = \"2.0.0\"",
                "version = \"2.0.0\"\ndependencies = [\"ring\"]",
            );
            for dev_lock in [dev_only.replace("2.0.0", "1.1.0"), dev_only] {
                check_app(&root.0, &dev_lock, false);
                assert_banned(&root.0, &dev_lock, true, "app -> helper -> ring");
            }
            assert_banned(&root.0, &lock, false, "app -> helper -> ring");
        }
        let manifest = root.0.join("app/Cargo.toml");
        let text = fs::read_to_string(&manifest).unwrap();
        fs::write(
            &manifest,
            text.replace(
                "https://github.com/org/helper.git",
                "http://GitHub.com:80/Org/Helper.git/",
            ),
        )
        .unwrap();
        assert_banned(&root.0, &lock, false, "app -> helper -> ring");
        fs::write(
            root.0.join("Cargo.toml"),
            format!(
                "[workspace]\nmembers = ['app']\n[patch.'https://example.org/my repo']\nhelper = {{ {replacement} }}"
            ),
        )
        .unwrap();
        fs::write(
            &manifest,
            text.replace(
                "https://github.com/org/helper.git",
                "https://example.org/my%20repo",
            ),
        )
        .unwrap();
        assert_banned(&root.0, &lock, false, "app -> helper -> ring");
    }
}

#[test]
fn direct_path_aliases_use_the_declaring_manifests_exact_version() {
    let root = scratch_workspace();
    fs::write(
        root.0.join("Cargo.toml"),
        r#"
            [workspace]
            members = ["app", "current"]
            exclude = ["older"]
            [workspace.package]
            version = "1.2.0"
            [workspace.dependencies]
            old = { package = "helper", path = "older", version = "1" }
        "#,
    )
    .unwrap();
    for (dir, version) in [
        ("current", "version.workspace = true"),
        ("older", "version = '1.1.0'"),
    ] {
        fs::create_dir(root.0.join(dir)).unwrap();
        fs::write(
            root.0.join(dir).join("Cargo.toml"),
            format!("[package]\nname = 'helper'\n{version}"),
        )
        .unwrap();
    }
    fs::create_dir(root.0.join("app")).unwrap();
    let lock = r#"
        [[package]]
        name = "app"
        version = "1.0.0"
        dependencies = ["helper 1.1.0", "helper 1.2.0"]
        [[package]]
        name = "helper"
        version = "1.1.0"
        dependencies = ["ring"]
        [[package]]
        name = "helper"
        version = "1.2.0"
        [[package]]
        name = "ring"
        version = "0.17.0"
    "#;
    let app = PackageKey::local("app".into(), "1.0.0".into());
    let current = "helper = { path = '../current' }";
    let old = "old.workspace = true";
    for (prod, dev, version) in [(current, old, "1.2.0"), (old, current, "1.1.0")] {
        fs::write(
            root.0.join("app/Cargo.toml"),
            format!(
                "[package]\nname = 'app'\nversion = '1.0.0'\n[dependencies]\n{prod}\n[dev-dependencies]\n{dev}"
            ),
        )
        .unwrap();
        let expected = PackageKey::local("helper".into(), version.into());
        assert_eq!(
            workspace_graph(&root.0, lock, false)[&app],
            BTreeSet::from([expected])
        );
        if prod == current {
            check_app(&root.0, lock, false);
        } else {
            assert_banned(&root.0, lock, false, "app -> helper -> ring");
        }
        assert_banned(&root.0, lock, true, "app -> helper -> ring");
    }
}

#[test]
fn same_version_registry_aliases_keep_only_the_production_index() {
    let root = scratch_workspace();
    fs::create_dir(root.0.join("app")).unwrap();
    fs::write(
        root.0.join("Cargo.toml"),
        r#"
            [workspace]
            members = ["app"]
            [workspace.dependencies]
            private = { package = "helper", version = "1", registry = "internal" }
        "#,
    )
    .unwrap();
    let app = PackageKey::local("app".into(), "1.0.0".into());
    let private = "registry+https://example.org/index";
    let public = "registry+https://github.com/rust-lang/crates.io-index";
    for (other, index) in [
        ("helper = '1'", public),
        ("helper = { version = '1', registry = 'crates-io' }", public),
        (
            "helper = { version = '1', registry = 'second' }",
            "sparse+https://second.example.org/",
        ),
    ] {
        if index != public {
            fs::create_dir(root.0.join(".cargo")).unwrap();
            fs::write(
                root.0.join(".cargo/config.toml"),
                "[registries]\ninternal.index = 'https://example.org:443/index'\nsecond.index = 'sparse+https://second.example.org:443/'",
            )
            .unwrap();
        }
        let lock = format!(
            r#"
                [[package]]
                name = "app"
                version = "1.0.0"
                dependencies = ["helper 1.0.0 ({index})", "helper 1.0.0 ({private})"]
                [[package]]
                name = "helper"
                version = "1.0.0"
                source = "{index}"
                [[package]]
                name = "helper"
                version = "1.0.0"
                source = "{private}"
                dependencies = ["ring"]
                [[package]]
                name = "ring"
                version = "0.17.0"
            "#
        );
        let named = "private.workspace = true";
        for (prod, dev, source) in [(other, named, index), (named, other, private)] {
            fs::write(
                root.0.join("app/Cargo.toml"),
                format!(
                    "[package]\nname = 'app'\nversion = '1.0.0'\n[build-dependencies]\n{prod}\n[dev-dependencies]\n{dev}"
                ),
            )
            .unwrap();
            let graph = workspace_graph(&root.0, &lock, false);
            assert_eq!(graph[&app].len(), 1, "{prod}");
            assert_eq!(graph[&app].first().unwrap().source.as_deref(), Some(source));
            if prod == named {
                assert_banned(&root.0, &lock, false, "app -> helper -> ring");
            } else {
                check_app(&root.0, &lock, false);
            }
            assert_banned(&root.0, &lock, true, "app -> helper -> ring");
        }
    }
}

#[test]
fn registry_indexes_remove_only_the_schemes_default_port() {
    for (scheme, port) in [("http", 80), ("https", 443), ("sparse+https", 443)] {
        let bare = format!("{scheme}://example.org/index");
        let index = registry_index(&bare);
        assert_eq!(
            index,
            registry_index(&format!("{scheme}://example.org:{port}/index/"))
        );
        assert_ne!(
            index,
            registry_index(&format!("{scheme}://example.org:8443/index"))
        );
    }
}

#[test]
fn registry_override_shared_with_dev_survives_missing_or_inapplicable_patch_metadata() {
    let root = scratch_workspace();
    fs::create_dir(root.0.join("app")).unwrap();
    fs::create_dir(root.0.join(".cargo")).unwrap();
    fs::write(
        root.0.join("app/Cargo.toml"),
        r#"
            [package]
            name = "app"
            version = "1.0.0"
            [dependencies]
            helper = "1"
            [dev-dependencies]
            other = { package = "helper", version = "1", registry = "corp" }
            newer = { package = "helper", version = "2" }
        "#,
    )
    .unwrap();
    let lock = r#"
        [[package]]
        name = "app"
        version = "1.0.0"
        dependencies = ["helper 1.0.0", "helper 2.0.0"]
        [[package]]
        name = "helper"
        version = "1.0.0"
        source = "registry+https://corp.example.org/index"
        dependencies = ["ring"]
        [[package]]
        name = "helper"
        version = "2.0.0"
        source = "registry+https://github.com/rust-lang/crates.io-index"
        [[package]]
        name = "ring"
        version = "0.17.0"
    "#;
    let patch = "[patch.crates-io]\nhelper = { version = '1', registry = 'corp' }";
    for (config, workspace) in [
        (patch, ""),
        ("", ""), // An override supplied via --config is invisible to the gate.
        (
            "",
            "[patch.crates-io]\nhelper = { git = 'https://example.org/unused' }",
        ),
    ] {
        fs::write(
            root.0.join(".cargo/config.toml"),
            format!("[registries.corp]\nindex = 'https://corp.example.org/index'\n{config}"),
        )
        .unwrap();
        fs::write(
            root.0.join("Cargo.toml"),
            format!("[workspace]\nmembers = ['app']\n{workspace}"),
        )
        .unwrap();
        assert_banned(&root.0, lock, false, "app -> helper -> ring");
    }
}

#[test]
fn compatible_registry_resolution_excludes_a_different_version_dev_path() {
    let root = scratch_workspace();
    fs::write(root.0.join("Cargo.toml"), "[workspace]\nmembers = ['app']").unwrap();
    fs::create_dir(root.0.join("app")).unwrap();
    fs::create_dir(root.0.join("older")).unwrap();
    fs::write(
        root.0.join("older/Cargo.toml"),
        "[package]\nname = 'helper'\nversion = '1.1.0'",
    )
    .unwrap();
    fs::write(
        root.0.join("app/Cargo.toml"),
        r#"
            [package]
            name = "app"
            version = "1.0.0"
            [build-dependencies]
            helper = "1"
            [dev-dependencies]
            old = { package = "helper", path = "../older" }
        "#,
    )
    .unwrap();
    let lock = r#"
        [[package]]
        name = "app"
        version = "1.0.0"
        dependencies = ["helper 1.1.0", "helper 1.2.0"]
        [[package]]
        name = "helper"
        version = "1.1.0"
        dependencies = ["ring"]
        [[package]]
        name = "helper"
        version = "1.2.0"
        source = "registry+https://github.com/rust-lang/crates.io-index"
        [[package]]
        name = "ring"
        version = "0.17.0"
    "#;
    check_app(&root.0, lock, false);
    assert_banned(&root.0, lock, true, "app -> helper -> ring");
    // An explicit override still claims the path alongside a registry edge.
    fs::create_dir(root.0.join(".cargo")).unwrap();
    fs::write(
        root.0.join(".cargo/config.toml"),
        "[patch.crates-io]\nhelper = { path = 'older' }",
    )
    .unwrap();
    assert_banned(&root.0, lock, false, "app -> helper -> ring");
}

#[test]
fn versionless_path_dependency_excludes_a_different_version_registry_dev_alias() {
    let root = scratch_workspace();
    fs::write(root.0.join("Cargo.toml"), "[workspace]\nmembers = ['app']").unwrap();
    fs::create_dir(root.0.join("app")).unwrap();
    fs::write(
        root.0.join("app/Cargo.toml"),
        r#"
            [package]
            name = "app"
            version = "1.0.0"
            [dependencies]
            helper = { path = "../../helper" }
            [dev-dependencies]
            published = { package = "helper", version = "2" }
        "#,
    )
    .unwrap();
    let lock = r#"
        [[package]]
        name = "app"
        version = "1.0.0"
        dependencies = ["helper 1.0.0", "helper 2.0.0"]
        [[package]]
        name = "helper"
        version = "1.0.0"
        [[package]]
        name = "helper"
        version = "2.0.0"
        source = "registry+https://github.com/rust-lang/crates.io-index"
        dependencies = ["ring"]
        [[package]]
        name = "ring"
        version = "0.17.0"
    "#;
    let graph = workspace_graph(&root.0, lock, false);
    let app = PackageKey::local("app".into(), "1.0.0".into());
    let local = PackageKey::local("helper".into(), "1.0.0".into());
    assert_eq!(graph[&app], BTreeSet::from([local]));
    check_app(&root.0, lock, false);
    assert_banned(&root.0, lock, true, "app -> helper -> ring");
}

#[test]
fn same_version_aliases_keep_only_the_production_source() {
    let root = scratch_workspace();
    fs::write(
        root.0.join("Cargo.toml"),
        r#"
            [workspace]
            members = ["app"]
            [workspace.dependencies]
            local = { package = "helper", path = "../helper", version = "1" }
            remote = { package = "helper", git = "https://example.org/helper" }
            published = { package = "helper", version = "1" }
        "#,
    )
    .unwrap();
    fs::create_dir(root.0.join("app")).unwrap();
    let lock = r#"
        [[package]]
        name = "app"
        version = "1.0.0"
        dependencies = [
            "helper 1.0.0",
            "helper 1.0.0 (git+https://example.org/helper)",
            "helper 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)",
        ]
        [[package]]
        name = "helper"
        version = "1.0.0"
        [[package]]
        name = "helper"
        version = "1.0.0"
        source = "git+https://example.org/helper#abc"
        [[package]]
        name = "helper"
        version = "1.0.0"
        source = "registry+https://github.com/rust-lang/crates.io-index"
        dependencies = ["ring"]
        [[package]]
        name = "ring"
        version = "0.17.0"
    "#;
    let app = PackageKey::local("app".into(), "1.0.0".into());
    for (prod, dev, other, source) in [
        ("local", "remote", "published", None),
        (
            "remote",
            "published",
            "local",
            Some("git+https://example.org/helper#abc"),
        ),
        (
            "published",
            "local",
            "remote",
            Some("registry+https://github.com/rust-lang/crates.io-index"),
        ),
    ] {
        fs::write(
            root.0.join("app/Cargo.toml"),
            format!(
                r#"
                    [package]
                    name = "app"
                    version = "1.0.0"
                    [build-dependencies]
                    {prod}.workspace = true
                    [dev-dependencies]
                    {dev}.workspace = true
                    {other}.workspace = true
                "#
            ),
        )
        .unwrap();
        let graph = workspace_graph(&root.0, lock, false);
        assert_eq!(graph[&app].len(), 1, "{prod}");
        assert_eq!(graph[&app].first().unwrap().source.as_deref(), source);
        if prod == "published" {
            assert_banned(&root.0, lock, false, "app -> helper -> ring");
        } else {
            check_app(&root.0, lock, false);
        }
        assert_banned(&root.0, lock, true, "app -> helper -> ring");
    }
}

#[test]
fn unrelated_lock_tables_cannot_supply_package_fields() {
    let app = PackageKey::local("app".into(), "1.0.0".into());
    for header in ["[[patch.unused]]", "[metadata]"] {
        let lock = format!(
            r#"
                [[package]]
                name = "app"
                version = "1.0.0"
                {header}
                name = "unused"
                version = "2.0.0"
                source = "git+https://example.org/unused#abc"
                dependencies = ["app"]
            "#
        );
        let graph = parse_lockfile_adj(&lock);
        assert_eq!(graph.len(), 1);
        assert!(graph[&app].is_empty(), "{header}");
        check_lockfile_graph(&app, &graph);
    }
}

#[test]
fn transitive_edge_selects_only_the_locked_helper_version() {
    let root = scratch_workspace();
    fs::write(root.0.join("Cargo.toml"), "[workspace]\nmembers = ['app']").unwrap();
    fs::create_dir(root.0.join("app")).unwrap();
    fs::write(
        root.0.join("app/Cargo.toml"),
        "[package]\nname = 'app'\nversion = '1.0.0'\n[dependencies]\nbridge = '1'\n[dev-dependencies]\nhelper = '1'",
    )
    .unwrap();
    let lock = r#"
        [[package]]
        name = "app"
        version = "1.0.0"
        dependencies = ["bridge", "helper 1.0.0"]
        [[package]]
        name = "bridge"
        version = "1.0.0"
        dependencies = ["helper 2.0.0"]
        [[package]]
        name = "helper"
        version = "1.0.0"
        dependencies = ["ring"]
        [[package]]
        name = "helper"
        version = "2.0.0"
        [[package]]
        name = "ring"
        version = "0.17.0"
    "#;
    check_app(&root.0, lock, false);
    let banned = lock.replace("helper 2.0.0", "helper 1.0.0");
    assert_banned(&root.0, &banned, false, "app -> bridge -> helper -> ring");
}

#[test]
fn leading_bom_preserves_the_first_manifest_table() {
    let member = "\u{feff}[package]\r\nname = 'member'\r\n";
    assert_eq!(member_key(member, None).name, "member");
    let root = "\u{feff}[workspace]\nmembers = ['member']";
    assert_eq!(workspace_members(root), ["member"]);
    let deps = "\u{feff}[dependencies]\nring = '0.17'";
    assert!(parse_manifest_deps(deps, false).contains("ring"));
}

#[test]
#[should_panic(expected = "app -> busbar-transport-http -> url -> ring")]
fn pruning_member_dev_edges_preserves_external_production_paths() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    // Even the same version can come from a different source.
    let lock = r#"
        [[package]]
        name = "app"
        version = "1.0.0"
        dependencies = ["busbar-transport-http 1.6.0 (registry+https://github.com/rust-lang/crates.io-index)"]
        [[package]]
        name = "busbar-transport-http"
        version = "1.6.0"
        source = "registry+https://github.com/rust-lang/crates.io-index"
        dependencies = ["url"]
        [[package]]
        name = "busbar-transport-http"
        version = "1.6.0"
        dependencies = ["url"]
        [[package]]
        name = "url"
        version = "2.5.0"
        dependencies = ["ring"]
        [[package]]
        name = "ring"
        version = "0.17.0"
    "#;
    let graph = workspace_graph(root, lock, false);
    let local = PackageKey::local("busbar-transport-http".into(), "1.6.0".into());
    assert!(graph[&local].is_empty());
    check_lockfile_graph(&PackageKey::local("app".into(), "1.0.0".into()), &graph);
}

#[test]
fn escaped_dependency_names_resolve_before_policy_and_graph_checks() {
    let root = r#"
        [workspace.dependencies]
        "sh\u0061red" = { package = "op\u0065nssl", version = "1" }
    "#;
    let manifest = r#"
        ["depend\u0065ncies"]
        "rus\u0074ls" = "1"
        alias = { "pack\u0061ge" = "ri\u006eg", version = "0.17" }
        shared."work\u0073pace" = true
        [build-dependencies."\U00000073ha2"]
        version = "1"
        [target.'cfg(unix)'.dependencies.helper]
        package = """
hyper\
              -rustls"""
    "#;
    let deps = resolved_deps(manifest, false, &workspace_dependencies(root));
    assert_eq!(
        deps,
        BTreeSet::from([
            "rustls".into(),
            "ring".into(),
            "openssl".into(),
            "sha2".into(),
            "hyper-rustls".into(),
        ])
    );
    assert!(deps.iter().all(|name| is_banned(name)));
}

#[test]
fn basic_string_escapes_decode_once_and_literal_strings_stay_literal() {
    assert_eq!(
        unquote(r#""a\"b\\c\b\t\n\f\r\u00e9\U0001F600""#),
        "a\"b\\c\u{8}\t\n\u{c}\ré😀"
    );
    assert_eq!(unquote(r#""\\u0072ing""#), r"\u0072ing");
    assert_eq!(unquote(r"'\u0072ing'"), r"\u0072ing");
    assert_eq!(unquote(r#"'quoted"'"#), "quoted\"");
}

#[test]
fn workspace_graph_uses_only_workspace_members_and_package_names() {
    let root = scratch_workspace();
    fs::write(
        root.0.join("Cargo.toml"),
        r#"
            [workspace]
            "members" = [
                'one', # ignored "missing"
                "two\u0023,]",
            ]
            [workspace.metadata]
            members = ["unrelated"]
        "#,
    )
    .unwrap();
    for (path, name) in [("one", "first"), ("two#,]", "second")] {
        let member = root.0.join(path);
        fs::create_dir(&member).unwrap();
        fs::write(
            member.join("Cargo.toml"),
            format!(
                r#"
                    [package]
                    description = '''
                    name = "wrong"
                    '''
                    "name" = '{name}'
                    version = "1.0.0"
                    [dependencies]
                    shared = "1"
                    [dev-dependencies]
                    shared = "1"
                    only = {{ package = "ri\u006eg", version = "0.17" }}
                "#
            ),
        )
        .unwrap();
    }
    let lock = r#"
        [[package]]
        name = "first"
        version = "1.0.0"
        dependencies = ["shared", "ring"]
        [[package]]
        name = "second"
        version = "1.0.0"
        dependencies = ["shared", "ring"]
        [[package]]
        name = "shared"
        version = "1.0.0"
        [[package]]
        name = "ring"
        version = "0.17.0"
    "#;
    let graph = workspace_graph(&root.0, lock, false);
    for name in ["first", "second"] {
        let key = PackageKey::local(name.into(), "1.0.0".into());
        let shared = PackageKey::local("shared".into(), "1.0.0".into());
        assert_eq!(graph[&key], BTreeSet::from([shared]));
    }
}

#[test]
fn dependency_subtables_respect_kind_and_renames() {
    let manifest = r#"
        [dev-dependencies.sha2]
        version = "1"
        [target.'cfg(unix)'.dev-dependencies.alias]
        package = "ring"
        [target.'cfg(unix)'.build-dependencies.build]
        package = "builder"
        [dependencies.normal]
        version = "1"
    "#;
    let prod = parse_manifest_deps(manifest, false);
    assert_eq!(prod, BTreeSet::from(["builder".into(), "normal".into()]));
    let all = parse_manifest_deps(manifest, true);
    assert!(all.contains("sha2") && all.contains("ring"));
}

#[test]
fn plugin_graph_respects_the_logic_crates_dev_edges() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let lock = fs::read_to_string(root.join("Cargo.lock")).unwrap();
    for dev in [false, true] {
        let graph = workspace_graph(root, &lock, dev);
        let has_edge = |from: &str, to: &str| {
            graph
                .iter()
                .any(|(key, deps)| key.name == from && deps.iter().any(|dep| dep.name == to))
        };
        let logic = "busbar-transport-http";
        assert!(has_edge("busbar-transport-http-plugin", logic));
        assert!(has_edge(logic, "hyper"));
        assert!(has_edge(logic, "serde_json"));
        assert_eq!(has_edge(logic, "url"), dev, "url");
        assert!(has_edge("hyper", "h2"));
    }
}

#[test]
fn dotted_dependency_properties_belong_to_the_package() {
    let manifest = r#"
        [dependencies]
        bytes.workspace = true
        "alias" . version = "1"
        "alias".package = "actual"
        [target.'cfg(unix)'.build-dependencies]
        'builder'.workspace = true
        [dev-dependencies]
        url.workspace = true
        bytes.features = ["std"]
    "#;
    let mut expected = BTreeSet::from(["actual".into(), "builder".into(), "bytes".into()]);
    assert_eq!(parse_manifest_deps(manifest, false), expected);
    expected.insert("url".into());
    assert_eq!(parse_manifest_deps(manifest, true), expected);
}

#[test]
fn inherited_aliases_use_lockfile_names_only_on_workspace_edges() {
    // The root declares "serde_yaml" = { "package" = "serde_yaml_ng", ... }.
    for declaration in [
        "[dependencies]\nserde_yaml.workspace = true",
        "[build-dependencies]\nserde_yaml = { workspace = true, features = [] }",
        "[target.'cfg(unix)'.dependencies.serde_yaml]\nworkspace = true",
    ] {
        let prod = parse_manifest_deps(declaration, false);
        assert_eq!(prod, BTreeSet::from(["serde_yaml_ng".into()]));
    }
    let member = r#"
        [dependencies]
        serde_yaml = "0.9"
        [dev-dependencies]
        serde_yaml.workspace = true
    "#;
    let prod = parse_manifest_deps(member, false);
    assert_eq!(prod, BTreeSet::from(["serde_yaml".into()]));
    let all = parse_manifest_deps(member, true);
    let dev_only: Vec<_> = all.difference(&prod).map(String::as_str).collect();
    assert_eq!(dev_only, ["serde_yaml_ng"]);
}

#[test]
fn root_dotted_keys_preserve_dependency_kind_and_workspace_aliases() {
    let manifest = r#"
        dependencies.serde_yaml.workspace = true
        build-dependencies.tool.package = "builder"
        target.'cfg(unix)'.dependencies.tool.package = "runtime"
        dev-dependencies.tool.package = "test-only"
        package.metadata.dependencies.ignored = "1"
    "#;
    let mut expected = BTreeSet::from(["serde_yaml_ng".into(), "builder".into(), "runtime".into()]);
    assert_eq!(parse_manifest_deps(manifest, false), expected);
    expected.insert("test-only".into());
    assert_eq!(parse_manifest_deps(manifest, true), expected);
    let root = r#"workspace.dependencies.alias.package = "actual""#;
    let member = "dependencies.alias.workspace = true";
    assert_eq!(
        resolved_deps(member, false, &workspace_dependencies(root)),
        BTreeSet::from(["actual".into()])
    );
}

#[test]
fn inline_tables_keep_aliases_on_both_sides_of_multiline_arrays() {
    let manifest = r#"
        [dependencies]
        foo = { package = "ring", features = [
            "std", # ] }
        ] }
        serde_yaml = { features = [
            "feature",
        ], workspace = true }
        [dev-dependencies]
        bar = { features = [
            "std",
        ], package = "sha2" }
    "#;
    let mut expected = BTreeSet::from(["ring".into(), "serde_yaml_ng".into()]);
    assert_eq!(parse_manifest_deps(manifest, false), expected);
    expected.insert("sha2".into());
    assert_eq!(parse_manifest_deps(manifest, true), expected);
}

#[test]
fn inline_dependency_containers_resolve_each_edge_and_alias() {
    let root = r#"workspace.dependencies = { shared = { package = "sha2", version = "1" } }"#;
    let manifest = r#"
        dependencies = { ring = "0.17", shared.workspace = true, a = { package = "runtime" } }
        build_dependencies = { a = { package = "builder" } }
        dev_dependencies = { a = { package = "tests" } }
        [target.'cfg(unix)']
        dependencies = { a = { features = ["one", "two"], package = "unix" } }
        [target.'cfg(windows)'.build_dependencies]
        tools = "1"
        [package.metadata]
        dependencies = { ignored = "1" }
    "#;
    let aliases = workspace_dependencies(root);
    let mut expected = BTreeSet::from([
        "ring".into(),
        "sha2".into(),
        "runtime".into(),
        "builder".into(),
        "unix".into(),
        "tools".into(),
    ]);
    assert_eq!(resolved_deps(manifest, false, &aliases), expected);
    expected.insert("tests".into());
    assert_eq!(resolved_deps(manifest, true, &aliases), expected);
}

#[test]
fn multiline_descriptions_do_not_hide_or_invent_dependencies() {
    for description in [
        r#""""
C# client""""#,
        "'''\nBusbar's HTTP transport\n'''",
        r#""""
A lone " and an escaped \""" inside the description
[dependencies]
fake = '1'
""" "#,
        "'''\n[dependencies]\nfake = \"1\"\nends with a quote''''",
    ] {
        let manifest = format!(
            "[package]\ndescription = {description} # '''\n[dependencies]\nring = '0.17'\n"
        );
        assert_eq!(
            parse_manifest_deps(&manifest, false),
            BTreeSet::from(["ring".into()]),
            "{description}"
        );
    }
}

fn scan_refuses(source: &str) -> bool {
    let root = scratch_workspace();
    let path = root.0.join("x.rs");
    fs::write(&path, source).unwrap();
    let Err(error) = std::panic::catch_unwind(|| scan_source_file(&path)) else {
        return false;
    };
    error
        .downcast_ref::<String>()
        .is_some_and(|message| message.contains("banned crate"))
}

fn assert_all_refused(sources: &[&str]) {
    let missed: Vec<_> = sources.iter().filter(|s| !scan_refuses(s)).collect();
    assert!(missed.is_empty(), "the source scan passed {missed:#?}");
}

#[test]
fn a_tests_directory_under_src_is_scanned() {
    let root = scratch_workspace();
    let src = root.0.join("src");
    fs::create_dir_all(src.join("tests")).unwrap();
    fs::write(src.join("tests/x.rs"), "use ring::digest;\n").unwrap();
    assert!(
        std::panic::catch_unwind(|| scan_source_tree(&src)).is_err(),
        "src/tests/x.rs names a banned crate and was not scanned"
    );
}

#[test]
fn literals_do_not_hide_the_code_around_them() {
    assert_all_refused(&[
        r#"fn f() { let q = '"'; ring::digest::digest(a, b); }"#,
        "const S: &str = \"begin\nend\"; ring::digest::digest(a, b);\n",
        "#[cfg(test)]\nmod t {\nconst C: char = '{';\n}\nuse ring::digest;\n",
    ]);
}

#[test]
fn raw_strings_and_block_comments_are_not_code() {
    for source in [
        r##"const S: &str = r#"ring::x "quoted" ring::y"#;"##,
        "/* ring::x\n ring::y */\nfn f() {}\n",
    ] {
        assert!(!scan_refuses(source), "refused {source}");
    }
}

#[test]
fn a_test_only_item_hides_nothing_after_it() {
    assert_all_refused(&[
        "#[cfg(test)] mod t;\nuse ring::digest;\n",
        "struct S {\n#[cfg(test)]\na: u8,\n}\nfn f() {\nring::digest::digest(a, b);\n}\n",
    ]);
    let gated = "#[cfg(test)]\nmod t {\nuse ring::digest;\n}\nfn f() {}\n";
    assert!(!scan_refuses(gated), "refused {gated}");
}

#[test]
fn a_bare_or_renamed_import_of_a_banned_crate_is_refused() {
    assert_all_refused(&[
        "use ring as r;\n",
        "pub use sha2;\n",
        "use {ring as r};\n",
        "use {::ring::digest};\n",
    ]);
    assert!(!scan_refuses("use foo::ring as r;\n"));
}

#[test]
fn a_leading_path_separator_names_an_external_crate() {
    for code in [
        "pub(super) use ::ring::digest;",
        "let d = ::ring::digest::digest(a, b);",
    ] {
        assert!(find_banned_import_in_code(code).is_some(), "passed {code}");
    }
    assert_eq!(find_banned_import_in_code("foo::ring::x()"), None);
}

#[test]
fn build_script_main_passes_for_workspace_package() {
    main();
}
