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
    let manifest = fs::read_to_string(root.join("app/Cargo.toml")).unwrap();
    let direct = parse_manifest_deps(&manifest, include_dev);
    check_lockfile_graph("app", &direct, &graph);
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
    assert_eq!(package_name(member).as_deref(), Some("member"));
    let root = "\u{feff}[workspace]\nmembers = ['member']";
    assert_eq!(workspace_members(root), ["member"]);
    let deps = "\u{feff}[dependencies]\nring = '0.17'";
    assert!(parse_manifest_deps(deps, false).contains("ring"));
}

#[test]
#[should_panic(expected = "app -> busbar-transport-http -> url -> ring")]
fn pruning_member_dev_edges_preserves_external_production_paths() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    // Both url and serde_json are dev-only for the local member. Only url
    // is also a production dependency of the registry package.
    let lock = r#"
        [[package]]
        name = "busbar-transport-http"
        version = "1.0.0"
        source = "registry+https://github.com/rust-lang/crates.io-index"
        dependencies = ["url"]
        [[package]]
        name = "busbar-transport-http"
        version = "1.6.0"
        dependencies = ["url", "serde_json"]
        [[package]]
        name = "url"
        dependencies = ["ring"]
    "#;
    let graph = workspace_graph(root, lock, false);
    assert!(!graph["busbar-transport-http"].contains("serde_json"));
    let direct = BTreeSet::from(["busbar-transport-http".into()]);
    check_lockfile_graph("app", &direct, &graph);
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
    let deps = resolved_deps(manifest, false, &workspace_aliases(root));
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
        dependencies = ["shared", "ring"]
        [[package]]
        name = "second"
        dependencies = ["shared", "ring"]
    "#;
    let graph = workspace_graph(&root.0, lock, false);
    for name in ["first", "second"] {
        assert_eq!(graph[name], BTreeSet::from(["shared".into()]));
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
        let plugin = &graph["busbar-transport-http-plugin"];
        assert!(plugin.contains("busbar-transport-http"));
        let logic = &graph["busbar-transport-http"];
        assert!(logic.contains("hyper"));
        for name in ["url", "serde_json"] {
            assert_eq!(logic.contains(name), dev, "{name}");
        }
        assert!(graph["hyper"].contains("h2"));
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
        resolved_deps(member, false, &workspace_aliases(root)),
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
    let aliases = workspace_aliases(root);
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
