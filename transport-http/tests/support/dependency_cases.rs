// SPDX-License-Identifier: Apache-2.0

use super::*;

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
