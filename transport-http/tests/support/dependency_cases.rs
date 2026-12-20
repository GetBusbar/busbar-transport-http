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
