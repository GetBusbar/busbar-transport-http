// SPDX-License-Identifier: Apache-2.0
//! Refuse suites whose isolated runtime was not provisioned by the controller.
//!
//! The manifest is a read-only controller mount, not candidate authorization. It
//! allows the driver to preserve an honest verdict for each required suite while
//! the controller continues to enforce filesystem, process and network isolation.
//! No manifest field is an executable, endpoint, environment variable or command.
//!
//! Usage: `busbar-conformance-capabilities <suite> <verdict.json>` with
//! `CONFORMANCE_CAPABILITIES`, `CONF_REPO` and `CONF_HEAD` in the environment.
//! Exit 0 when the suite may execute; otherwise write a failing verdict and exit 1.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

use serde_json::{Map, Value};

const SCHEMA: &str = "busbar.conformance.capabilities/1";
const MAX_MANIFEST_BYTES: u64 = 65536;

struct Row {
    available: bool,
    reason: Option<String>,
}

struct Record {
    toolchain_ready: bool,
    suites: HashMap<String, Row>,
}

fn is_source(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_suite_name(text: &str) -> bool {
    let mut bytes = text.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

fn parse_row(name: &str, row: &Value) -> Result<Row, String> {
    let invalid = || "invalid suite capability".to_string();
    let fields: &Map<String, Value> = row.as_object().ok_or_else(invalid)?;
    if !is_suite_name(name) || fields.keys().any(|k| k != "available" && k != "reason") {
        return Err(invalid());
    }
    let available = fields
        .get("available")
        .and_then(Value::as_bool)
        .ok_or_else(invalid)?;
    let reason = match fields.get("reason") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            if text.trim().is_empty()
                || text.chars().count() > 2000
                || text.chars().any(|c| (c as u32) < 32)
            {
                return Err("invalid public limitation".to_string());
            }
            Some(text.clone())
        }
        Some(_) => return Err("invalid public limitation".to_string()),
    };
    if !available && reason.is_none() {
        return Err("unavailable suite needs a public limitation".to_string());
    }
    Ok(Row { available, reason })
}

/// Read and validate the manifest. The error is a bounded public detail: file errors can
/// embed host paths, so only controlled validation text or a bare error class is returned.
fn load(path: &Path, repo: &str, source: &str) -> Result<Record, String> {
    let io_error = |_| "OSError".to_string();
    let stream = File::open(path).map_err(io_error)?;
    if !stream.metadata().map_err(io_error)?.is_file() {
        return Err("manifest is not a regular file".to_string());
    }
    let mut payload = Vec::new();
    stream
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut payload)
        .map_err(io_error)?;
    if payload.len() as u64 > MAX_MANIFEST_BYTES {
        return Err("manifest exceeds its byte limit".to_string());
    }
    let text = std::str::from_utf8(&payload).map_err(|_| "UnicodeDecodeError".to_string())?;
    let value: Value = serde_json::from_str(text).map_err(|_| "JSONDecodeError".to_string())?;
    let record = value
        .as_object()
        .ok_or_else(|| "invalid manifest fields".to_string())?;
    let names = ["schema", "repo", "source", "toolchain_ready", "suites"];
    if record.len() != names.len() || !names.iter().all(|n| record.contains_key(*n)) {
        return Err("invalid manifest fields".to_string());
    }
    if record["schema"].as_str() != Some(SCHEMA) {
        return Err("unsupported manifest schema".to_string());
    }
    if !is_source(source)
        || record["repo"].as_str() != Some(repo)
        || record["source"].as_str() != Some(source)
    {
        return Err("manifest does not bind the admitted repository and source".to_string());
    }
    let declared = (
        record["toolchain_ready"].as_bool(),
        record["suites"].as_object(),
    );
    let (Some(toolchain_ready), Some(rows)) = declared else {
        return Err("invalid toolchain or suite declarations".to_string());
    };
    let mut suites = HashMap::new();
    for (name, row) in rows {
        suites.insert(name.clone(), parse_row(name, row)?);
    }
    Ok(Record {
        toolchain_ready,
        suites,
    })
}

/// Return a bounded public limitation, or None when the suite can execute.
fn unavailable(path: &Path, repo: &str, source: &str, suite: &str) -> Option<String> {
    let record = match load(path, repo, source) {
        Ok(record) => record,
        Err(detail) => return Some(format!("controller capability manifest refused: {detail}")),
    };
    if !record.toolchain_ready {
        return Some("controller has not staged the required pinned offline toolchain".to_string());
    }
    match record.suites.get(suite) {
        None => {
            Some("controller has not provisioned an isolated runtime for this suite".to_string())
        }
        Some(row) if !row.available => row.reason.clone(),
        Some(_) => None,
    }
}

fn quote(text: &str) -> String {
    Value::String(text.to_string()).to_string()
}

fn refusal_verdict(suite: &str, why: &str) -> String {
    let reason = format!("required external evaluation could not run safely: {why}");
    format!(
        "{{\n  \"suite\": {},\n  \"status\": \"fail\",\n  \"armed\": true,\n  \"reason\": {}\n}}\n",
        quote(suite),
        quote(&reason)
    )
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let [suite, verdict] = args.as_slice() else {
        eprintln!("usage: busbar-conformance-capabilities <suite> <verdict.json>");
        return ExitCode::from(2);
    };
    let (Ok(manifest), Ok(repo), Ok(head)) = (
        env::var("CONFORMANCE_CAPABILITIES"),
        env::var("CONF_REPO"),
        env::var("CONF_HEAD"),
    ) else {
        eprintln!("CONFORMANCE_CAPABILITIES, CONF_REPO and CONF_HEAD must be set");
        return ExitCode::from(2);
    };
    let Some(why) = unavailable(Path::new(&manifest), &repo, &head, suite) else {
        return ExitCode::SUCCESS;
    };
    if std::fs::write(verdict, refusal_verdict(suite, &why)).is_err() {
        eprintln!("the refusal verdict could not be written");
        return ExitCode::from(2);
    }
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const REPO: &str = "GetBusbar/example";
    const SOURCE: &str = "0123456789abcdef0123456789abcdef01234567";
    static NEXT: AtomicUsize = AtomicUsize::new(0);

    /// Write `text` to a unique temp file and judge `suite` against it.
    fn judge_text(text: &str, repo: &str, source: &str, suite: &str) -> Option<String> {
        let name = format!(
            "busbar-capabilities-{}-{}.json",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        );
        let path = env::temp_dir().join(name);
        std::fs::write(&path, text).unwrap();
        let outcome = unavailable(&path, repo, source, suite);
        std::fs::remove_file(&path).unwrap();
        outcome
    }

    fn judge(manifest: &Value, suite: &str) -> Option<String> {
        judge_text(&manifest.to_string(), REPO, SOURCE, suite)
    }

    fn manifest(suites: Value) -> Value {
        json!({
            "schema": SCHEMA,
            "repo": REPO,
            "source": SOURCE,
            "toolchain_ready": true,
            "suites": suites,
        })
    }

    fn refused(detail: &str) -> Option<String> {
        Some(format!("controller capability manifest refused: {detail}"))
    }

    #[test]
    fn an_available_suite_may_execute() {
        let m = manifest(json!({"s1": {"available": true}}));
        assert_eq!(judge(&m, "s1"), None);
    }

    #[test]
    fn an_available_suite_may_carry_a_null_reason() {
        let m = manifest(json!({"s1": {"available": true, "reason": null}}));
        assert_eq!(judge(&m, "s1"), None);
    }

    #[test]
    fn an_unready_toolchain_refuses_every_suite() {
        let mut m = manifest(json!({"s1": {"available": true}}));
        m["toolchain_ready"] = json!(false);
        assert_eq!(
            judge(&m, "s1"),
            Some("controller has not staged the required pinned offline toolchain".to_string())
        );
    }

    #[test]
    fn an_unprovisioned_suite_is_refused() {
        let m = manifest(json!({"s1": {"available": true}}));
        assert_eq!(
            judge(&m, "other"),
            Some("controller has not provisioned an isolated runtime for this suite".to_string())
        );
    }

    #[test]
    fn an_unavailable_suite_states_the_controller_reason() {
        let m = manifest(json!({"s1": {"available": false, "reason": "no docker"}}));
        assert_eq!(judge(&m, "s1"), Some("no docker".to_string()));
    }

    #[test]
    fn an_unavailable_suite_needs_a_reason() {
        let m = manifest(json!({"s1": {"available": false}}));
        assert_eq!(
            judge(&m, "s1"),
            refused("unavailable suite needs a public limitation")
        );
    }

    #[test]
    fn a_missing_manifest_names_only_the_error_class() {
        let path = env::temp_dir().join("busbar-capabilities-absent.json");
        assert_eq!(unavailable(&path, REPO, SOURCE, "s1"), refused("OSError"));
    }

    #[test]
    fn a_directory_is_not_a_manifest() {
        let outcome = unavailable(&env::temp_dir(), REPO, SOURCE, "s1");
        assert!(
            outcome.is_some_and(|why| why.starts_with("controller capability manifest refused: "))
        );
    }

    #[test]
    fn an_oversize_manifest_is_refused() {
        let padding = "x".repeat(70000);
        let text = format!("{{\"pad\": \"{padding}\"}}");
        assert_eq!(
            judge_text(&text, REPO, SOURCE, "s1"),
            refused("manifest exceeds its byte limit")
        );
    }

    #[test]
    fn invalid_json_is_refused() {
        assert_eq!(
            judge_text("{not json", REPO, SOURCE, "s1"),
            refused("JSONDecodeError")
        );
    }

    #[test]
    fn a_non_object_manifest_is_refused() {
        assert_eq!(
            judge_text("[]", REPO, SOURCE, "s1"),
            refused("invalid manifest fields")
        );
    }

    #[test]
    fn an_extra_or_missing_manifest_field_is_refused() {
        let mut extra = manifest(json!({}));
        extra["command"] = json!("rm -rf /");
        assert_eq!(judge(&extra, "s1"), refused("invalid manifest fields"));
        let mut missing = manifest(json!({}));
        missing.as_object_mut().unwrap().remove("suites");
        assert_eq!(judge(&missing, "s1"), refused("invalid manifest fields"));
    }

    #[test]
    fn another_schema_is_refused() {
        let mut m = manifest(json!({}));
        m["schema"] = json!("busbar.conformance.capabilities/2");
        assert_eq!(judge(&m, "s1"), refused("unsupported manifest schema"));
    }

    #[test]
    fn the_manifest_must_bind_the_repository_and_source() {
        let bind = "manifest does not bind the admitted repository and source";
        let mut other_repo = manifest(json!({"s1": {"available": true}}));
        other_repo["repo"] = json!("GetBusbar/other");
        assert_eq!(judge(&other_repo, "s1"), refused(bind));
        let mut other_source = manifest(json!({"s1": {"available": true}}));
        other_source["source"] = json!("f".repeat(40));
        assert_eq!(judge(&other_source, "s1"), refused(bind));
    }

    #[test]
    fn the_admitted_source_must_be_a_full_lowercase_sha() {
        let bind = "manifest does not bind the admitted repository and source";
        let m = manifest(json!({"s1": {"available": true}}));
        let text = m.to_string();
        assert_eq!(judge_text(&text, REPO, "0123", "s1"), refused(bind));
        let upper = SOURCE.to_uppercase();
        assert_eq!(judge_text(&text, REPO, &upper, "s1"), refused(bind));
    }

    #[test]
    fn toolchain_and_suites_must_have_their_types() {
        let invalid = "invalid toolchain or suite declarations";
        let mut flag = manifest(json!({}));
        flag["toolchain_ready"] = json!(1);
        assert_eq!(judge(&flag, "s1"), refused(invalid));
        let mut suites = manifest(json!({}));
        suites["suites"] = json!([]);
        assert_eq!(judge(&suites, "s1"), refused(invalid));
    }

    #[test]
    fn suite_declarations_are_validated() {
        let invalid = "invalid suite capability";
        for suites in [
            json!({"-lead": {"available": true}}),
            json!({"bad name": {"available": true}}),
            json!({"": {"available": true}}),
            json!({"s1": []}),
            json!({"s1": {"available": "yes"}}),
            json!({"s1": {"reason": "x"}}),
            json!({"s1": {"available": true, "command": "x"}}),
        ] {
            assert_eq!(judge(&manifest(suites), "s1"), refused(invalid));
        }
    }

    #[test]
    fn public_limitations_are_bounded() {
        let invalid = "invalid public limitation";
        for reason in [
            json!(""),
            json!("   "),
            json!("a".repeat(2001)),
            json!("line\nbreak"),
            json!(7),
        ] {
            let m = manifest(json!({"s1": {"available": false, "reason": reason}}));
            assert_eq!(judge(&m, "s1"), refused(invalid));
        }
        let longest = "a".repeat(2000);
        let m = manifest(json!({"s1": {"available": false, "reason": longest.clone()}}));
        assert_eq!(judge(&m, "s1"), Some(longest));
    }

    #[test]
    fn every_declaration_is_validated_even_for_other_suites() {
        let m = manifest(json!({"s1": {"available": true}, "s2": {"available": false}}));
        assert_eq!(
            judge(&m, "s1"),
            refused("unavailable suite needs a public limitation")
        );
    }

    #[test]
    fn the_refusal_verdict_is_a_failing_armed_verdict() {
        let text = refusal_verdict("s\"1", "why");
        let verdict: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(verdict["suite"], "s\"1");
        assert_eq!(verdict["status"], "fail");
        assert_eq!(verdict["armed"], true);
        assert_eq!(
            verdict["reason"],
            "required external evaluation could not run safely: why"
        );
        assert!(text.ends_with("}\n"));
    }
}
