//! Canonical-JSON conformance: replays the REAL C06 vectors
//! (`tameru/model/conformance/canonical-json/vectors.json`, vendored
//! byte-identical) through `strict_loads` + `canonical_dumps`.

use serde_json::Value;
use tameru_wire::{canonical_dumps, strict_loads};

const VECTORS: &str = include_str!("conformance/canonical-json/vectors.json");

#[test]
fn canonical_json_vectors_all_pass() {
    let doc: Value = serde_json::from_str(VECTORS).expect("vectors.json");
    assert_eq!(
        doc["suite"], "tameru.canonical-json-conformance/1",
        "vectors schema mismatch"
    );
    let cases = doc["cases"].as_array().expect("cases array");
    assert!(!cases.is_empty());
    let mut failures = Vec::new();
    for case in cases {
        let id = case["id"].as_str().unwrap_or("?");
        let input = case["input"].as_str().expect("input string");
        let expect = case["expect"].as_str().unwrap_or("");
        match expect {
            "canonical" => {
                let want = case["output"].as_str().expect("output");
                match strict_loads(input) {
                    Ok(v) => {
                        let got = canonical_dumps(&v);
                        if got != want {
                            failures.push(format!(
                                "{id}: canonical mismatch\n  got  {got}\n  want {want}"
                            ));
                        }
                    }
                    Err(e) => failures.push(format!("{id}: unexpected reject {}", e.rule())),
                }
            }
            "reject" => match strict_loads(input) {
                Ok(_) => failures.push(format!("{id}: expected reject, parsed")),
                Err(e) => {
                    if let Some(rule) = case["rule"].as_str() {
                        if e.rule() != rule {
                            failures.push(format!("{id}: wrong rule {} (want {rule})", e.rule()));
                        }
                    }
                }
            },
            other => failures.push(format!("{id}: unknown expect {other}")),
        }
    }
    assert!(
        failures.is_empty(),
        "{} canonical-json conformance failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
