use tameru_store::conformance::run_all;

/// Both vector copies are compiled in — drift fails the test, never skips.
#[test]
fn storage_vectors_match_python_canonical() {
    let expected = include_bytes!("../../../../src/tameru/storage/conformance/vectors.json");
    let actual = include_bytes!("conformance/storage_vectors.json");
    assert!(
        actual.as_slice() == expected.as_slice(),
        "storage vector copies differ"
    );
}

#[test]
fn c12_vectors_all_pass() {
    let results = run_all();
    assert!(!results.is_empty(), "no vectors ran");
    let failures: Vec<_> = results
        .iter()
        .filter(|r| !r.passed)
        .map(|r| {
            format!(
                "{}[{}]: {}",
                r.id,
                r.profile,
                r.error.as_deref().unwrap_or("?")
            )
        })
        .collect();
    eprintln!("{} vector runs, {} failures", results.len(), failures.len());
    for f in &failures {
        eprintln!("FAIL {f}");
    }
    assert!(
        failures.is_empty(),
        "{} conformance failures",
        failures.len()
    );
}
