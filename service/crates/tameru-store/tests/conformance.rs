use tameru_store::conformance::run_all;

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
