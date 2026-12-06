//! NIST ACVP conformance of the FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) implementations qstate
//! builds on, driven through the same `ml-dsa` / `slh-dsa` calls qstate makes (the mapping, and which
//! modes are crate-only, is in `tests/support/acvp_runner.rs`).
//!
//! Vectors: `tests/vectors/`, a filtered subset of `usnistgov/ACVP-Server` `gen-val/json-files` at a
//! pinned commit (`tests/vectors/MANIFEST.md` lists the commit, the SHA-256 of every original file
//! and the selection rules). To run the complete files, download them with
//! `scripts/fetch-vectors.sh` (or `.ps1`) and point `QSTATE_ACVP_DIR` at the download directory.
//!
//! Run with `cargo test --release --test acvp -- --nocapture` (SLH-DSA signing is very slow in
//! debug builds); the per-group table is printed.
#![forbid(unsafe_code)]

#[path = "support/acvp_runner.rs"]
#[allow(dead_code)]
mod acvp_runner;

use std::path::PathBuf;

use acvp_runner::GroupResult;

fn vector_dir() -> PathBuf {
    match std::env::var_os("QSTATE_ACVP_DIR") {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("vectors"),
    }
}

/// The vectors ship with the repository, not with the crates.io package (14 MB). Without them and
/// without `QSTATE_ACVP_DIR`, the tests say so and skip; with `QSTATE_ACVP_DIR` set, a missing
/// directory is an error.
fn vectors_present() -> bool {
    if std::env::var_os("QSTATE_ACVP_DIR").is_some() {
        return true;
    }
    let present = vector_dir().join("MANIFEST.md").is_file();
    if !present {
        println!(
            "SKIPPED: no ACVP vectors at {} (packaged crate); run scripts/fetch-vectors.sh and set QSTATE_ACVP_DIR",
            vector_dir().display()
        );
    }
    present
}

fn print(results: &[GroupResult]) {
    for r in results {
        println!(
            "{:<24} tg{:<3} {:<20} {:<36} qstate-path={:<5} cases={:<3} pass={:<3} fail={:<3} skip={:<3}{}",
            r.set,
            r.tg_id,
            r.parameter_set,
            r.mode,
            r.qstate_path,
            r.cases,
            r.passed,
            r.failed,
            r.skipped,
            r.skip_reason.as_deref().map(|s| format!("  ({s})")).unwrap_or_default()
        );
        for (tc, msg) in &r.failures {
            println!("    FAILED tcId {tc}: {msg}");
        }
    }
    for (set, cases, pass, fail, skip) in acvp_runner::totals(results) {
        println!("TOTAL {set}: cases={cases} passed={pass} failed={fail} skipped={skip}");
    }
}

/// Run one set; every case that is run must pass, and the qstate code path must be covered for
/// every parameter set in `params`.
fn check(set: &str, params: &[&str]) {
    if !vectors_present() {
        return;
    }
    let dir = vector_dir();
    let results = acvp_runner::run_set(&dir, set).unwrap_or_else(|e| panic!("{set}: {e}"));
    print(&results);
    let failed: u64 = results.iter().map(|r| r.failed).sum();
    let passed: u64 = results.iter().map(|r| r.passed).sum();
    assert_eq!(failed, 0, "{set}: {failed} ACVP cases failed");
    assert!(passed > 0, "{set}: no cases ran");
    for r in &results {
        assert!(r.skipped == 0 || r.skip_reason.is_some(), "{set} tg{}: skipped without reason", r.tg_id);
        assert_eq!(r.passed + r.failed + r.skipped, r.cases);
    }
    for p in params {
        assert!(
            results.iter().any(|r| r.parameter_set == *p && r.qstate_path && r.passed > 0),
            "{set}: no passing qstate-path group for {p}"
        );
    }
}

const ML_DSA: [&str; 3] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
const SLH_DSA: [&str; 12] = [
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
];

#[test]
fn ml_dsa_keygen() {
    check("ML-DSA-keyGen-FIPS204", &ML_DSA);
}

#[test]
fn ml_dsa_siggen() {
    check("ML-DSA-sigGen-FIPS204", &ML_DSA);
}

#[test]
fn ml_dsa_sigver() {
    check("ML-DSA-sigVer-FIPS204", &ML_DSA);
}

#[test]
fn slh_dsa_keygen() {
    check("SLH-DSA-keyGen-FIPS205", &SLH_DSA);
}

#[test]
fn slh_dsa_siggen() {
    check("SLH-DSA-sigGen-FIPS205", &SLH_DSA);
}

#[test]
fn slh_dsa_sigver() {
    check("SLH-DSA-sigVer-FIPS205", &SLH_DSA);
}

/// Negative control: a vector with one flipped bit in the expected signature must fail, so a pass
/// above means the comparison actually ran.
#[test]
fn tampered_expectation_is_caught() {
    if !vectors_present() {
        return;
    }
    let dir = vector_dir();
    let prompt = acvp_runner::load_json(&dir, "ML-DSA-sigGen-FIPS204", "prompt.json").unwrap();
    let mut expected = acvp_runner::load_json(&dir, "ML-DSA-sigGen-FIPS204", "expectedResults.json").unwrap();
    let sig = expected["testGroups"][0]["tests"][0]["signature"].as_str().unwrap().to_string();
    let flipped = format!("{}{}", if sig.starts_with('0') { '1' } else { '0' }, &sig[1..]);
    expected["testGroups"][0]["tests"][0]["signature"] = serde_json::Value::String(flipped);
    let tmp = std::env::temp_dir().join(format!("qstate-acvp-neg-{}", std::process::id()));
    let set_dir = tmp.join("ML-DSA-sigGen-FIPS204");
    std::fs::create_dir_all(&set_dir).unwrap();
    std::fs::write(set_dir.join("prompt.json"), serde_json::to_vec(&prompt).unwrap()).unwrap();
    std::fs::write(set_dir.join("expectedResults.json"), serde_json::to_vec(&expected).unwrap()).unwrap();
    let results = acvp_runner::run_set(&tmp, "ML-DSA-sigGen-FIPS204").unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
    let failed: u64 = results.iter().map(|r| r.failed).sum();
    assert_eq!(failed, 1);
}
