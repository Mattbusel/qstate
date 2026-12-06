//! `primitive-conformance`: the NIST ACVP vectors, run through the same `ml-dsa` / `slh-dsa` calls
//! qstate makes (shared runner: `tests/support/acvp_runner.rs`, also used by `tests/acvp.rs`).

#[path = "../../../../tests/support/acvp_runner.rs"]
#[allow(dead_code)]
mod acvp_runner;

use serde_json::Value;

use super::{Check, CheckOutput, Ctx};
use crate::results::{RawTable, Status};

/// The pinned ACVP-Server commit recorded in `MANIFEST.md`, if readable.
fn manifest_commit(dir: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(dir.join("MANIFEST.md")).ok()?;
    let line = text.lines().find(|l| l.contains("Pinned commit"))?;
    let start = line.find('`')? + 1;
    let end = start + line[start..].find('`')?;
    Some(line[start..end].to_string())
}

pub(super) fn primitive_conformance(ctx: &Ctx<'_>) -> Result<CheckOutput, String> {
    let mut ck = Check::new("primitive-conformance", "primitives", false);
    ck.lim("ACVP vectors check functional agreement with NIST's reference outputs for these cases. This is not a CMVP / FIPS 140 validation and says nothing about side channels, memory hygiene or randomness quality.");
    ck.lim("Pre-hash variants (HashML-DSA, HashSLH-DSA) are not implemented by ml-dsa 0.1.2 / slh-dsa 0.2.0 and are not used by qstate; such groups are reported as skipped when present.");
    ck.lim("The vendored vectors are a filtered subset (tests/vectors/MANIFEST.md); scripts/fetch-vectors.(sh|ps1) downloads and verifies the full files and QSTATE_ACVP_DIR / --vectors runs them.");
    let Some(dir) = ctx.vectors_dir.clone() else {
        ck.ev("No ACVP vector directory found (looked for --vectors, QSTATE_ACVP_DIR, ./tests/vectors and the source tree's tests/vectors).");
        return Ok(ck.finish(Status::Fail, "ACVP vectors not found, conformance not established"));
    };
    let results = acvp_runner::run_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;

    let mut t = RawTable::new(
        "acvp_groups",
        "One NIST ACVP test group run through ml-dsa 0.1.2 / slh-dsa 0.2.0; qstate_path = the call qstate itself makes.",
        &[
            "set",
            "tg_id",
            "parameter_set",
            "mode",
            "api",
            "qstate_path",
            "cases",
            "passed",
            "failed",
            "skipped",
            "skip_reason",
            "failed_tc_ids",
        ],
    );
    for r in &results {
        t.push(vec![
            r.set.clone().into(),
            r.tg_id.into(),
            r.parameter_set.clone().into(),
            r.mode.clone().into(),
            r.api.into(),
            r.qstate_path.into(),
            r.cases.into(),
            r.passed.into(),
            r.failed.into(),
            r.skipped.into(),
            r.skip_reason.clone().map_or(Value::Null, Value::from),
            r.failures.iter().map(|(tc, _)| tc.to_string()).collect::<Vec<_>>().join(" ").into(),
        ]);
    }
    let (mut passed, mut failed, mut skipped) = (0u64, 0u64, 0u64);
    for (set, cases, p, f, s) in acvp_runner::totals(&results) {
        passed += p;
        failed += f;
        skipped += s;
        ck.ev(format!("{set}: {cases} cases, {p} passed, {f} failed, {s} skipped."));
        ck.metric(&format!("{set}.passed"), p);
        ck.metric(&format!("{set}.failed"), f);
    }
    for r in results.iter().filter(|r| r.failed > 0) {
        for (tc, msg) in r.failures.iter().take(5) {
            ck.ev(format!("FAILED {} tg{} tcId {tc} ({} {}): {msg}", r.set, r.tg_id, r.parameter_set, r.mode));
        }
    }
    let qpath: u64 = results.iter().filter(|r| r.qstate_path).map(|r| r.passed).sum();
    ck.ev(format!("{qpath} of the {passed} passing cases went through calls qstate itself makes (keygen from seed, external/pure signing with caller randomness, external/pure verification); the rest exercise the crates' internal and external-mu interfaces."));

    // The configured suite's parameter sets must be covered on the qstate path for keyGen, sigGen, sigVer.
    let suite = ctx.suite();
    let mut wanted: Vec<(&str, String)> = Vec::new();
    if let Some(l) = suite.ml_dsa() {
        let ps = l.name().to_string();
        for set in ["ML-DSA-keyGen-FIPS204", "ML-DSA-sigGen-FIPS204", "ML-DSA-sigVer-FIPS204"] {
            wanted.push((set, ps.clone()));
        }
    }
    if let Some(p) = suite.slh_dsa() {
        let ps = p.name().to_string();
        for set in ["SLH-DSA-keyGen-FIPS205", "SLH-DSA-sigGen-FIPS205", "SLH-DSA-sigVer-FIPS205"] {
            wanted.push((set, ps.clone()));
        }
    }
    let mut missing = Vec::new();
    for (set, ps) in &wanted {
        let covered = results
            .iter()
            .any(|r| r.set == *set && &r.parameter_set == ps && r.qstate_path && r.passed > 0 && r.failed == 0);
        if !covered {
            missing.push(format!("{set}/{ps}"));
        }
    }
    if missing.is_empty() {
        ck.ev(format!("Configured suite {suite}: keyGen, sigGen and sigVer of its parameter set(s) passed on the qstate code path."));
    } else {
        ck.ev(format!("Configured suite {suite}: no passing qstate-path group for {}.", missing.join(", ")));
    }
    // Never print the absolute path (it can carry a user name).
    let src = if dir.ends_with(std::path::Path::new("tests").join("vectors")) {
        "the vendored subset in tests/vectors"
    } else {
        "an external directory (--vectors / QSTATE_ACVP_DIR)"
    };
    ck.ev(format!(
        "Vectors: {src}{}.",
        manifest_commit(&dir).map(|c| format!(", ACVP-Server commit {c} (MANIFEST.md)")).unwrap_or_default()
    ));
    ck.metric("cases_passed", passed);
    ck.metric("cases_failed", failed);
    ck.metric("cases_skipped", skipped);
    ck.metric("qstate_path_cases_passed", qpath);
    ck.table(t);
    let status = if failed == 0 && passed > 0 && missing.is_empty() { Status::Pass } else { Status::Fail };
    let summary = format!(
        "{passed} ACVP cases passed, {failed} failed, {skipped} skipped (pre-hash); suite {suite} covered: {}",
        missing.is_empty()
    );
    Ok(ck.finish(status, summary))
}
