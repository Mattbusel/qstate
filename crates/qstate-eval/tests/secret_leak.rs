//! Secret-leak test (EVAL_DESIGN.md honesty rule 4): run every security check with a hook that
//! records each secret the checks create (node seeds, custody secrets, shares, salts, injected
//! errors), write every output format, and search every output byte for each secret as raw bytes
//! and as lower- and upper-case hex. Run with `--release`.
#![forbid(unsafe_code)]

use qstate_eval::config::ReportFormat;
use qstate_eval::{Provenance, ScenarioConfig, SecretRegistry, SecurityRun, export, security};

fn hex(b: &[u8], upper: bool) -> String {
    b.iter().map(|x| if upper { format!("{x:02X}") } else { format!("{x:02x}") }).collect()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn no_secret_reaches_any_output() {
    let mut cfg = ScenarioConfig::default();
    cfg.apply_overrides(&[
        "network.nodes=4",
        "network.threshold=2",
        "network.suite=mldsa44",
        "network.worker_threads=4",
        "adversary.runs=3",
        "adversary.epochs=12",
        "adversary.capabilities=read-shares,read-seed,memory-snapshot",
        "adversary.retained_stale_epochs=1",
    ])
    .unwrap();
    cfg.validate().unwrap();
    // Every check except primitive-conformance (public NIST vectors, no secrets of ours).
    let only: Vec<String> =
        security::CHECKS.iter().map(|(id, _)| id.to_string()).filter(|id| id != "primitive-conformance").collect();
    let reg = SecretRegistry::default();
    let prov = Provenance::default();
    let run = SecurityRun {
        config: &cfg,
        provenance: &prov,
        command_line: vec!["secret_leak_test".into()],
        only: &only,
        vectors_dir: None,
        registry: Some(&reg),
    };
    let results = qstate_eval::run_security(run, |_| {}).unwrap();
    assert_eq!(results.checks.len(), only.len());
    for c in &results.checks {
        assert_ne!(c.category, "error", "check {} did not complete: {}", c.id, c.summary);
    }
    assert!(reg.len() >= 50, "only {} secrets registered", reg.len());

    let dir = std::env::temp_dir().join(format!("qstate-eval-leak-{}", std::process::id()));
    let (_, files) = export::write_all(
        &results,
        &dir,
        &[ReportFormat::Json, ReportFormat::Csv, ReportFormat::Md, ReportFormat::Html],
    )
    .unwrap();
    assert!(files.len() > 10);
    let blobs: Vec<(String, Vec<u8>)> =
        files.iter().map(|f| (f.display().to_string(), std::fs::read(f).unwrap())).collect();
    // Every exported table of a simulated-attack check carries the honesty label in its own file.
    let mut labelled = 0;
    for c in results.checks.iter().filter(|c| c.simulated_attack) {
        for t in &c.tables {
            for ext in ["csv", "json"] {
                let suffix = format!("{t}.{ext}");
                let (name, blob) = blobs.iter().find(|(n, _)| n.ends_with(&suffix)).expect("exported table");
                assert!(contains(blob, qstate_eval::results::HONESTY_LABEL.as_bytes()), "{name} lacks the label");
                labelled += 1;
            }
        }
    }
    assert!(labelled >= 10, "{labelled}");
    let _ = std::fs::remove_dir_all(&dir);

    let mut checked = 0usize;
    reg.for_each(|secret| {
        assert!(secret.len() >= 16, "registered secret shorter than 16 bytes");
        let lo = hex(secret, false);
        let up = hex(secret, true);
        for (name, blob) in &blobs {
            assert!(!contains(blob, secret), "raw secret bytes found in {name}");
            assert!(!contains(blob, lo.as_bytes()), "hex secret found in {name}");
            assert!(!contains(blob, up.as_bytes()), "upper-case hex secret found in {name}");
        }
        checked += 1;
    });
    assert_eq!(checked, reg.len());
}
