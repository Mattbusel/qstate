//! The performance harness end to end, with tiny settings: every section completes, summary tables
//! are derived from raw tables that exist, every percentile summary is ordered, every exported file
//! carries the run metadata, the effective configuration round-trips, and no secret the harness
//! created (benchmark seeds, evolved seeds, custody secrets, every secret held by the lab nodes at
//! the end of each lab run) appears in any output file. Run with `--release`.
#![forbid(unsafe_code)]

use qstate_eval::config::ReportFormat;
use qstate_eval::{EvalRun, Provenance, RunKind, ScenarioConfig, SecretRegistry, export, perf};

fn hex(b: &[u8], upper: bool) -> String {
    b.iter().map(|x| if upper { format!("{x:02X}") } else { format!("{x:02x}") }).collect()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn every_section_measures_exports_and_leaks_nothing() {
    let mut cfg = ScenarioConfig::default();
    cfg.apply_overrides(&[
        "network.nodes=4",
        "network.threshold=2",
        "network.suite=mldsa44",
        "network.refresh_interval_ms=100",
        "network.rotation_every_refreshes=3",
        "network.worker_threads=2",
        "workload.tx_count=12",
        "workload.payload_bytes=64",
        "adversary.runs=2",
        "adversary.epochs=12",
        "bench.iterations=4",
        "bench.warmup=1",
        "bench.threads=1,2",
        "bench.compare_suites=mldsa65",
        "bench.refresh_nodes=3",
        "bench.scaling_batch=4",
        "bench.scaling_reps=2",
        "bench.network_rounds=2",
        "bench.rotations=1",
        "bench.cpu_window_ms=200",
    ])
    .unwrap();
    cfg.validate().unwrap();
    let reg = SecretRegistry::default();
    let prov = Provenance::default();
    let only = vec!["replay".to_string()];
    let results = qstate_eval::run_eval(
        EvalRun {
            kind: RunKind::All,
            config: &cfg,
            provenance: &prov,
            command_line: vec!["perf_test".into()],
            only: &only,
            vectors_dir: None,
            registry: Some(&reg),
            run_id: Some("perf-test".into()),
        },
        |_| {},
    )
    .unwrap();

    // Every section ran, in order, and completed.
    let ids: Vec<&str> = results.sections.iter().map(|s| s.id.as_str()).collect();
    let want: Vec<&str> = perf::SECTIONS.iter().map(|(id, _, _)| *id).collect();
    assert_eq!(ids, want);
    for s in &results.sections {
        assert!(s.error.is_none(), "section {} failed: {}", s.id, s.summary);
        assert!(!s.raw_tables.is_empty() && !s.summary_tables.is_empty(), "section {} has no tables", s.id);
    }
    let tradeoff = results.sections.iter().find(|s| s.id == "tradeoff").unwrap();
    assert!(tradeoff.simulated_attack && tradeoff.label.is_some());
    assert_eq!(results.checks.len(), 1);

    // Table names are unique; summaries name existing raw tables; percentile columns are ordered.
    let mut names: Vec<&str> = results.tables.iter().map(|t| t.name.as_str()).collect();
    names.sort_unstable();
    let n = names.len();
    names.dedup();
    assert_eq!(names.len(), n, "duplicate table names");
    for t in &results.tables {
        for d in &t.derived_from {
            // A summary derives from raw tables or from other summaries of this run.
            assert!(results.table(d).is_some(), "{} derives from missing table {d}", t.name);
            assert_ne!(d, &t.name, "{} derives from itself", t.name);
        }
        assert!(!t.rows.is_empty(), "table {} is empty", t.name);
        for r in &t.rows {
            assert_eq!(r.len(), t.columns.len(), "table {}", t.name);
        }
        if let (Some(a), Some(b), Some(c), Some(d)) =
            (t.col("p50_ms"), t.col("p95_ms"), t.col("p99_ms"), t.col("max_ms"))
        {
            for r in &t.rows {
                let v: Vec<f64> = [a, b, c, d].iter().filter_map(|&i| r[i].as_f64()).collect();
                if v.len() == 4 {
                    assert!(v[0] <= v[1] && v[1] <= v[2] && v[2] <= v[3], "unordered percentiles in {}: {r:?}", t.name);
                }
            }
        }
    }
    let e2e = results.table("network_e2e_summary").unwrap();
    assert_eq!(e2e.rows[0][e2e.col("authorized").unwrap()], 12, "{:?}", e2e.rows);

    // Exports.
    let dir = std::env::temp_dir().join(format!("qstate-eval-perf-{}", std::process::id()));
    let (run_dir, files) = export::write_all(
        &results,
        &dir,
        &[ReportFormat::Json, ReportFormat::Csv, ReportFormat::Md, ReportFormat::Html],
    )
    .unwrap();
    for t in &results.tables {
        let csv = std::fs::read_to_string(run_dir.join("csv").join(format!("{}.csv", t.name))).unwrap();
        assert!(csv.starts_with("# qstate-eval table "), "{}", t.name);
        assert!(csv.contains("# run perf-test (all)") && csv.contains("Not production-certified"), "{}", t.name);
        let header = csv.lines().find(|l| !l.starts_with('#')).unwrap();
        assert_eq!(header, t.columns.join(","));
        let j: serde_json::Value =
            serde_json::from_slice(&std::fs::read(run_dir.join("json").join(format!("{}.json", t.name))).unwrap())
                .unwrap();
        assert_eq!(j["metadata"]["run_id"], "perf-test");
        assert_eq!(j["table"]["rows"].as_array().unwrap().len(), t.rows.len());
    }
    let back = ScenarioConfig::from_path(&run_dir.join("config.toml")).unwrap();
    assert_eq!(back, cfg, "config.toml does not reproduce the effective configuration");
    let md = std::fs::read_to_string(run_dir.join("report.md")).unwrap();
    for needle in ["## Measured sections", "## Reproduce", "simulated operational attack", "Not production-certified"] {
        assert!(md.contains(needle), "report.md lacks {needle:?}");
    }

    // Secret leak scan over every output file.
    let blobs: Vec<(String, Vec<u8>)> =
        files.iter().map(|f| (f.display().to_string(), std::fs::read(f).unwrap())).collect();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(reg.len() >= 50, "only {} secrets registered", reg.len());
    let mut checked = 0usize;
    reg.for_each(|secret| {
        if secret.len() < 16 {
            return;
        }
        let lo = hex(secret, false);
        let up = hex(secret, true);
        for (name, blob) in &blobs {
            assert!(!contains(blob, secret), "raw secret bytes found in {name}");
            assert!(!contains(blob, lo.as_bytes()), "hex secret found in {name}");
            assert!(!contains(blob, up.as_bytes()), "upper-case hex secret found in {name}");
        }
        checked += 1;
    });
    assert!(checked >= 50, "only {checked} secrets of at least 16 bytes checked");
}
