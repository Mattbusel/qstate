//! Every ready-made scenario under `scenarios/` parses, validates and maps onto valid simulator runs.
#![forbid(unsafe_code)]

use std::path::PathBuf;

use qstate_eval::ScenarioConfig;

fn scenarios() -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("scenarios");
    let mut v: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    v.sort();
    v
}

#[test]
fn ready_made_scenarios_are_valid() {
    let files = scenarios();
    let names: Vec<String> = files.iter().map(|p| p.file_stem().unwrap().to_string_lossy().into_owned()).collect();
    for want in ["baseline", "high-refresh", "threshold-boundary", "malicious-dealer", "static-baseline", "latency-wan"]
    {
        assert!(names.iter().any(|n| n == want), "missing scenarios/{want}.toml");
    }
    for p in &files {
        let c = ScenarioConfig::from_path(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        c.validate().unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        c.sim_config().validate().unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        c.interval_sweep_spec().validate().unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    }
}

#[test]
fn baseline_is_the_documented_default() {
    let p = scenarios().into_iter().find(|p| p.ends_with("baseline.toml")).unwrap();
    assert_eq!(ScenarioConfig::from_path(&p).unwrap(), ScenarioConfig::default());
}
