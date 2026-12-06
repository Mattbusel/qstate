//! Load a workload file (yours or one of `workloads/*.jsonl`), validate it, evaluate it with the
//! built-in adapters and print per-chain results; optionally write the raw results as JSON and CSV.
//!
//! ```text
//! cargo run --release -p qstate-adapters --example load_workload -- workloads/custody-mixed.jsonl \
//!     [--nodes 5] [--threshold 3] [--suite mldsa87+slh-shake-256f] [--seed 1] [--threads 4] \
//!     [--policy my-policy.json] [--json out.json] [--csv out.csv] [--validate-only]
//! ```
//!
//! Exit code 0 when every item with an `expect` / `expect_digest` matched, 1 otherwise, 2 on bad input.

use std::process::ExitCode;

use qstate::SignatureSuite;
use qstate_adapters::custody::CustodyPolicy;
use qstate_adapters::workload::Outcome;
use qstate_adapters::{EvalParams, Registry, eval, load_workload};

fn usage() -> ExitCode {
    eprintln!(
        "usage: load_workload <file.jsonl> [--nodes N] [--threshold T] [--suite ID] [--seed S] [--threads K] \
[--policy FILE] [--json OUT] [--csv OUT] [--validate-only]"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let mut path = None;
    let mut params = EvalParams { seed: Some(1), ..EvalParams::default() };
    let (mut json_out, mut csv_out, mut validate_only) = (None, None, false);
    while let Some(a) = args.next() {
        let mut val = || args.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--nodes" => params.nodes = val()?.parse()?,
            "--threshold" => params.threshold = val()?.parse()?,
            "--suite" => params.suite = val()?.parse::<SignatureSuite>()?,
            "--seed" => {
                let v = val()?;
                params.seed = if v == "os" { None } else { Some(v.parse()?) };
            }
            "--threads" => params.threads = val()?.parse()?,
            "--policy" => params.custody_policy = Some(CustodyPolicy::from_json_file(val()?)?),
            "--json" => json_out = Some(val()?),
            "--csv" => csv_out = Some(val()?),
            "--validate-only" => validate_only = true,
            "-h" | "--help" => return Ok(usage()),
            _ if path.is_none() && !a.starts_with("--") => path = Some(a),
            _ => return Ok(usage()),
        }
    }
    let Some(path) = path else { return Ok(usage()) };
    println!("{}", qstate_adapters::DISCLAIMER);

    let workload = load_workload(&path)?;
    let mut registry = Registry::builtin(&params)?;
    workload.validate(&registry)?;
    println!("{path}: {} items, sha256 {}", workload.len(), workload.sha256);
    if validate_only {
        println!("valid");
        return Ok(ExitCode::SUCCESS);
    }

    let r = eval::evaluate_with(&workload, &params, &mut registry)?;
    println!(
        "committee {}-of-{}, suite {} (NIST category {}), seed {:?}, {} signing thread(s); wall {:.1} ms",
        r.params.threshold,
        r.params.nodes,
        r.params.suite,
        r.params.nist_category,
        r.params.seed,
        r.params.threads_effective,
        r.wall_ms
    );
    println!("{}", r.label);
    println!(
        "\n{:<10} {:<26} {:>5} {:>10} {:>8} {:>12} {:>12}",
        "chain", "integration level", "items", "authorized", "rejected", "p50 item us", "p99 item us"
    );
    for (chain, s) in &r.summary.per_chain {
        println!(
            "{chain:<10} {:<26} {:>5} {:>10} {:>8} {:>12.1} {:>12.1}",
            s.integration_level.as_str(),
            s.items,
            s.authorized,
            s.rejected,
            s.total_us.p50,
            s.total_us.p99
        );
    }
    println!(
        "\nsign us p50/p95/p99 {:.1}/{:.1}/{:.1}; verify us p50/p95/p99 {:.1}/{:.1}/{:.1} (over {} items with authorizations)",
        r.summary.sign_us.p50,
        r.summary.sign_us.p95,
        r.summary.sign_us.p99,
        r.summary.verify_us.p50,
        r.summary.verify_us.p95,
        r.summary.verify_us.p99,
        r.summary.sign_us.count
    );
    for i in r.items.iter().filter(|i| i.matches_expectation == Some(false) || i.digest_matches == Some(false)) {
        println!(
            "MISMATCH line {} {}: outcome {} expected {:?}; digest {:?} expected {:?}; {}",
            i.line,
            i.id,
            i.outcome,
            i.expected,
            i.digest,
            i.expected_digest,
            i.reason.as_deref().unwrap_or("")
        );
    }
    let rejected: Vec<_> = r.items.iter().filter(|i| i.outcome == Outcome::Rejected).collect();
    if !rejected.is_empty() {
        println!("\nrejections:");
        for i in rejected {
            println!("  line {:>3} {:<24} {}", i.line, i.id, i.reason.as_deref().unwrap_or(""));
        }
    }
    if let Some(p) = json_out {
        std::fs::write(&p, serde_json::to_string_pretty(&r)?)?;
        println!("wrote {p}");
    }
    if let Some(p) = csv_out {
        std::fs::write(&p, r.to_csv())?;
        println!("wrote {p}");
    }
    let bad = r.summary.expectation_mismatches + r.summary.digest_mismatches;
    println!(
        "\nexpectation mismatches: {}, digest mismatches: {}",
        r.summary.expectation_mismatches, r.summary.digest_mismatches
    );
    Ok(if bad == 0 { ExitCode::SUCCESS } else { ExitCode::from(1) })
}
