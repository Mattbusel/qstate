//! The `qstate-eval` command line, as a library function so the `qstate` CLI can run the same code
//! (`qstate sim` = `qstate-eval security`, `qstate bench` = `qstate-eval bench`, `qstate eval ...` =
//! `qstate-eval ...`).

use std::path::PathBuf;
use std::process::ExitCode;

use qstate::SignatureSuite;

use crate::config::{DEFAULT_TOML, ReportFormat};
use crate::results::HONESTY_LABEL;
use crate::{EvalRun, Progress, RunKind, ScenarioConfig, export, perf, security};

/// Usage text.
pub const USAGE: &str = "\
qstate-eval: evaluation harness for qstate (experimental research software; not audited; not production-certified)

USAGE:
  qstate-eval <RUN> [--config FILE] [--set KEY=VALUE]... [--out DIR] [--format F,F] [--run-id ID] [--force] [--quiet]
  RUN is one of:
    security   the security suite (PASS / FAIL / BOUNDARY checks)   [--only ID,ID] [--vectors DIR]
    bench      library benchmarks: sign-verify, authorization, scaling, refresh
    network    an in-process lab network: end-to-end authorization, refresh vs n, rotations
    tradeoff   compromise window vs refresh overhead (measures the refresh and rotation costs it needs)
    all        everything above in one report                        [--only ID,ID] [--vectors DIR]
  Each run writes DIR/<run id>/: results.json, report.md, report.html, config.toml, csv/<table>.csv and
  json/<table>.json (every raw sample table and every summary table derived from them). An existing
  DIR/<run id>/ (only possible with --run-id) is never overwritten unless --force is given.
  --api-budget (set by the coordinator for runs started through its REST API) refuses scenarios over the API
  limits: bench.iterations <= 100000, adversary.epochs x runs <= 10^7, workload.tx_count <= 100000, ...

  qstate-eval config [--config FILE] [--set KEY=VALUE]...   Print the effective configuration (TOML).
  qstate-eval config --defaults                             Print the documented default scenario.
  qstate-eval config --keys                                 List every setting with its environment variable.
  qstate-eval checks                                        List the security checks.
  qstate-eval sections                                      List the measured sections.
  qstate-eval suites                                        List signature suite ids and NIST categories.

Settings come from built-in defaults, then --config (TOML, or JSON for *.json), then QSTATE_<SECTION>_<FIELD>
environment variables, then --set (last wins). Exit status: 0 = no FAIL and every section completed,
1 = a check FAILed or a section could not complete, 2 = usage or configuration error.";

struct Args {
    command: String,
    config: Option<PathBuf>,
    out: Option<String>,
    sets: Vec<String>,
    only: Vec<String>,
    vectors: Option<PathBuf>,
    format: Option<String>,
    run_id: Option<String>,
    force: bool,
    api_budget: bool,
    quiet: bool,
    defaults: bool,
    keys: bool,
}

fn parse(argv: &[String]) -> Result<Args, String> {
    let mut a = Args {
        command: String::new(),
        config: None,
        out: None,
        sets: Vec::new(),
        only: Vec::new(),
        vectors: None,
        format: None,
        run_id: None,
        force: false,
        api_budget: false,
        quiet: false,
        defaults: false,
        keys: false,
    };
    let mut it = argv.iter();
    while let Some(arg) = it.next() {
        let mut value = |name: &str| it.next().cloned().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "--config" | "-c" => a.config = Some(PathBuf::from(value("--config")?)),
            "--out" | "-o" => a.out = Some(value("--out")?),
            "--set" | "-s" => a.sets.push(value("--set")?),
            "--only" => {
                a.only.extend(value("--only")?.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
            }
            "--vectors" => a.vectors = Some(PathBuf::from(value("--vectors")?)),
            "--format" => a.format = Some(value("--format")?),
            "--run-id" => a.run_id = Some(value("--run-id")?),
            "--quiet" | "-q" => a.quiet = true,
            "--force" => a.force = true,
            "--api-budget" => a.api_budget = true,
            "--defaults" => a.defaults = true,
            "--keys" => a.keys = true,
            "-h" | "--help" | "help" => a.command = "help".into(),
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            s if a.command.is_empty() => a.command = s.to_string(),
            s => return Err(format!("unexpected argument {s}")),
        }
    }
    Ok(a)
}

/// Run the command line `args` (without the program name). `command_line` is what reports record
/// as the command (program name without its path, then the arguments as given).
pub fn run(args: &[String], command_line: Vec<String>) -> ExitCode {
    let a = match parse(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match a.command.as_str() {
        "" | "help" => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        "checks" => {
            for (id, title) in security::CHECKS {
                println!("{id:<24} {title}");
            }
            ExitCode::SUCCESS
        }
        "sections" => {
            for (id, title, cat) in perf::SECTIONS {
                println!("{id:<18} {cat:<9} {title}");
            }
            ExitCode::SUCCESS
        }
        "suites" => {
            for s in SignatureSuite::list_all() {
                println!("{:<28} NIST category {}  {}", s.id(), s.nist_category(), s.name());
            }
            ExitCode::SUCCESS
        }
        "config" => config_cmd(&a),
        other => match RunKind::parse(other) {
            Some(kind) => run_cmd(kind, &a, command_line),
            None => {
                eprintln!("error: unknown command {other:?}\n\n{USAGE}");
                ExitCode::from(2)
            }
        },
    }
}

fn overrides(a: &Args) -> Vec<String> {
    let mut v = a.sets.clone();
    if let Some(o) = &a.out {
        v.push(format!("report.out_dir={o}"));
    }
    if let Some(f) = &a.format {
        v.push(format!("report.formats={f}"));
    }
    v
}

fn config_cmd(a: &Args) -> ExitCode {
    if a.defaults {
        print!("{DEFAULT_TOML}");
        return ExitCode::SUCCESS;
    }
    if a.keys {
        for k in ScenarioConfig::keys() {
            println!("{k:<40} {}", ScenarioConfig::env_name(&k));
        }
        return ExitCode::SUCCESS;
    }
    match ScenarioConfig::resolve(a.config.as_deref(), |k| std::env::var(k).ok(), &overrides(a)) {
        Ok((cfg, _)) => {
            if a.api_budget && !budget_ok(&cfg) {
                return ExitCode::from(2);
            }
            print!("{}", cfg.to_toml());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

fn budget_ok(cfg: &ScenarioConfig) -> bool {
    let p = cfg.api_budget_problems();
    for e in &p {
        eprintln!("error: {e}");
    }
    p.is_empty()
}

fn run_cmd(kind: RunKind, a: &Args, command_line: Vec<String>) -> ExitCode {
    let (cfg, prov) = match ScenarioConfig::resolve(a.config.as_deref(), |k| std::env::var(k).ok(), &overrides(a)) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if a.api_budget && !budget_ok(&cfg) {
        return ExitCode::from(2);
    }
    // network.worker_threads is the CPU allocation outside Docker: rayon's global pool (ledger
    // verification inside the lab network, the security checks) gets that many threads too. The
    // scaling benchmark uses dedicated pools of its own sizes.
    let _ = rayon::ThreadPoolBuilder::new().num_threads(crate::worker_threads(&cfg)).build_global();
    if !a.only.is_empty() && !matches!(kind, RunKind::Security | RunKind::All) {
        eprintln!("error: --only selects security checks; it applies to `security` and `all` only");
        return ExitCode::from(2);
    }
    if let Some(bad) = a.only.iter().find(|id| !security::CHECKS.iter().any(|(c, _)| c == id)) {
        eprintln!("error: unknown check {bad:?} (see `qstate-eval checks`)");
        return ExitCode::from(2);
    }
    if let Some(id) = &a.run_id
        && !crate::valid_run_id(id)
    {
        eprintln!("error: invalid --run-id {id:?}: use 1..=96 ASCII letters, digits, '.', '_' or '-'");
        return ExitCode::from(2);
    }
    if let Some(id) = &a.run_id {
        // A published run (e.g. results/2026-12-06-baseline) must not be replaced by a re-run that
        // reuses its id and output directory.
        let dir = PathBuf::from(&cfg.report.out_dir).join(id);
        if dir.exists() && !a.force {
            eprintln!(
                "error: {} already exists; refusing to overwrite a recorded run. Use another --run-id or --out (e.g. --out eval-out), or --force to replace it.",
                dir.display()
            );
            return ExitCode::from(2);
        }
    }
    let vectors = crate::find_vectors_dir(a.vectors.as_deref());
    let quiet = a.quiet;
    if !quiet {
        eprintln!(
            "qstate-eval {}: {}-of-{} nodes, suite {}, {} worker threads, seed {}",
            kind.as_str(),
            cfg.network.threshold,
            cfg.network.nodes,
            cfg.network.suite,
            crate::worker_threads(&cfg),
            cfg.adversary.seed,
        );
        if matches!(kind, RunKind::Security | RunKind::All | RunKind::Tradeoff) {
            eprintln!("Adversary results are a {HONESTY_LABEL}.");
        }
    }
    let run = EvalRun {
        kind,
        config: &cfg,
        provenance: &prov,
        command_line,
        only: &a.only,
        vectors_dir: vectors,
        registry: None,
        run_id: a.run_id.clone(),
    };
    let results = match crate::run_eval(run, |p| {
        if quiet {
            return;
        }
        match p {
            Progress::Starting(id) => eprintln!("  ...       {id}"),
            Progress::Check(c) => {
                eprintln!("  {:<9} {:<22} {:>8.1} s  {}", c.status.as_str(), c.id, c.duration_ms / 1e3, c.summary)
            }
            Progress::Section(s) => eprintln!(
                "  {:<9} {:<22} {:>8.1} s  {}",
                if s.error.is_some() { "ERROR" } else { "measured" },
                s.id,
                s.duration_ms / 1e3,
                s.summary
            ),
        }
    }) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let formats: Vec<ReportFormat> = cfg.report.formats.clone();
    let out = PathBuf::from(&cfg.report.out_dir);
    match export::write_all(&results, &out, &formats) {
        Ok((dir, files)) => {
            let failed_sections = results.sections.iter().filter(|s| s.error.is_some()).count();
            let mut parts = Vec::new();
            if !results.checks.is_empty() {
                parts.push(format!(
                    "{} PASS, {} FAIL, {} BOUNDARY",
                    results.summary.pass, results.summary.fail, results.summary.boundary
                ));
            }
            if !results.sections.is_empty() {
                parts.push(format!(
                    "{} sections measured, {failed_sections} could not complete",
                    results.sections.len() - failed_sections
                ));
            }
            println!(
                "{} in {:.1} s. Wrote {} files to {}",
                parts.join("; "),
                results.metadata.duration_ms / 1e3,
                files.len(),
                dir.display()
            );
            for f in files
                .iter()
                .filter(|f| f.parent().and_then(|p| p.file_name()).is_none_or(|p| p != "csv" && p != "json"))
            {
                println!("  {}", f.display());
            }
        }
        Err(e) => {
            eprintln!("error writing reports to {}: {e}", out.display());
            return ExitCode::from(2);
        }
    }
    if results.has_failures() { ExitCode::from(1) } else { ExitCode::SUCCESS }
}
