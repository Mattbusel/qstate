//! qstate-eval: scenario configuration, the adversarial security suite, the performance harness
//! (micro-benchmarks, an in-process lab network, the security-performance tradeoff), raw-data
//! exports (JSON/CSV) and reports (Markdown/HTML) for evaluating `qstate` (see `EVAL_DESIGN.md`).
//!
//! **Experimental research software. Not audited. Not production-certified.** Adversary results
//! are a simulated operational attack (classical simulation; no quantum cryptanalysis performed).
//!
//! * [`config`]: one scenario schema (TOML or JSON), documented defaults, validation, environment
//!   and command-line overrides, and the mapping onto `qstate::sim`.
//! * [`security`]: the named checks (PASS / FAIL / BOUNDARY with evidence).
//! * [`perf`]: the measured sections (sign / verify, authorization, scaling, refresh, lab network,
//!   tradeoff), each with raw sample tables and summary tables derived from them.
//! * [`results`]: the results model, with run metadata collected from the machine and the build.
//! * [`export`]: JSON, CSV (one file per table), Markdown and self-contained HTML writers.
//! * [`cli`]: the `qstate-eval` command line (also used by the `qstate` CLI's `sim`, `bench`, `eval`).
//! * [`resources`], [`stats`]: process CPU / RSS / heap measurement and order statistics.
//!
//! Every number a report shows is computed from the raw samples recorded in the same run.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cli;
pub mod config;
pub mod export;
pub mod perf;
pub mod resources;
pub mod results;
pub mod security;
pub mod stats;

use std::path::{Path, PathBuf};
use std::time::Instant;

pub use config::{Provenance, ReportFormat, ScenarioConfig};
pub use results::{CheckResult, Metadata, RawTable, Results, Section, Status};
pub use security::{Ctx, SecretRegistry};

use perf::{PerfCtx, SectionOutput};

/// Find the ACVP vector directory: `explicit`, then `QSTATE_ACVP_DIR`, then `./tests/vectors`,
/// then the source tree this binary was built from.
pub fn find_vectors_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    let has_sets = |d: &Path| d.join("ML-DSA-keyGen-FIPS204").is_dir();
    if let Some(d) = explicit {
        return Some(d.to_path_buf());
    }
    if let Some(d) = std::env::var_os("QSTATE_ACVP_DIR").map(PathBuf::from)
        && has_sets(&d)
    {
        return Some(d);
    }
    let local = PathBuf::from("tests").join("vectors");
    if has_sets(&local) {
        return Some(local);
    }
    let built = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("tests").join("vectors");
    has_sets(&built).then_some(built)
}

/// Number of worker threads a configuration asks for (0 = all logical CPUs).
pub fn worker_threads(cfg: &ScenarioConfig) -> usize {
    match cfg.network.worker_threads {
        0 => std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
        n => n,
    }
}

/// Options of a security run.
pub struct SecurityRun<'a> {
    /// Effective configuration.
    pub config: &'a ScenarioConfig,
    /// Where it came from.
    pub provenance: &'a Provenance,
    /// Command line to record.
    pub command_line: Vec<String>,
    /// Only these check ids (all if empty).
    pub only: &'a [String],
    /// ACVP vector directory.
    pub vectors_dir: Option<PathBuf>,
    /// Test hook (see [`SecretRegistry`]).
    pub registry: Option<&'a SecretRegistry>,
}

/// Run the security suite on a dedicated pool of `network.worker_threads` threads.
pub fn run_security(run: SecurityRun<'_>, mut progress: impl FnMut(&CheckResult) + Send) -> Result<Results, String> {
    run_eval(
        EvalRun {
            kind: RunKind::Security,
            config: run.config,
            provenance: run.provenance,
            command_line: run.command_line,
            only: run.only,
            vectors_dir: run.vectors_dir,
            registry: run.registry,
            run_id: None,
        },
        |p| {
            if let Progress::Check(c) = p {
                progress(c)
            }
        },
    )
}

/// What a run does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunKind {
    /// The security suite.
    Security,
    /// Library micro-benchmarks: sign-verify, authorization, scaling, refresh.
    Bench,
    /// The in-process lab network: network-e2e, network-refresh.
    Network,
    /// The security-performance tradeoff (with the measurements it needs: library and lab refresh
    /// at the configured committee size).
    Tradeoff,
    /// Everything above, in one report.
    All,
}

impl RunKind {
    /// Every kind.
    pub const ALL: [RunKind; 5] =
        [RunKind::Security, RunKind::Bench, RunKind::Network, RunKind::Tradeoff, RunKind::All];

    /// Command / run-id name.
    pub fn as_str(self) -> &'static str {
        match self {
            RunKind::Security => "security",
            RunKind::Bench => "bench",
            RunKind::Network => "network",
            RunKind::Tradeoff => "tradeoff",
            RunKind::All => "all",
        }
    }

    /// Parse a command name.
    pub fn parse(s: &str) -> Option<RunKind> {
        RunKind::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// Options of a run.
pub struct EvalRun<'a> {
    /// What to run.
    pub kind: RunKind,
    /// Effective configuration.
    pub config: &'a ScenarioConfig,
    /// Where it came from.
    pub provenance: &'a Provenance,
    /// Command line to record.
    pub command_line: Vec<String>,
    /// Only these security check ids (all if empty).
    pub only: &'a [String],
    /// ACVP vector directory.
    pub vectors_dir: Option<PathBuf>,
    /// Test hook (see [`SecretRegistry`]).
    pub registry: Option<&'a SecretRegistry>,
    /// Run id (= output directory name); default `<kind>-<UTC timestamp>`.
    pub run_id: Option<String>,
}

/// Progress callbacks of [`run_eval`].
pub enum Progress<'a> {
    /// A step is about to start (check or section id).
    Starting(&'a str),
    /// A security check finished.
    Check(&'a CheckResult),
    /// A measured section finished.
    Section(&'a Section),
}

/// True for ids made of ASCII letters, digits, `.`, `_` and `-` (1..=96 characters, not starting
/// with `.`): safe as a directory name on every platform.
pub fn valid_run_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && !id.starts_with('.')
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn push_section(
    out: Result<SectionOutput, String>,
    id: &str,
    started: Instant,
    sections: &mut Vec<Section>,
    tables: &mut Vec<RawTable>,
    progress: &mut impl FnMut(Progress<'_>),
) {
    let section = match out {
        Ok(o) => {
            tables.extend(o.tables);
            o.section
        }
        Err(e) => perf::error_section(id, &e, started.elapsed().as_secs_f64() * 1e3),
    };
    progress(Progress::Section(&section));
    sections.push(section);
}

/// Run `run.kind`: security checks on a dedicated pool of `network.worker_threads` threads,
/// measured sections on the same pool (scaling builds its own pools, the lab network its own
/// tokio runtime). A section that fails is recorded as an error section; the run continues.
pub fn run_eval(run: EvalRun<'_>, mut progress: impl FnMut(Progress<'_>) + Send) -> Result<Results, String> {
    for id in run.only {
        if !security::CHECKS.iter().any(|(c, _)| c == id) {
            return Err(format!(
                "unknown check {id:?}; known: {}",
                security::CHECKS.iter().map(|(c, _)| *c).collect::<Vec<_>>().join(", ")
            ));
        }
    }
    if let Some(id) = &run.run_id
        && !valid_run_id(id)
    {
        return Err(format!("invalid run id {id:?}: use 1..=96 ASCII letters, digits, '.', '_' or '-'"));
    }
    let cfg = run.config;
    let kind = run.kind;
    let threads = worker_threads(cfg);
    let started = Instant::now();
    let mut meta = Metadata::start(kind.as_str(), cfg, run.provenance, run.command_line, threads);
    if let Some(id) = run.run_id {
        meta.run_id = id;
    }
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(|i| format!("qstate-eval-worker-{i}"))
        .build()
        .map_err(|e| e.to_string())?;
    let mut checks = Vec::new();
    let mut tables = Vec::new();
    let mut sections: Vec<Section> = Vec::new();

    if matches!(kind, RunKind::Security | RunKind::All) {
        let ctx = Ctx { cfg, vectors_dir: run.vectors_dir.clone(), registry: run.registry };
        let only = run.only;
        let p = &mut progress;
        let (c, t) = pool.install(|| security::run_suite(&ctx, only, |c| p(Progress::Check(c))));
        checks = c;
        tables.extend(t);
    }

    let pctx = PerfCtx::new(cfg, run.registry);
    let n0 = (cfg.network.nodes, cfg.network.threshold);
    let mut lib_costs: Vec<perf::refresh::LibRefreshCost> = Vec::new();
    let mut net_costs: Option<perf::network::NetworkCosts> = None;
    let mut net_error: Option<String> = None;

    if matches!(kind, RunKind::Bench | RunKind::All) {
        for id in ["sign-verify", "authorization", "scaling"] {
            progress(Progress::Starting(id));
            let t0 = Instant::now();
            let out = match id {
                "sign-verify" => pool.install(|| perf::signing::run(&pctx)),
                "authorization" => pool.install(|| perf::authorization::run(&pctx)),
                _ => perf::scaling::run(&pctx),
            };
            push_section(out, id, t0, &mut sections, &mut tables, &mut progress);
        }
    }
    let refresh_points = match kind {
        RunKind::Bench | RunKind::All => Some(perf::refresh_points(cfg)),
        RunKind::Tradeoff => Some(vec![n0]),
        _ => None,
    };
    if let Some(points) = &refresh_points {
        progress(Progress::Starting("refresh"));
        let t0 = Instant::now();
        let out = pool.install(|| perf::refresh::run(&pctx, points)).map(|(o, c)| {
            lib_costs = c;
            o
        });
        push_section(out, "refresh", t0, &mut sections, &mut tables, &mut progress);
    }
    if matches!(kind, RunKind::Network | RunKind::All) {
        progress(Progress::Starting("network-e2e"));
        let t0 = Instant::now();
        let out = perf::network::e2e(&pctx);
        push_section(out, "network-e2e", t0, &mut sections, &mut tables, &mut progress);
    }
    let net_points = match kind {
        RunKind::Network | RunKind::All => Some(perf::refresh_points(cfg)),
        RunKind::Tradeoff => Some(vec![n0]),
        _ => None,
    };
    if let Some(points) = &net_points {
        progress(Progress::Starting("network-refresh"));
        let t0 = Instant::now();
        let out = perf::network::refresh(&pctx, points).map(|(o, c)| {
            net_costs = c;
            o
        });
        if let Err(e) = &out {
            net_error = Some(e.clone());
        }
        push_section(out, "network-refresh", t0, &mut sections, &mut tables, &mut progress);
    }
    if matches!(kind, RunKind::Tradeoff | RunKind::All) {
        progress(Progress::Starting("tradeoff"));
        let t0 = Instant::now();
        let lib = lib_costs.iter().find(|c| (c.n, c.t) == n0);
        let out = match &net_costs {
            Some(net) => pool.install(|| perf::tradeoff::run(&pctx, net, lib)),
            None => Err(format!(
                "needs the lab refresh and rotation costs at n = {}, which were not measured{}",
                n0.0,
                net_error.as_deref().map_or(String::new(), |e| format!(" ({e})"))
            )),
        };
        push_section(out, "tradeoff", t0, &mut sections, &mut tables, &mut progress);
    }

    meta.finish(started);
    Ok(Results::new(meta, checks, tables).with_sections(sections))
}
