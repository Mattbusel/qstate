//! `network-e2e` and `network-refresh`: measurements on an in-process `qstate-node` lab network
//! (coordinator + `n` node servers in this process, talking real localhost HTTP through the lab's
//! own client, which injects the configured latency, jitter and loss and counts JSON body bytes
//! per message kind at the serialization layer; HTTP headers are not counted).
//!
//! * `network-e2e`: the configured network (refresh timer and rotation cadence as configured) runs
//!   `workload.tx_count` synthetic transactions (or `workload.file`, in the lab's JSONL format)
//!   through the lab's workload runner, as the REST API would. End-to-end authorization latency is
//!   the coordinator's `tx_latency` series (submission to ledger verdict: signing round trip to the
//!   nodes plus ledger application). Rotations and refreshes that fall into the run are included.
//! * `network-refresh`: for each committee size, a lab with the refresh timer off runs
//!   `bench.network_rounds` manual refresh rounds; at the configured size it then runs
//!   `bench.rotations` manual key-set rotations. Bytes per round are traffic deltas.
//!
//! Lab simplifications (plaintext, unauthenticated internal HTTP; every node in one process) are
//! those of `qstate-node` and are stated in the report. CPU and RSS are this whole process.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use qstate_node::config::LabConfig;
use qstate_node::workload::{self, PayloadKind, Source, StartReq};
use qstate_node::{Lab, LabOptions};
use serde_json::Value;

use super::{PerfCtx, SUMMARY_COLS, SectionBuilder, SectionOutput, fmt_bytes, fmt_ms, summary_values};
use crate::config::ScenarioConfig;
use crate::resources::{cores_busy, keep_going};
use crate::results::RawTable;
use crate::stats::Summary;

/// Measured lab costs at one committee size (inputs of the tradeoff section).
#[derive(Clone, Debug, PartialEq)]
pub struct NetworkCosts {
    /// Committee size.
    pub n: u8,
    /// Threshold.
    pub t: u8,
    /// Process CPU time per refresh round (whole committee, one process), ms (`None` if the
    /// rounds did not span the CPU accounting window).
    pub refresh_cpu_ms: Option<f64>,
    /// Bytes on the wire per refresh round (`refresh` category).
    pub refresh_bytes: f64,
    /// Median refresh round latency (coordinator view), ms.
    pub refresh_p50_ms: Option<f64>,
    /// Process CPU time per rotation, ms (None if no rotation was measured).
    pub rotation_cpu_ms: Option<f64>,
    /// Bytes per rotation (`rotation` + `custody` re-deal categories).
    pub rotation_bytes: Option<f64>,
    /// Median rotation latency, ms.
    pub rotation_p50_ms: Option<f64>,
}

/// Lab configuration for this scenario at committee size `(n, t)`.
pub fn lab_config(
    cfg: &ScenarioConfig,
    n: u8,
    t: u8,
    refresh_ms: u64,
    rotation_every: u64,
) -> Result<LabConfig, String> {
    let mut c = LabConfig::default();
    c.network.nodes = n;
    c.network.threshold = t;
    c.network.suite = cfg.network.suite;
    c.network.refresh_interval_ms = refresh_ms;
    c.network.rotation_every_refreshes = rotation_every;
    c.latency.mean_ms = cfg.network.latency.mean_ms;
    c.latency.jitter_ms = cfg.network.latency.jitter_ms;
    c.latency.loss = cfg.network.latency.loss;
    c.latency.max_attempts = cfg.network.latency.max_attempts;
    c.latency.retry_timeout_ms = cfg.network.latency.retry_timeout_ms;
    c.network.sign_fanout = cfg.network.sign_fanout;
    c.adversary.auto_every_refreshes = 0;
    c.resources.worker_threads = crate::worker_threads(cfg);
    c.resources.memory_limit_mb = cfg.network.memory_limit_mb;
    c.validate().map_err(|e| format!("lab network configuration: {e}"))?;
    Ok(c)
}

fn runtime(cfg: &ScenarioConfig) -> Result<tokio::runtime::Runtime, String> {
    // Signing, key generation and reconstruction run on the blocking pool (spawn_blocking): size it
    // too, so `network.worker_threads` bounds the CPU work and not only the async workers.
    let n = crate::worker_threads(cfg);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(n)
        .max_blocking_threads(n)
        .thread_name("qstate-eval-lab")
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))
}

fn options(config: LabConfig) -> LabOptions {
    LabOptions {
        public_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        internal_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        config,
        echo_logs: false,
    }
}

/// Traffic counters by message kind: kind -> (category, [messages, request_bytes, response_bytes,
/// attempts, dropped, failed]).
type Traffic = BTreeMap<String, (String, [u64; 6])>;

fn traffic(metrics: &Value) -> Traffic {
    let mut out = Traffic::new();
    if let Some(m) = metrics["bytes"]["by_kind"].as_object() {
        for (k, v) in m {
            let g = |f: &str| v[f].as_u64().unwrap_or(0);
            out.insert(
                k.clone(),
                (
                    v["category"].as_str().unwrap_or("").to_string(),
                    [g("messages"), g("request_bytes"), g("response_bytes"), g("attempts"), g("dropped"), g("failed")],
                ),
            );
        }
    }
    out
}

fn delta(after: &Traffic, before: &Traffic) -> Traffic {
    after
        .iter()
        .map(|(k, (cat, a))| {
            let b = before.get(k).map(|x| x.1).unwrap_or([0; 6]);
            let mut d = [0u64; 6];
            for i in 0..6 {
                d[i] = a[i].saturating_sub(b[i]);
            }
            (k.clone(), (cat.clone(), d))
        })
        .filter(|(_, (_, d))| d.iter().any(|&x| x > 0))
        .collect()
}

fn category_bytes(t: &Traffic, cats: &[&str]) -> u64 {
    t.values().filter(|(c, _)| cats.contains(&c.as_str())).map(|(_, d)| d[1] + d[2]).sum()
}

fn samples(c: &qstate_node::Coordinator) -> BTreeMap<String, Vec<u64>> {
    let v = c.samples();
    let mut out = BTreeMap::new();
    if let Some(m) = v["series"].as_object() {
        for (k, xs) in m {
            out.insert(
                k.clone(),
                xs.as_array().map(|a| a.iter().filter_map(Value::as_u64).collect()).unwrap_or_default(),
            );
        }
    }
    out
}

/// Raw tables shared by both network sections.
struct Tables {
    prefix: &'static str,
    samples: RawTable,
    traffic: RawTable,
    runs: RawTable,
}

impl Tables {
    fn new(prefix: &'static str) -> Self {
        Tables {
            prefix,
            samples: RawTable::new(
                &format!("{prefix}_samples"),
                "Raw coordinator samples per phase: series name (tx_latency, node_sign, auth_verify, ledger_apply, refresh_round, \
                 refresh_node_compute, rotation, custody_deal, keygen, ...), index, value in microseconds.",
                &["phase", "series", "index", "value_us"],
            ),
            traffic: RawTable::new(
                &format!("{prefix}_traffic"),
                "Per phase and message kind: messages, JSON body bytes on the wire (request, response; headers excluded), \
                 send attempts, simulated drops and failures (deltas over the phase).",
                &[
                    "phase",
                    "kind",
                    "category",
                    "messages",
                    "request_bytes",
                    "response_bytes",
                    "attempts",
                    "dropped",
                    "failed",
                ],
            ),
            runs: RawTable::new(
                &format!("{prefix}_runs"),
                "One row per measured lab phase: shape and injected network conditions, lab setup time, measured wall and process \
                 CPU time (ms), operations run, transaction outcomes, refreshes and rotations during the phase, and the byte \
                 figures the lab coordinator reports from its own counters.",
                &[
                    "phase",
                    "n",
                    "t",
                    "suite",
                    "latency_mean_ms",
                    "latency_jitter_ms",
                    "loss",
                    "refresh_interval_ms",
                    "rotation_every_refreshes",
                    "setup_wall_ms",
                    "wall_ms",
                    "cpu_ms",
                    "operations",
                    "authorized",
                    "rejected",
                    "failed",
                    "refreshes",
                    "rotations",
                    "rotations_deferred",
                    "node_bytes_per_tx",
                    "node_bytes_per_refresh",
                    "node_bytes_per_rotation_excl_tx",
                ],
            ),
        }
    }

    fn add_samples(&mut self, phase: &str, s: &BTreeMap<String, Vec<u64>>, only: Option<&[&str]>) {
        for (series, xs) in s {
            if only.is_some_and(|o| !o.contains(&series.as_str())) {
                continue;
            }
            for (i, x) in xs.iter().enumerate() {
                self.samples.push(vec![phase.into(), series.clone().into(), (i as u64).into(), (*x).into()]);
            }
        }
    }

    fn add_traffic(&mut self, phase: &str, t: &Traffic) {
        for (k, (cat, d)) in t {
            let mut row: Vec<Value> = vec![phase.into(), k.clone().into(), cat.clone().into()];
            row.extend(d.iter().map(|&x| Value::from(x)));
            self.traffic.push(row);
        }
    }
}

/// Fields of one `network_runs` row.
struct RunRow<'a> {
    phase: &'a str,
    cfg: &'a LabConfig,
    setup_ms: f64,
    wall_ms: f64,
    cpu_ms: f64,
    operations: u64,
    outcome: [u64; 3],
    metrics: &'a Value,
}

impl Tables {
    fn add_run(&mut self, r: RunRow<'_>) {
        let c = r.cfg;
        let m = r.metrics;
        let num = |v: &Value| v.as_f64().map_or(Value::Null, Value::from);
        self.runs.push(vec![
            r.phase.into(),
            c.network.nodes.into(),
            c.network.threshold.into(),
            c.network.suite.id().into(),
            c.latency.mean_ms.into(),
            c.latency.jitter_ms.into(),
            c.latency.loss.into(),
            c.network.refresh_interval_ms.into(),
            c.network.rotation_every_refreshes.into(),
            r.setup_ms.into(),
            r.wall_ms.into(),
            r.cpu_ms.into(),
            r.operations.into(),
            r.outcome[0].into(),
            r.outcome[1].into(),
            r.outcome[2].into(),
            m["counters"]["refresh_rounds"].as_u64().unwrap_or(0).into(),
            m["counters"]["rotations"].as_u64().unwrap_or(0).into(),
            m["counters"]["rotations_deferred"].as_u64().unwrap_or(0).into(),
            num(&m["bytes"]["per_transaction"]),
            num(&m["bytes"]["per_refresh"]),
            num(&m["bytes"]["per_rotation_excluding_tx"]),
        ]);
    }
}

fn latency_summary(prefix: &str, samples: &RawTable, phases: &[String]) -> RawTable {
    let mut cols = vec!["phase", "series"];
    cols.extend(SUMMARY_COLS);
    let mut t = RawTable::derived(
        &format!("{prefix}_latency_summary"),
        &format!("Per phase and series: order statistics (nearest rank, ms) of {}.", samples.name),
        &[&samples.name],
        &cols,
    );
    for phase in phases {
        let mut by: BTreeMap<String, Vec<f64>> = BTreeMap::new();
        for r in samples.rows.iter().filter(|r| r[0].as_str() == Some(phase)) {
            if let (Some(s), Some(v)) = (r[1].as_str(), r[3].as_u64()) {
                by.entry(s.to_string()).or_default().push(v as f64 / 1e3);
            }
        }
        for (series, xs) in by {
            let mut row: Vec<Value> = vec![phase.clone().into(), series.into()];
            row.extend(summary_values(Summary::of(&xs)));
            t.push(row);
        }
    }
    t
}

fn series_ms(samples: &RawTable, phase: &str, series: &str) -> Option<Summary> {
    let xs: Vec<f64> = samples
        .rows
        .iter()
        .filter(|r| r[0].as_str() == Some(phase) && r[1].as_str() == Some(series))
        .filter_map(|r| r[3].as_u64())
        .map(|x| x as f64 / 1e3)
        .collect();
    Summary::of(&xs)
}

/// If latency is injected: measure what a `tokio::time::sleep` of the configured mean actually takes
/// on this machine (the lab's delay mechanism; on Windows it rounds up to the OS timer tick).
fn timer_check(
    rt: &tokio::runtime::Runtime,
    cfg: &ScenarioConfig,
    prefix: &str,
    sb: &mut SectionBuilder<'_>,
) -> Option<RawTable> {
    let l = &cfg.network.latency;
    if l.mean_ms <= 0.0 && l.jitter_ms <= 0.0 {
        return None;
    }
    let mut t = RawTable::new(
        &format!("{prefix}_timer_check"),
        "What the lab's latency injection actually waits: tokio::time::sleep of the configured mean, timed with Instant.",
        &["requested_ms", "iteration", "actual_us"],
    );
    let req = Duration::from_secs_f64(l.mean_ms.max(0.0) / 1000.0);
    let xs: Vec<u64> = rt.block_on(async {
        let mut v = Vec::new();
        for _ in 0..20 {
            let t0 = Instant::now();
            tokio::time::sleep(req).await;
            v.push(t0.elapsed().as_micros() as u64);
        }
        v
    });
    for (i, x) in xs.iter().enumerate() {
        t.push(vec![l.mean_ms.into(), (i as u64).into(), (*x).into()]);
    }
    if let Some(s) = Summary::of_us_as_ms(&xs) {
        sb.finding(format!(
            "Injected latency check: a {} ms sleep (the lab's per-leg delay mechanism) took p50 {} (max {}) on this machine; each injected message leg costs about that much, not the configured value.",
            l.mean_ms,
            fmt_ms(s.p50),
            fmt_ms(s.max)
        ));
        sb.metric("injected_delay_actual_p50_ms", s.p50);
    }
    Some(t)
}

/// Configured CPU allocation next to what the section measured; a finding when they disagree.
fn cpu_allocation(sb: &mut SectionBuilder<'_>, cfg: &ScenarioConfig, busy: Option<f64>) {
    let configured = crate::worker_threads(cfg);
    sb.metric("worker_threads_configured", configured as u64);
    if let Some(b) = busy
        && b > configured as f64 * 1.1 + 0.25
    {
        sb.finding(format!(
            "CPU allocation not respected: {b:.2} cores were busy on average with network.worker_threads = {configured} (tokio workers and blocking pool are sized to it, and the qstate-eval binary sizes rayon's global pool to it; other threads of this process, e.g. the HTTP client's resolver or a library run in the same process, are not bounded)."
        ));
    }
}

fn lab_limitations(sb: &mut SectionBuilder<'_>) {
    sb.limitation(
        "Lab network: every node runs in this process and talks plaintext, unauthenticated HTTP over localhost (gap G5 and \
         the lab simplifications in DESIGN.md); latency, jitter and loss are injected by the lab client, not measured on a \
         real network. CPU time and RSS are this whole process (coordinator, every node, the HTTP stack, the sampler thread).",
    );
    sb.limitation(
        "Bytes are JSON request and response bodies at the serialization layer, including resends of dropped attempts; HTTP \
         headers, TCP/IP overhead and TLS (none in the lab) are not counted. A binary encoding would be smaller.",
    );
}

/// `network-e2e`: the configured network runs the configured workload.
pub fn e2e(ctx: &PerfCtx<'_>) -> Result<SectionOutput, String> {
    let cfg = ctx.cfg;
    let (n, t) = (cfg.network.nodes, cfg.network.threshold);
    let mut sb = SectionBuilder::new("network-e2e", &ctx.probe);
    let lab_cfg = lab_config(cfg, n, t, cfg.network.refresh_interval_ms, cfg.network.rotation_every_refreshes)?;
    let source = if cfg.workload.file.is_empty() {
        format!("{} synthetic data transactions of {} bytes", cfg.workload.tx_count, cfg.workload.payload_bytes)
    } else {
        format!("{} transactions cycled from {}", cfg.workload.tx_count, cfg.workload.file)
    };
    sb.method(format!(
        "Lab network {t}-of-{n}, suite {}, refresh every {} ms, rotation every {} refreshes, injected latency mean {} ms \
         +- {} ms jitter, loss {}; workload: {source}, submitted one after another{} through the lab's workload runner \
         (the same code as POST /api/v1/workload/start).",
        cfg.network.suite,
        cfg.network.refresh_interval_ms,
        cfg.network.rotation_every_refreshes,
        cfg.network.latency.mean_ms,
        cfg.network.latency.jitter_ms,
        cfg.network.latency.loss,
        if cfg.workload.rate_per_s > 0 { format!(" at {} per second", cfg.workload.rate_per_s) } else { " as fast as they are authorized".into() },
    ));
    sb.method(
        "tx_latency = submission to ledger verdict on the coordinator (signing requests to the nodes, their authorizations \
         back, verification of each, Ledger::apply). Throughput = authorized transactions / wall time of the whole workload.",
    );
    sb.method(format!(
        "Signing fan-out: {}. node_sign and auth_verify samples cover the authorizations the coordinator received before it \
         had t valid ones; with fan-out `all` the remaining nodes still sign, so CPU per transaction includes up to n \
         signatures while bytes count the delivered messages.",
        match lab_cfg.network.sign_fanout {
            qstate_node::config::SignFanout::All => "all (the lab default: every alive node is asked to sign; the first t valid authorizations are used)",
            qstate_node::config::SignFanout::Threshold => "threshold (exactly t nodes are asked)",
        }
    ));
    let rt = runtime(cfg)?;
    let probe = &ctx.probe;
    let mut tables = Tables::new("network_e2e");
    // (metrics, samples, [submitted, authorized, rejected, failed], setup ms, wall ms, cpu ms)
    type E2e = (Value, BTreeMap<String, Vec<u64>>, [u64; 4], f64, f64, f64);
    let result: Result<E2e, String> = rt.block_on(async {
        let t0 = Instant::now();
        let lab = Lab::start(options(lab_cfg.clone())).await?;
        let setup_ms = t0.elapsed().as_secs_f64() * 1e3;
        let c = lab.coordinator.clone();
        let run = async {
            let source = if cfg.workload.file.is_empty() {
                Source::Synthetic
            } else {
                let text =
                    std::fs::read_to_string(&cfg.workload.file).map_err(|e| format!("{}: {e}", cfg.workload.file))?;
                workload::upload(&c, &text).map_err(|e| format!("{}: {}", cfg.workload.file, e.message))?;
                Source::Uploaded
            };
            let req = StartReq {
                source,
                count: cfg.workload.tx_count,
                rate_per_s: cfg.workload.rate_per_s as f64,
                payload: PayloadKind::Data,
                amount: 1,
                payload_bytes: cfg.workload.payload_bytes,
            };
            let deadline = Duration::from_secs(60 + 60 * cfg.workload.tx_count);
            let (cpu0, _) = probe.sample();
            let t1 = Instant::now();
            workload::start(&c, req).map_err(|e| e.message)?;
            let status = loop {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let s = workload::status(&c);
                if !s.running {
                    break s;
                }
                if t1.elapsed() > deadline {
                    workload::stop(&c);
                    return Err(format!("workload did not finish within {} s", deadline.as_secs()));
                }
            };
            let wall_ms = t1.elapsed().as_secs_f64() * 1e3;
            let (cpu1, _) = probe.sample();
            let metrics = c.metrics_view().await;
            let s = samples(&c);
            Ok((
                metrics,
                s,
                [status.submitted, status.authorized, status.rejected, status.failed],
                setup_ms,
                wall_ms,
                cpu1.saturating_sub(cpu0) as f64,
            ))
        }
        .await;
        if let Some(reg) = ctx.registry {
            for (_, s) in lab.secret_snapshot() {
                reg.register(&s);
            }
        }
        lab.shutdown().await;
        run
    });
    let timer = timer_check(&rt, cfg, "network_e2e", &mut sb);
    rt.shutdown_timeout(Duration::from_secs(2));
    let (metrics, s, counts, setup_ms, wall_ms, cpu_ms) = result?;
    let phase = "e2e".to_string();
    tables.add_samples(&phase, &s, None);
    let tr = traffic(&metrics);
    tables.add_traffic(&phase, &tr);
    tables.add_run(RunRow {
        phase: &phase,
        cfg: &lab_cfg,
        setup_ms,
        wall_ms,
        cpu_ms,
        operations: counts[0],
        outcome: [counts[1], counts[2], counts[3]],
        metrics: &metrics,
    });

    let lat = latency_summary(tables.prefix, &tables.samples, std::slice::from_ref(&phase));
    let tx = series_ms(&tables.samples, &phase, "tx_latency");
    let tput = if wall_ms > 0.0 { counts[1] as f64 / (wall_ms / 1e3) } else { 0.0 };
    let bytes_tx = metrics["bytes"]["per_transaction"].as_f64();
    let refreshes = metrics["counters"]["refresh_rounds"].as_u64().unwrap_or(0);
    let rotations = metrics["counters"]["rotations"].as_u64().unwrap_or(0);
    let mut cost = RawTable::derived(
        "network_e2e_summary",
        "From network_e2e_runs, network_e2e_traffic and network_e2e_samples: workload outcome, throughput, tail latency, \
         bytes per transaction, and process CPU over the whole workload (refreshes and rotations that ran meanwhile \
         included) per authorized transaction.",
        &["network_e2e_runs", "network_e2e_traffic", "network_e2e_samples"],
        &[
            "n",
            "t",
            "submitted",
            "authorized",
            "rejected",
            "failed",
            "wall_s",
            "authorized_per_s",
            "tx_latency_p50_ms",
            "tx_latency_p95_ms",
            "tx_latency_p99_ms",
            "tx_latency_max_ms",
            "tx_bytes_total",
            "bytes_per_tx_node_counters",
            "cpu_ms_per_authorized_tx",
            "cores_busy",
            "refreshes_during_run",
            "rotations_during_run",
        ],
    );
    let txb = category_bytes(&tr, &["tx"]);
    cost.push(vec![
        n.into(),
        t.into(),
        counts[0].into(),
        counts[1].into(),
        counts[2].into(),
        counts[3].into(),
        (wall_ms / 1e3).into(),
        tput.into(),
        tx.map_or(Value::Null, |x| x.p50.into()),
        tx.map_or(Value::Null, |x| x.p95.into()),
        tx.map_or(Value::Null, |x| x.p99.into()),
        tx.map_or(Value::Null, |x| x.max.into()),
        txb.into(),
        bytes_tx.map_or(Value::Null, Value::from),
        if counts[1] > 0 && cores_busy(cpu_ms, wall_ms).is_some() {
            Value::from(cpu_ms / counts[1] as f64)
        } else {
            Value::Null
        },
        cores_busy(cpu_ms, wall_ms).map_or(Value::Null, Value::from),
        refreshes.into(),
        rotations.into(),
    ]);
    if let Some(x) = tx {
        sb.finding(format!(
            "{} of {} transactions authorized ({} rejected, {} failed) in {:.1} s: {:.2} authorized/s; end-to-end authorization \
             latency p50 {}, p95 {}, p99 {}, max {}.",
            counts[1],
            counts[0],
            counts[2],
            counts[3],
            wall_ms / 1e3,
            tput,
            fmt_ms(x.p50),
            fmt_ms(x.p95),
            fmt_ms(x.p99),
            fmt_ms(x.max)
        ));
        sb.metric("tx_latency_p50_ms", x.p50);
        sb.metric("tx_latency_p95_ms", x.p95);
        sb.metric("tx_latency_p99_ms", x.p99);
        sb.metric("tx_latency_max_ms", x.max);
    }
    if let Some(b) = bytes_tx {
        sb.finding(format!(
            "{} on the wire per transaction (signing requests and authorizations, JSON bodies); {refreshes} refresh rounds and \
             {rotations} rotations ran during the workload and are included in the latency samples they delayed.",
            fmt_bytes(b)
        ));
        sb.metric("bytes_per_tx", b);
    }
    sb.metric("authorized_per_s", tput);
    sb.metric("authorized", counts[1]);
    sb.metric("submitted", counts[0]);
    sb.metric("cores_busy", cores_busy(cpu_ms, wall_ms).map_or(Value::Null, Value::from));
    cpu_allocation(&mut sb, cfg, cores_busy(cpu_ms, wall_ms));
    if counts[1] < counts[0] {
        sb.finding(format!("{} transactions were not authorized; see network_e2e_runs.", counts[0] - counts[1]));
    }
    lab_limitations(&mut sb);
    sb.table(tables.samples);
    sb.table(tables.traffic);
    sb.table(tables.runs);
    if let Some(t) = timer {
        sb.table(t);
    }
    sb.table(lat);
    sb.table(cost);
    Ok(sb.finish(format!(
        "Lab network {t}-of-{n} ({}): {} of {} transactions authorized end to end.",
        cfg.network.suite, counts[1], counts[0]
    )))
}

/// Measured refresh rounds at one committee size.
struct RefreshPoint {
    n: u8,
    t: u8,
    rounds: u64,
    cpu: Option<f64>,
    bytes: f64,
    msgs: f64,
    lat: Option<Summary>,
}

/// `network-refresh`: refresh rounds per committee size in `points`, plus rotations at the
/// configured size. Returns the section and the costs at the configured size.
pub fn refresh(ctx: &PerfCtx<'_>, points: &[(u8, u8)]) -> Result<(SectionOutput, Option<NetworkCosts>), String> {
    let cfg = ctx.cfg;
    let (n0, t0) = (cfg.network.nodes, cfg.network.threshold);
    let rounds = cfg.bench.network_rounds;
    let rotations = cfg.bench.rotations;
    let mut sb = SectionBuilder::new("network-refresh", &ctx.probe);
    sb.method(format!(
        "For each committee size: a lab network (suite {}, refresh timer off, automatic rotation off, injected latency mean {} \
         ms +- {} ms, loss {}) runs at least {rounds} manual refresh rounds (deal, validate on every dealer, commit; node to \
         node contributions). At n = {n0} it then runs at least {rotations} manual key-set rotations (prepare on every node, \
         rotation transaction signed by t current keys and applied to the ledger, commit, custody re-deal). Both loops \
         continue until they span bench.cpu_window_ms = {} ms (rotations at most 10x the minimum), so the process CPU \
         time per operation is above the OS accounting granularity. The lab signs rotation transactions with its default \
         fan-out (every alive node is asked to sign; the first t valid authorizations are used), so CPU per rotation \
         includes up to n signatures plus n key generations.",
        cfg.network.suite,
        cfg.network.latency.mean_ms,
        cfg.network.latency.jitter_ms,
        cfg.network.latency.loss,
        cfg.bench.cpu_window_ms
    ));
    sb.method(
        "refresh_round = one round as the coordinator sees it; refresh_node_compute = slowest node's compute within a round. \
         Bytes per round = refresh-category traffic over the rounds / rounds; bytes per rotation = rotation + custody \
         (re-deal) traffic / rotations. CPU per operation = process CPU time over the loop / operations.",
    );
    let rt = runtime(cfg)?;
    let probe = &ctx.probe;
    let mut tables = Tables::new("network_refresh");
    let mut costs = None;
    let mut phases = Vec::new();
    let mut per_n: Vec<RefreshPoint> = Vec::new();
    // (rotations, cpu per rotation, bytes per rotation, latency)
    let mut rot: Option<(u64, Option<f64>, f64, Option<Summary>)> = None;
    let window = cfg.bench.cpu_window_ms;
    for &(n, t) in points {
        let lab_cfg = lab_config(cfg, n, t, 0, 0)?;
        type Phase = (String, BTreeMap<String, Vec<u64>>, Traffic, f64, f64, u64, Value);
        let result: Result<(f64, Phase, Option<Phase>), String> = rt.block_on(async {
            let s0 = Instant::now();
            let lab = Lab::start(options(lab_cfg.clone())).await?;
            let setup_ms = s0.elapsed().as_secs_f64() * 1e3;
            let c = lab.coordinator.clone();
            let run = async {
                let before = traffic(&c.metrics_view().await);
                let (cpu0, _) = probe.sample();
                let t1 = Instant::now();
                let mut done = 0u64;
                while keep_going(done, rounds, 1_000_000, t1, window) {
                    c.refresh("bench").await.map_err(|e| format!("refresh round (n = {n}): {}", e.message))?;
                    done += 1;
                }
                let wall = t1.elapsed().as_secs_f64() * 1e3;
                let (cpu1, _) = probe.sample();
                let m = c.metrics_view().await;
                let after = traffic(&m);
                let mut s = samples(&c);
                s.retain(|k, _| k == "refresh_round" || k == "refresh_node_compute");
                let ref_phase = (
                    format!("refresh-n{n}"),
                    s,
                    delta(&after, &before),
                    wall,
                    cpu1.saturating_sub(cpu0) as f64,
                    done,
                    m,
                );
                let mut rot_phase = None;
                if n == n0 && rotations > 0 {
                    let before = after;
                    let (cpu0, _) = probe.sample();
                    let t2 = Instant::now();
                    let mut done = 0u64;
                    while keep_going(done, rotations, rotations.saturating_mul(10), t2, window) {
                        c.rotate("bench").await.map_err(|e| format!("rotation (n = {n}): {}", e.message))?;
                        done += 1;
                    }
                    let wall = t2.elapsed().as_secs_f64() * 1e3;
                    let (cpu1, _) = probe.sample();
                    let m = c.metrics_view().await;
                    let after = traffic(&m);
                    let mut s = samples(&c);
                    s.retain(|k, _| k == "rotation");
                    rot_phase = Some((
                        format!("rotation-n{n}"),
                        s,
                        delta(&after, &before),
                        wall,
                        cpu1.saturating_sub(cpu0) as f64,
                        done,
                        m,
                    ));
                }
                Ok((ref_phase, rot_phase))
            }
            .await;
            if let Some(reg) = ctx.registry {
                for (_, s) in lab.secret_snapshot() {
                    reg.register(&s);
                }
            }
            lab.shutdown().await;
            run.map(|(a, b)| (setup_ms, a, b))
        });
        let (setup_ms, rp, rotp) = result?;
        for (i, ph) in std::iter::once(rp).chain(rotp).enumerate() {
            let (phase, s, tr, wall, cpu, ops, m) = ph;
            tables.add_samples(&phase, &s, None);
            tables.add_traffic(&phase, &tr);
            tables.add_run(RunRow {
                phase: &phase,
                cfg: &lab_cfg,
                setup_ms: if i == 0 { setup_ms } else { 0.0 },
                wall_ms: wall,
                cpu_ms: cpu,
                operations: ops,
                outcome: [0, 0, 0],
                metrics: &m,
            });
            if i == 0 {
                let bytes = category_bytes(&tr, &["refresh"]) as f64 / ops.max(1) as f64;
                let msgs = tr.values().filter(|(c, _)| c == "refresh").map(|(_, d)| d[0]).sum::<u64>() as f64
                    / ops.max(1) as f64;
                let lat = series_ms(&tables.samples, &phase, "refresh_round");
                let cpu_per = cores_busy(cpu, wall).map(|_| cpu / ops.max(1) as f64);
                per_n.push(RefreshPoint { n, t, rounds: ops, cpu: cpu_per, bytes, msgs, lat });
            } else {
                let bytes = category_bytes(&tr, &["rotation", "custody"]) as f64 / ops.max(1) as f64;
                let cpu_per = cores_busy(cpu, wall).map(|_| cpu / ops.max(1) as f64);
                rot = Some((ops, cpu_per, bytes, series_ms(&tables.samples, &phase, "rotation")));
            }
            phases.push(phase);
        }
    }
    let timer = timer_check(&rt, cfg, "network_refresh", &mut sb);
    rt.shutdown_timeout(Duration::from_secs(2));
    if let Some(t) = timer {
        sb.table(t);
    }

    let lat = latency_summary(tables.prefix, &tables.samples, &phases);
    let mut cols = vec!["n", "t", "rounds"];
    cols.extend(SUMMARY_COLS);
    cols.extend(["bytes_per_round", "messages_per_round", "cpu_ms_per_round"]);
    let mut sum = RawTable::derived(
        "network_refresh_summary",
        "Per committee size: refresh round latency order statistics (ms), bytes and messages per round, process CPU per round.",
        &["network_refresh_samples", "network_refresh_traffic", "network_refresh_runs"],
        &cols,
    );
    for RefreshPoint { n, t, rounds: done, cpu, bytes, msgs, lat: l } in &per_n {
        let mut row: Vec<Value> = vec![(*n).into(), (*t).into(), (*done).into()];
        row.extend(summary_values(*l));
        row.extend([Value::from(*bytes), Value::from(*msgs), cpu.map_or(Value::Null, Value::from)]);
        sum.push(row);
        if let Some(l) = l {
            sb.finding(format!(
                "n = {n}, t = {t}: refresh round p50 {} (p99 {}) over {done} rounds, {} and {msgs:.0} messages per round, {} process CPU per round.",
                fmt_ms(l.p50),
                fmt_ms(l.p99),
                fmt_bytes(*bytes),
                cpu.map_or("no".to_string(), |c| format!("{c:.2} ms"))
            ));
        }
        if *n == n0 {
            costs = Some(NetworkCosts {
                n: *n,
                t: *t,
                refresh_cpu_ms: *cpu,
                refresh_bytes: *bytes,
                refresh_p50_ms: l.map(|x| x.p50),
                rotation_cpu_ms: rot.as_ref().and_then(|r| r.1),
                rotation_bytes: rot.as_ref().map(|r| r.2),
                rotation_p50_ms: rot.as_ref().and_then(|r| r.3.map(|x| x.p50)),
            });
            sb.metric("refresh_bytes_per_round", *bytes);
            sb.metric("refresh_cpu_ms_per_round", cpu.map_or(Value::Null, Value::from));
            if let Some(l) = l {
                sb.metric("refresh_p50_ms", l.p50);
            }
        }
    }
    if let Some((done, cpu, bytes, l)) = &rot {
        let mut rt_tbl = RawTable::derived(
            "network_rotation_summary",
            "Key-set rotations at the configured committee size: latency order statistics (ms), bytes (rotation + custody \
             re-deal) and process CPU per rotation.",
            &["network_refresh_samples", "network_refresh_traffic", "network_refresh_runs"],
            &{
                let mut c = vec!["n", "t", "rotations"];
                c.extend(SUMMARY_COLS);
                c.extend(["bytes_per_rotation", "cpu_ms_per_rotation"]);
                c
            },
        );
        let mut row: Vec<Value> = vec![n0.into(), t0.into(), (*done).into()];
        row.extend(summary_values(*l));
        row.extend([Value::from(*bytes), cpu.map_or(Value::Null, Value::from)]);
        rt_tbl.push(row);
        if let Some(l) = l {
            sb.finding(format!(
                "Key-set rotation at n = {n0}, t = {t0} ({done} rotations): p50 {} (max {}), {} per rotation including the custody \
                 re-deal, {} process CPU per rotation.",
                fmt_ms(l.p50),
                fmt_ms(l.max),
                fmt_bytes(*bytes),
                cpu.map_or("no".to_string(), |c| format!("{c:.1} ms"))
            ));
            sb.metric("rotation_p50_ms", l.p50);
        }
        sb.metric("rotation_bytes", *bytes);
        sb.metric("rotation_cpu_ms", cpu.map_or(Value::Null, Value::from));
        sb.table(rt_tbl);
    }
    lab_limitations(&mut sb);
    sb.table(tables.samples);
    sb.table(tables.traffic);
    sb.table(tables.runs);
    sb.table(lat);
    sb.table(sum);
    let sizes: Vec<String> = points.iter().map(|(n, t)| format!("{t}-of-{n}")).collect();
    Ok((
        sb.finish(format!(
            "Lab refresh rounds for committees {}; {rotations} rotation(s) at {t0}-of-{n0}.",
            sizes.join(", ")
        )),
        costs,
    ))
}
