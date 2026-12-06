//! Performance harness (EVAL_DESIGN.md "Performance harness"): every number is computed from raw
//! samples recorded in the same run, and every raw table is exported (JSON and CSV).
//!
//! Sections (each a [`Section`] with raw sample tables and summary tables derived from them):
//!
//! * `sign-verify` ([`signing`]): sign / verify latency with a static key and with an evolving key
//!   of the same suite (key evolution and public-key decoding measured separately), for the
//!   configured suite plus `bench.compare_suites`.
//! * `authorization` ([`authorization`]): one transaction authorized and applied through the real
//!   `qstate::chain::Ledger`, conventional static single key (1-of-1) vs qstate `t`-of-`n`, same suite.
//! * `scaling` ([`scaling`]): multicore scaling of batch signing AND batch verification over
//!   `bench.threads`, each thread count in its own dedicated rayon pool.
//! * `refresh` ([`refresh`]): custody refresh round latency and CPU time vs committee size (library).
//! * `network-e2e` and `network-refresh` ([`network`]): an in-process `qstate-node` lab network over
//!   localhost HTTP with the configured latency, jitter and loss: end-to-end authorization latency,
//!   throughput, bytes per transaction / refresh / rotation (counted at the serialization layer).
//! * `tradeoff` ([`tradeoff`]): for each refresh interval, the compromise window from the simulator
//!   (converted to time) next to the measured refresh and rotation overhead per hour.
//!
//! Timing caveats are stated in every report: the machine may be shared, process CPU time is
//! process-wide, the RSS peak is sampled, and the binary's counting allocator adds a small cost
//! to every allocation.

pub mod authorization;
pub mod network;
pub mod refresh;
pub mod scaling;
pub mod signing;
pub mod tradeoff;

use std::collections::BTreeMap;
use std::time::Instant;

use qstate::keys::MasterSeed;
use rand::rngs::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::config::ScenarioConfig;
use crate::resources::{Meter, ProcessProbe};
use crate::results::{HONESTY_LABEL, PhaseUsage, RawTable, Section};
use crate::security::SecretRegistry;
use crate::stats::Summary;

/// Every measured section, in report order: `(id, title, category)`.
pub const SECTIONS: [(&str, &str, &str); 7] = [
    ("sign-verify", "Sign and verify latency: static key vs evolving key", "bench"),
    ("authorization", "Transaction authorization: static single key vs qstate t-of-n", "bench"),
    ("scaling", "Multicore scaling of signing and verification", "bench"),
    ("refresh", "Custody refresh round vs committee size (library)", "bench"),
    ("network-e2e", "Lab network: end-to-end transaction authorization", "network"),
    ("network-refresh", "Lab network: refresh rounds vs committee size, and key-set rotations", "network"),
    ("tradeoff", "Security-performance tradeoff vs refresh interval", "tradeoff"),
];

/// What every section gets.
pub struct PerfCtx<'a> {
    /// The scenario.
    pub cfg: &'a ScenarioConfig,
    /// Test hook: every secret the harness creates is registered here.
    pub registry: Option<&'a SecretRegistry>,
    /// This process's CPU / RSS probe.
    pub probe: ProcessProbe,
}

impl<'a> PerfCtx<'a> {
    /// Context for `cfg`.
    pub fn new(cfg: &'a ScenarioConfig, registry: Option<&'a SecretRegistry>) -> Self {
        PerfCtx { cfg, registry, probe: ProcessProbe::new() }
    }

    /// Record a secret with the test hook (no-op otherwise).
    pub fn register(&self, secret: &[u8]) {
        if let Some(r) = self.registry {
            r.register(secret);
        }
    }

    /// Reproducible ChaCha20 stream for `label`, keyed by the scenario seed:
    /// `SHAKE256("qstate/v1/eval-bench-rng", LE64(seed), label)`. Keys and hedging randomness of
    /// the benchmarks come from here, so a run repeats the same work (ML-DSA's rejection loop makes
    /// signing time depend on the randomness).
    pub fn rng(&self, label: &str) -> ChaCha20Rng {
        let mut key = Zeroizing::new([0u8; 32]);
        qstate::hash::shake256_ds(
            "eval-bench-rng",
            &[&self.cfg.adversary.seed.to_le_bytes(), label.as_bytes()],
            key.as_mut_slice(),
        );
        ChaCha20Rng::from_seed(*key)
    }

    /// A fresh master seed from `rng` (registered).
    pub fn seed(&self, rng: &mut ChaCha20Rng) -> Result<MasterSeed, String> {
        let s = MasterSeed::from_rng(rng).map_err(|e| e.to_string())?;
        self.register(s.expose_secret());
        Ok(s)
    }

    /// `count` distinct public 64-byte benchmark messages (the size of a transaction sighash):
    /// `SHAKE256("qstate/v1/eval-bench-msg", label, LE64(i))`.
    pub fn messages(&self, label: &str, count: usize) -> Vec<[u8; 64]> {
        (0..count)
            .map(|i| {
                let mut m = [0u8; 64];
                qstate::hash::shake256_ds("eval-bench-msg", &[label.as_bytes(), &(i as u64).to_le_bytes()], &mut m);
                m
            })
            .collect()
    }

    /// Warm-up and measured iteration counts.
    pub fn iterations(&self) -> (usize, usize) {
        (self.cfg.bench.warmup as usize, self.cfg.bench.iterations as usize)
    }
}

/// A finished section and the tables it recorded.
pub struct SectionOutput {
    /// The section.
    pub section: Section,
    /// Its raw and summary tables.
    pub tables: Vec<RawTable>,
}

/// Builder used by the sections.
pub(crate) struct SectionBuilder<'p> {
    id: &'static str,
    title: &'static str,
    category: &'static str,
    simulated: bool,
    method: Vec<String>,
    findings: Vec<String>,
    limitations: Vec<String>,
    metrics: BTreeMap<String, Value>,
    tables: Vec<RawTable>,
    meter: Option<Meter<'p>>,
    started: Instant,
}

impl<'p> SectionBuilder<'p> {
    /// Start a section (and its resource meter).
    pub(crate) fn new(id: &'static str, probe: &'p ProcessProbe) -> Self {
        let (title, category) = SECTIONS.iter().find(|(i, _, _)| *i == id).map_or((id, "bench"), |(_, t, c)| (*t, *c));
        SectionBuilder {
            id,
            title,
            category,
            simulated: false,
            method: Vec::new(),
            findings: Vec::new(),
            limitations: Vec::new(),
            metrics: BTreeMap::new(),
            tables: Vec::new(),
            meter: Some(Meter::start(probe)),
            started: Instant::now(),
        }
    }

    pub(crate) fn simulated(&mut self) {
        self.simulated = true;
    }

    pub(crate) fn method(&mut self, line: impl Into<String>) {
        self.method.push(line.into());
    }

    pub(crate) fn finding(&mut self, line: impl Into<String>) {
        self.findings.push(line.into());
    }

    pub(crate) fn limitation(&mut self, line: impl Into<String>) {
        self.limitations.push(line.into());
    }

    pub(crate) fn metric(&mut self, key: &str, v: impl Into<Value>) {
        self.metrics.insert(key.to_string(), v.into());
    }

    pub(crate) fn table(&mut self, t: RawTable) {
        self.tables.push(t);
    }

    pub(crate) fn finish(mut self, summary: impl Into<String>) -> SectionOutput {
        let usage = self.meter.take().map(|m| m.finish()).unwrap_or_default();
        let section = Section {
            id: self.id.into(),
            title: self.title.into(),
            category: self.category.into(),
            simulated_attack: self.simulated,
            label: self.simulated.then(|| HONESTY_LABEL.to_string()),
            summary: summary.into(),
            method: self.method,
            findings: self.findings,
            limitations: self.limitations,
            metrics: self.metrics,
            summary_tables: self.tables.iter().filter(|t| !t.is_raw()).map(|t| t.name.clone()).collect(),
            raw_tables: self.tables.iter().filter(|t| t.is_raw()).map(|t| t.name.clone()).collect(),
            usage,
            error: None,
            duration_ms: self.started.elapsed().as_secs_f64() * 1e3,
        };
        SectionOutput { section, tables: self.tables }
    }
}

/// A section that could not complete: no measurements, the error as its summary.
pub fn error_section(id: &str, error: &str, duration_ms: f64) -> Section {
    let (title, category) = SECTIONS.iter().find(|(i, _, _)| *i == id).map_or((id, "bench"), |(_, t, c)| (*t, *c));
    Section {
        id: id.into(),
        title: title.into(),
        category: category.into(),
        simulated_attack: id == "tradeoff",
        label: (id == "tradeoff").then(|| HONESTY_LABEL.to_string()),
        summary: format!("the section could not complete: {error}"),
        method: Vec::new(),
        findings: Vec::new(),
        limitations: Vec::new(),
        metrics: BTreeMap::new(),
        summary_tables: Vec::new(),
        raw_tables: Vec::new(),
        usage: PhaseUsage::default(),
        error: Some(error.to_string()),
        duration_ms,
    }
}

/// Committee sizes `(n, t)` for the refresh-vs-n measurements: `bench.refresh_nodes` (or, if
/// empty, 3, 5, 9, 17, 33 and the configured `n`), each with `t = ceil(n * t_cfg / n_cfg)`
/// clamped to `1..=n` (the configured pair keeps its own `t`). Sorted by `n`, deduplicated.
pub fn refresh_points(cfg: &ScenarioConfig) -> Vec<(u8, u8)> {
    let (n0, t0) = (cfg.network.nodes, cfg.network.threshold);
    let mut ns: Vec<u8> =
        if cfg.bench.refresh_nodes.is_empty() { vec![3, 5, 9, 17, 33] } else { cfg.bench.refresh_nodes.clone() };
    ns.push(n0);
    ns.sort_unstable();
    ns.dedup();
    ns.into_iter()
        .filter(|&n| n >= 1)
        .map(|n| {
            if n == n0 {
                (n, t0)
            } else {
                let t = (n as u64 * t0 as u64).div_ceil(n0 as u64).clamp(1, n as u64) as u8;
                (n, t)
            }
        })
        .collect()
}

/// Standard summary columns appended after the key columns of a summary table.
pub(crate) const SUMMARY_COLS: [&str; 7] = ["count", "mean_ms", "p50_ms", "p95_ms", "p99_ms", "max_ms", "min_ms"];

/// The [`SUMMARY_COLS`] values of `s` (nulls for no samples).
pub(crate) fn summary_values(s: Option<Summary>) -> Vec<Value> {
    match s {
        Some(s) => vec![
            (s.count as u64).into(),
            s.mean.into(),
            s.p50.into(),
            s.p95.into(),
            s.p99.into(),
            s.max.into(),
            s.min.into(),
        ],
        None => vec![0u64.into(), Value::Null, Value::Null, Value::Null, Value::Null, Value::Null, Value::Null],
    }
}

/// Nanoseconds of a duration (saturating).
pub(crate) fn ns(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// Format a millisecond value for findings (3 significant decimals below 10 ms).
pub(crate) fn fmt_ms(x: f64) -> String {
    if x >= 100.0 {
        format!("{x:.1} ms")
    } else if x >= 10.0 {
        format!("{x:.2} ms")
    } else {
        format!("{x:.3} ms")
    }
}

/// Human byte count.
pub(crate) fn fmt_bytes(b: f64) -> String {
    if b >= 1024.0 * 1024.0 {
        format!("{:.2} MiB", b / (1024.0 * 1024.0))
    } else if b >= 1024.0 {
        format!("{:.1} KiB", b / 1024.0)
    } else {
        format!("{b:.0} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_points_scale_t_with_n() {
        let c = ScenarioConfig::default(); // 3-of-5
        assert_eq!(refresh_points(&c), vec![(3, 2), (5, 3), (9, 6), (17, 11), (33, 20)]);
        let mut c = ScenarioConfig::default();
        c.bench.refresh_nodes = vec![7, 2];
        assert_eq!(refresh_points(&c), vec![(2, 2), (5, 3), (7, 5)]);
    }

    #[test]
    fn messages_are_distinct_and_reproducible() {
        let c = ScenarioConfig::default();
        let ctx = PerfCtx::new(&c, None);
        let a = ctx.messages("x", 4);
        let b = ctx.messages("x", 4);
        assert_eq!(a, b);
        assert_ne!(a[0], a[1]);
        assert_ne!(ctx.messages("y", 1)[0], a[0]);
    }
}
