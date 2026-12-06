//! The security suite: every check of EVAL_DESIGN.md "Security suite" as a named check returning
//! PASS / FAIL / BOUNDARY with evidence, driven entirely by the scenario configuration.
//!
//! Every adversary check is a simulated operational attack on a classical computer (stealing,
//! replaying, forging or corrupting state through the real library objects); none performs any
//! cryptanalysis. Secret material created by a check (seeds, shares, salts, custody secrets) stays
//! inside the check: results hold only counts, booleans, epochs, timings and public fingerprints.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Instant;

use qstate::SignatureSuite;
use qstate::keys::MasterSeed;
use rand::rngs::ChaCha20Rng;
use rand_core::SeedableRng;
use rayon::prelude::*;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::config::ScenarioConfig;
use crate::results::{CheckResult, HONESTY_LABEL, RawTable, Status};

mod adversary;
mod conformance;
mod custody;
mod ledger;
pub mod model;

/// Every check, in report order: `(id, title)`.
pub const CHECKS: [(&str, &str); 11] = [
    ("primitive-conformance", "NIST ACVP conformance of ML-DSA and SLH-DSA"),
    ("adaptive-adversary", "Adaptive mobile adversary over time"),
    ("threshold-compromise", "Simultaneous threshold compromise (k = t-1, t, t+1)"),
    ("compromise-window", "Compromise window vs refresh frequency"),
    ("share-combination", "Combining historical and current shares"),
    ("memory-exposure", "Memory exposure of a node's live state"),
    ("malicious-dealer", "Malicious refresh dealer"),
    ("replay", "Replay attacks on the ledger"),
    ("equivocating-signer", "Equivocating signer"),
    ("junk-authorization", "Junk authorizations"),
    ("node-failures", "Node failures, liveness and recovery"),
];

/// Test hook: collects every secret a check creates, so a test can prove none reaches any output.
/// Holds copies of secrets (zeroized on drop); never enabled outside tests.
#[derive(Default)]
pub struct SecretRegistry {
    items: Mutex<Vec<Zeroizing<Vec<u8>>>>,
}

impl SecretRegistry {
    /// Record a secret.
    pub fn register(&self, secret: &[u8]) {
        if let Ok(mut v) = self.items.lock() {
            v.push(Zeroizing::new(secret.to_vec()));
        }
    }

    /// Visit every registered secret.
    pub fn for_each(&self, mut f: impl FnMut(&[u8])) {
        if let Ok(v) = self.items.lock() {
            for s in v.iter() {
                f(s);
            }
        }
    }

    /// Number of registered secrets.
    pub fn len(&self) -> usize {
        self.items.lock().map(|v| v.len()).unwrap_or(0)
    }

    /// True if nothing was registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What every check gets.
pub struct Ctx<'a> {
    /// The scenario.
    pub cfg: &'a ScenarioConfig,
    /// ACVP vector directory (`None`: not found).
    pub vectors_dir: Option<PathBuf>,
    /// Test hook (see [`SecretRegistry`]).
    pub registry: Option<&'a SecretRegistry>,
}

impl Ctx<'_> {
    /// The configured suite.
    pub fn suite(&self) -> SignatureSuite {
        self.cfg.network.suite
    }

    /// Record a secret with the test hook (no-op otherwise).
    pub fn register(&self, secret: &[u8]) {
        if let Some(r) = self.registry {
            r.register(secret);
        }
    }

    /// A reproducible ChaCha20 stream for `label`, keyed by the scenario seed:
    /// `SHAKE256("qstate/v1/eval-check-rng", LE64(seed), label)`.
    pub fn rng(&self, label: &str) -> ChaCha20Rng {
        let mut key = Zeroizing::new([0u8; 32]);
        qstate::hash::shake256_ds(
            "eval-check-rng",
            &[&self.cfg.adversary.seed.to_le_bytes(), label.as_bytes()],
            key.as_mut_slice(),
        );
        ChaCha20Rng::from_seed(*key)
    }

    /// `count` fresh seeds (registered) and the keys of the configured suite derived from them.
    pub fn keys(&self, label: &str, count: usize) -> qstate::Result<(Vec<MasterSeed>, Vec<qstate::HybridSecretKey>)> {
        let mut rng = self.rng(label);
        let seeds: Vec<MasterSeed> =
            (0..count).map(|_| MasterSeed::from_rng(&mut rng)).collect::<qstate::Result<_>>()?;
        for s in &seeds {
            self.register(s.expose_secret());
        }
        let suite = self.suite();
        let keys = seeds.par_iter().map(|s| qstate::HybridSecretKey::from_seed(s, suite)).collect();
        Ok((seeds, keys))
    }
}

/// Result of one check: the check and the raw tables it recorded.
pub struct CheckOutput {
    /// The check.
    pub result: CheckResult,
    /// Its raw sample tables.
    pub tables: Vec<RawTable>,
}

/// Builder used by the checks.
pub(crate) struct Check {
    id: &'static str,
    title: &'static str,
    category: &'static str,
    simulated: bool,
    evidence: Vec<String>,
    limitations: Vec<String>,
    metrics: std::collections::BTreeMap<String, Value>,
    tables: Vec<RawTable>,
    started: Instant,
}

impl Check {
    pub(crate) fn new(id: &'static str, category: &'static str, simulated: bool) -> Self {
        let title = CHECKS.iter().find(|(i, _)| *i == id).map_or(id, |(_, t)| *t);
        Check {
            id,
            title,
            category,
            simulated,
            evidence: Vec::new(),
            limitations: Vec::new(),
            metrics: Default::default(),
            tables: Vec::new(),
            started: Instant::now(),
        }
    }

    pub(crate) fn ev(&mut self, line: impl Into<String>) {
        self.evidence.push(line.into());
    }

    pub(crate) fn lim(&mut self, line: impl Into<String>) {
        self.limitations.push(line.into());
    }

    pub(crate) fn metric(&mut self, key: &str, v: impl Into<Value>) {
        self.metrics.insert(key.to_string(), v.into());
    }

    pub(crate) fn table(&mut self, t: RawTable) {
        self.tables.push(t);
    }

    pub(crate) fn finish(self, status: Status, summary: impl Into<String>) -> CheckOutput {
        let result = CheckResult {
            id: self.id.into(),
            title: self.title.into(),
            category: self.category.into(),
            status,
            simulated_attack: self.simulated,
            label: self.simulated.then(|| HONESTY_LABEL.to_string()),
            summary: summary.into(),
            evidence: self.evidence,
            limitations: self.limitations,
            metrics: self.metrics,
            tables: self.tables.iter().map(|t| t.name.clone()).collect(),
            duration_ms: self.started.elapsed().as_secs_f64() * 1e3,
        };
        CheckOutput { result, tables: self.tables }
    }
}

/// Run one check by id; an internal error becomes a FAIL with the error as evidence.
pub fn run_check(ctx: &Ctx<'_>, id: &str) -> CheckOutput {
    let started = Instant::now();
    let out: Result<CheckOutput, String> = match id {
        "primitive-conformance" => conformance::primitive_conformance(ctx),
        "adaptive-adversary" => adversary::adaptive_adversary(ctx),
        "threshold-compromise" => adversary::threshold_compromise(ctx),
        "compromise-window" => adversary::compromise_window(ctx),
        "share-combination" => custody::share_combination(ctx),
        "memory-exposure" => custody::memory_exposure(ctx),
        "malicious-dealer" => custody::malicious_dealer(ctx),
        "replay" => ledger::replay(ctx),
        "equivocating-signer" => ledger::equivocating_signer(ctx),
        "junk-authorization" => ledger::junk_authorization(ctx),
        "node-failures" => ledger::node_failures(ctx),
        other => Err(format!("unknown check {other:?}")),
    };
    out.unwrap_or_else(|e| {
        let title = CHECKS.iter().find(|(i, _)| *i == id).map_or("unknown check", |(_, t)| *t);
        CheckOutput {
            result: CheckResult {
                id: id.to_string(),
                title: title.to_string(),
                category: "error".into(),
                status: Status::Fail,
                simulated_attack: id != "primitive-conformance",
                label: (id != "primitive-conformance").then(|| HONESTY_LABEL.to_string()),
                summary: format!("the check could not complete: {e}"),
                evidence: vec![format!("error: {e}")],
                limitations: Vec::new(),
                metrics: Default::default(),
                tables: Vec::new(),
                duration_ms: started.elapsed().as_secs_f64() * 1e3,
            },
            tables: Vec::new(),
        }
    })
}

/// Run the checks in `only` (all if empty), in report order. `progress` is called after each.
pub fn run_suite(
    ctx: &Ctx<'_>,
    only: &[String],
    mut progress: impl FnMut(&CheckResult),
) -> (Vec<CheckResult>, Vec<RawTable>) {
    let mut checks = Vec::new();
    let mut tables = Vec::new();
    for (id, _) in CHECKS {
        if !only.is_empty() && !only.iter().any(|o| o == id) {
            continue;
        }
        let out = run_check(ctx, id);
        progress(&out.result);
        checks.push(out.result);
        tables.extend(out.tables);
    }
    (checks, tables)
}

/// `Value` helpers for table rows.
pub(crate) fn opt(v: Option<u64>) -> Value {
    v.map_or(Value::Null, Value::from)
}

/// Mean of an iterator of numbers (0 for none).
pub(crate) fn mean(xs: impl IntoIterator<Item = f64>) -> f64 {
    let (mut s, mut n) = (0.0, 0u64);
    for x in xs {
        s += x;
        n += 1;
    }
    if n == 0 { 0.0 } else { s / n as f64 }
}

/// Display a `qstate` error for evidence.
pub(crate) fn e2s(e: qstate::Error) -> String {
    e.to_string()
}
