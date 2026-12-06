//! Scenario configuration: one schema, TOML or JSON, every field optional with a documented default
//! (see [`DEFAULT_TOML`], which is tested to parse to [`ScenarioConfig::default`]).
//!
//! Precedence: built-in defaults < scenario file < environment (`QSTATE_<SECTION>_<FIELD>`, e.g.
//! `QSTATE_NETWORK_NODES=7`, `QSTATE_NETWORK_LATENCY_MEAN_MS=20`) < command line (`--set
//! network.nodes=7`). Every leaf field can be overridden; [`ScenarioConfig::keys`] lists them.
//!
//! How the security suite reads the time fields: one simulator epoch is one custody refresh
//! interval (`network.refresh_interval_ms`; with 0, refresh is off and an epoch counts as 1000 ms for
//! time conversions). The adversary acts every `adversary.compromise_every_epochs` epochs, taking
//! `adversary.nodes_per_epoch` nodes each time. Signing keys rotate every
//! `network.rotation_every_refreshes` refreshes (0 = never). No security or performance setting is
//! hardcoded: the checks take every parameter from here.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::str::FromStr;

use qstate::SignatureSuite;
use qstate::sim::{Capabilities, RatchetMode, Strategy};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Most measured iterations per measurement for a run started through the REST API.
pub const API_MAX_ITERATIONS: u64 = 100_000;
/// Most simulated epochs (`adversary.epochs x adversary.runs`) for a run started through the REST API.
pub const API_MAX_SIM_EPOCHS: u64 = 10_000_000;

/// The documented default scenario. Parsing it gives exactly [`ScenarioConfig::default`] (tested).
pub const DEFAULT_TOML: &str = r#"# qstate-eval scenario: every field is optional; these are the defaults.

[network]
nodes = 5                          # n, 1..=255
threshold = 3                      # t, 1..=n (custody sharing and signing policy)
suite = "mldsa87+slh-shake-256f"   # any id from `qstate-eval suites`
refresh_interval_ms = 1000         # custody refresh period = one simulator epoch; 0 = never refresh
rotation_every_refreshes = 10      # signing-key rotation period in refreshes; 0 = never
worker_threads = 4                 # rayon threads for the run ("CPU allocation"); 0 = all logical CPUs
memory_limit_mb = 0                # enforced in Docker; recorded (not enforced) elsewhere; 0 = none
ratchet = "fresh-entropy"          # key evolution at rotation: fresh-entropy | deterministic | off
sign_fanout = "all"                # lab network: ask every node (all) or exactly t (threshold)

[network.latency]                  # used by the networked node / perf harness, recorded here
mean_ms = 0                        # mean injected one-way delay per message leg, ms (fractions allowed)
jitter_ms = 0                      # uniform jitter around the mean, ms (fractions allowed)
loss = 0.0                         # message drop probability, 0.0 <= loss <= 0.9 (the lab network's limit)
max_attempts = 8                   # attempts per message before it fails, 1..=100
retry_timeout_ms = 50              # simulated wait before a dropped message is resent, <= 60000

[workload]
tx_count = 200
rate_per_s = 0                     # 0 = as fast as possible
payload_bytes = 256                # <= 65536 (ledger data payload limit)
file = ""                          # optional JSONL workload in the lab format (workloads/lab-transfers.jsonl)

[adversary]
strategy = "adaptive-greedy"       # random | fixed | sliding-window | adaptive-greedy | targeted
nodes_per_epoch = 1                # k: nodes corrupted each time the adversary acts
compromise_every_epochs = 1        # the adversary acts every this many epochs
capabilities = ["read-shares", "read-seed"]  # + memory-snapshot, malicious-dealer,
                                   #   malicious-dealer-inconsistent, crash
epochs = 40                        # simulated epochs per run
runs = 16                          # independent runs (seeds seed, seed+1, ...)
seed = 1                           # every run is reproducible from this seed
targets = []                       # fixed: exactly nodes_per_epoch nodes ([] = 1..=k);
                                   #   targeted: priority list ([] = 1..=t)
window_stride = 0                  # sliding-window advance per epoch (0 = nodes_per_epoch)
retained_stale_epochs = 0          # erasure-failure model: stale share epochs a node keeps
max_reconstructions = 20000        # cap on reconstruction attempts per run and category
refresh_sweep_ms = []              # compromise-window sweep intervals ([] = refresh_interval_ms
                                   #   x 1/4, 1/2 (when exact), 1, 2, 4, 8, plus 0 = never)

[bench]
iterations = 100                   # measured iterations per latency measurement (and per refresh n)
warmup = 10                        # unrecorded iterations first
threads = [1, 2, 4, 8]             # multicore scaling: one dedicated rayon pool per count
compare_suites = []                # extra suites for the sign/verify comparison, e.g. ["mldsa65"]
refresh_nodes = []                 # committee sizes for refresh vs n ([] = 3, 5, 9, 17, 33 and n)
scaling_batch = 32                 # signatures (and verifications) per scaling batch
scaling_reps = 3                   # measured batches per thread count
network_rounds = 20                # lab refresh rounds per committee size (minimum, see cpu_window_ms)
rotations = 3                      # lab key-set rotations at the configured n (minimum, see cpu_window_ms)
cpu_window_ms = 1000               # loops that report CPU per operation run at least this long

[report]
formats = ["json", "csv", "md", "html"]
out_dir = "eval-out"
"#;

/// A complete scenario.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ScenarioConfig {
    /// Network and custody parameters.
    pub network: NetworkConfig,
    /// Synthetic transaction workload.
    pub workload: WorkloadConfig,
    /// Simulated adversary.
    pub adversary: AdversaryConfig,
    /// Performance-harness settings.
    pub bench: BenchConfig,
    /// Output settings.
    pub report: ReportConfig,
}

/// `[network]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// Number of nodes `n` (1..=255). Default 5.
    pub nodes: u8,
    /// Threshold `t` (1..=n) for custody and signing. Default 3.
    pub threshold: u8,
    /// Signature suite of node keys. Default `mldsa87+slh-shake-256f`.
    pub suite: SignatureSuite,
    /// Custody refresh period in ms (= one simulator epoch); 0 = never refresh. Default 1000.
    pub refresh_interval_ms: u64,
    /// Signing-key rotation every this many refreshes; 0 = never. Default 10.
    pub rotation_every_refreshes: u64,
    /// Worker threads (rayon); 0 = all logical CPUs. Default 4.
    pub worker_threads: usize,
    /// Memory limit in MiB, enforced only in Docker (recorded otherwise); 0 = none. Default 0.
    pub memory_limit_mb: u64,
    /// Key evolution mode at each rotation. Default `fresh-entropy`.
    pub ratchet: RatchetMode,
    /// Lab network signing fan-out: every alive node or exactly `t`. Default `all`.
    pub sign_fanout: qstate_node::config::SignFanout,
    /// Injected network conditions.
    pub latency: LatencyConfig,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        NetworkConfig {
            nodes: 5,
            threshold: 3,
            suite: SignatureSuite::DEFAULT,
            refresh_interval_ms: 1000,
            rotation_every_refreshes: 10,
            worker_threads: 4,
            memory_limit_mb: 0,
            ratchet: RatchetMode::FreshEntropy,
            sign_fanout: qstate_node::config::SignFanout::All,
            latency: LatencyConfig::default(),
        }
    }
}

/// `[network.latency]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LatencyConfig {
    /// Mean one-way latency in ms (fractions allowed). Default 0.
    pub mean_ms: f64,
    /// Uniform jitter in ms (+/-, fractions allowed). Default 0.
    pub jitter_ms: f64,
    /// Message drop probability in `[0, 0.9]`; drops are retried and counted. Default 0.0.
    pub loss: f64,
    /// Attempts per message before it fails (1..=100). Default 8.
    pub max_attempts: u32,
    /// Simulated wait before a dropped message is resent, ms (<= 60000). Default 50.
    pub retry_timeout_ms: u64,
}

impl Default for LatencyConfig {
    fn default() -> Self {
        let lab = qstate_node::config::LatencyConfig::default();
        LatencyConfig {
            mean_ms: 0.0,
            jitter_ms: 0.0,
            loss: 0.0,
            max_attempts: lab.max_attempts,
            retry_timeout_ms: lab.retry_timeout_ms,
        }
    }
}

/// `[workload]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorkloadConfig {
    /// Synthetic transactions. Default 200.
    pub tx_count: u64,
    /// Submission rate per second; 0 = as fast as possible. Default 0.
    pub rate_per_s: u64,
    /// Payload size in bytes (at most 65,536). Default 256.
    pub payload_bytes: usize,
    /// Optional JSONL workload file; empty = synthetic. Default "".
    pub file: String,
}

impl Default for WorkloadConfig {
    fn default() -> Self {
        WorkloadConfig { tx_count: 200, rate_per_s: 0, payload_bytes: 256, file: String::new() }
    }
}

/// Adversary strategy names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StrategyName {
    /// `k` random nodes per action.
    Random,
    /// The same `k` nodes every time.
    Fixed,
    /// A window of `k` consecutive nodes advancing `window_stride` per epoch.
    SlidingWindow,
    /// Nodes whose current share it lacks, least recently corrupted first.
    AdaptiveGreedy,
    /// Adaptive-greedy over a target list.
    Targeted,
}

impl StrategyName {
    /// All strategies, in a stable order.
    pub const ALL: [StrategyName; 5] = [
        StrategyName::Random,
        StrategyName::Fixed,
        StrategyName::SlidingWindow,
        StrategyName::AdaptiveGreedy,
        StrategyName::Targeted,
    ];

    /// The kebab-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            StrategyName::Random => "random",
            StrategyName::Fixed => "fixed",
            StrategyName::SlidingWindow => "sliding-window",
            StrategyName::AdaptiveGreedy => "adaptive-greedy",
            StrategyName::Targeted => "targeted",
        }
    }
}

/// `[adversary]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdversaryConfig {
    /// Strategy. Default `adaptive-greedy`.
    pub strategy: StrategyName,
    /// Nodes corrupted per action `k` (0..=n). Default 1.
    pub nodes_per_epoch: u8,
    /// The adversary acts every this many epochs (>= 1). Default 1.
    pub compromise_every_epochs: u64,
    /// Capability names (see [`Capabilities::NAMES`]). Default `["read-shares", "read-seed"]`.
    pub capabilities: Vec<String>,
    /// Epochs per run (1..=1,000,000). Default 40.
    pub epochs: u64,
    /// Runs (1..=100,000). Default 16.
    pub runs: u64,
    /// Seed of run 0 (run `r` uses `seed + r`). Default 1.
    pub seed: u64,
    /// Target list for `fixed` (exactly `k` nodes, or empty = `1..=k`) and `targeted` (priority
    /// list, empty = `1..=t`). Default `[]`.
    pub targets: Vec<u8>,
    /// Sliding-window advance per epoch (0 = `k`). Default 0.
    pub window_stride: u8,
    /// Erasure-failure model: stale share epochs each node keeps (readable with
    /// `memory-snapshot`). Default 0.
    pub retained_stale_epochs: u64,
    /// Cap on reconstruction attempts per run and category. Default 20,000.
    pub max_reconstructions: u64,
    /// Refresh intervals (ms) for the compromise-window sweep; empty = derived from
    /// `refresh_interval_ms`. Default `[]`.
    pub refresh_sweep_ms: Vec<u64>,
}

impl Default for AdversaryConfig {
    fn default() -> Self {
        AdversaryConfig {
            strategy: StrategyName::AdaptiveGreedy,
            nodes_per_epoch: 1,
            compromise_every_epochs: 1,
            capabilities: vec!["read-shares".into(), "read-seed".into()],
            epochs: 40,
            runs: 16,
            seed: 1,
            targets: Vec::new(),
            window_stride: 0,
            retained_stale_epochs: 0,
            max_reconstructions: 20_000,
            refresh_sweep_ms: Vec::new(),
        }
    }
}

/// `[bench]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BenchConfig {
    /// Measured iterations per latency measurement (and refresh rounds per committee size in the
    /// library refresh benchmark). Default 100.
    pub iterations: u64,
    /// Unrecorded warm-up iterations before each measurement. Default 10.
    pub warmup: u64,
    /// Thread counts for the scaling runs (one dedicated rayon pool each). Default `[1, 2, 4, 8]`.
    pub threads: Vec<usize>,
    /// Extra suites for the sign / verify comparison (the configured suite is always measured).
    /// Default `[]`.
    pub compare_suites: Vec<SignatureSuite>,
    /// Committee sizes for refresh vs `n`; empty = 3, 5, 9, 17, 33 and `network.nodes`. Default `[]`.
    pub refresh_nodes: Vec<u8>,
    /// Signatures (and verifications) per scaling batch. Default 32.
    pub scaling_batch: u64,
    /// Measured batches per thread count. Default 3.
    pub scaling_reps: u64,
    /// Refresh rounds per committee size in the lab network. Default 20.
    pub network_rounds: u64,
    /// Key-set rotations in the lab network (configured `n` only). Default 3.
    pub rotations: u64,
    /// Minimum wall time of every loop that reports CPU time per operation (refresh rounds,
    /// rotations), and of any phase whose CPU ratio is reported: process CPU time is accounted at
    /// OS timer granularity (about 15.6 ms on Windows), so shorter windows give noise. Loops repeat
    /// past their configured count (up to 50x) until the window is reached. Default 1000.
    pub cpu_window_ms: u64,
}

impl Default for BenchConfig {
    fn default() -> Self {
        BenchConfig {
            iterations: 100,
            warmup: 10,
            threads: vec![1, 2, 4, 8],
            compare_suites: Vec::new(),
            refresh_nodes: Vec::new(),
            scaling_batch: 32,
            scaling_reps: 3,
            network_rounds: 20,
            rotations: 3,
            cpu_window_ms: 1000,
        }
    }
}

/// Output formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    /// `results.json`: everything, including raw samples.
    Json,
    /// `csv/<table>.csv`: one file per raw table, plus `checks.csv`.
    Csv,
    /// `report.md`.
    Md,
    /// `report.html`: self-contained (inline CSS, no external assets).
    Html,
}

/// `[report]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReportConfig {
    /// Formats to write. Default all four.
    pub formats: Vec<ReportFormat>,
    /// Output directory; each run writes into `<out_dir>/<run id>/`. Default `eval-out`.
    pub out_dir: String,
}

impl Default for ReportConfig {
    fn default() -> Self {
        ReportConfig {
            formats: vec![ReportFormat::Json, ReportFormat::Csv, ReportFormat::Md, ReportFormat::Html],
            out_dir: "eval-out".into(),
        }
    }
}

/// Configuration problems, all of them at once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError(pub Vec<String>);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.len() == 1 {
            return write!(f, "invalid scenario: {}", self.0[0]);
        }
        writeln!(f, "invalid scenario ({} problems):", self.0.len())?;
        for p in &self.0 {
            writeln!(f, "  - {p}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}

impl ConfigError {
    fn one(msg: impl Into<String>) -> Self {
        ConfigError(vec![msg.into()])
    }
}

/// Where each setting came from (recorded in every report).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Scenario file, as given on the command line.
    pub file: Option<String>,
    /// Environment overrides applied (`QSTATE_...=value`).
    pub env: Vec<String>,
    /// Command-line overrides applied (`key=value`).
    pub cli: Vec<String>,
}

impl ScenarioConfig {
    /// Parse TOML (unknown keys are an error).
    pub fn from_toml_str(s: &str) -> Result<Self, ConfigError> {
        toml::from_str(s).map_err(|e| ConfigError::one(format!("TOML: {e}")))
    }

    /// Parse JSON (unknown keys are an error).
    pub fn from_json_str(s: &str) -> Result<Self, ConfigError> {
        serde_json::from_str(s).map_err(|e| ConfigError::one(format!("JSON: {e}")))
    }

    /// Load a scenario file: `.json` as JSON, anything else as TOML.
    pub fn from_path(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::one(format!("cannot read {}: {e}", path.display())))?;
        let is_json = path.extension().is_some_and(|x| x.eq_ignore_ascii_case("json"));
        if is_json { Self::from_json_str(&text) } else { Self::from_toml_str(&text) }
    }

    /// Serialize as TOML.
    pub fn to_toml(&self) -> String {
        toml::to_string(self).unwrap_or_else(|e| format!("# cannot serialize: {e}"))
    }

    /// Every overridable leaf key (`network.nodes`, `network.latency.mean_ms`, ...), sorted.
    pub fn keys() -> Vec<String> {
        let v = serde_json::to_value(ScenarioConfig::default()).expect("config serializes");
        let mut out = Vec::new();
        collect_keys(&v, "", &mut out);
        out.sort();
        out
    }

    /// Environment variable name for a key: `QSTATE_` + upper-case key with `.` as `_`.
    pub fn env_name(key: &str) -> String {
        format!("QSTATE_{}", key.replace('.', "_").to_ascii_uppercase())
    }

    /// Set one leaf `key` (dotted path) from a string. Numbers, booleans and strings are parsed by
    /// the field's type; lists accept `a,b,c` or a JSON array.
    pub fn apply_override(&mut self, key: &str, value: &str) -> Result<(), ConfigError> {
        let mut root = serde_json::to_value(&*self).map_err(|e| ConfigError::one(e.to_string()))?;
        let slot = lookup_mut(&mut root, key).ok_or_else(|| {
            ConfigError::one(format!("unknown setting {key:?}; known settings: {}", Self::keys().join(", ")))
        })?;
        *slot = parse_like(slot, value).map_err(|e| ConfigError::one(format!("{key}: {e}")))?;
        *self = serde_json::from_value(root).map_err(|e| ConfigError::one(format!("{key}={value}: {e}")))?;
        Ok(())
    }

    /// Apply `key=value` overrides in order.
    pub fn apply_overrides<S: AsRef<str>>(&mut self, items: &[S]) -> Result<Vec<String>, ConfigError> {
        let mut applied = Vec::new();
        for it in items {
            let it = it.as_ref();
            let (k, v) = it
                .split_once('=')
                .ok_or_else(|| ConfigError::one(format!("override {it:?} is not of the form key=value")))?;
            self.apply_override(k.trim(), v.trim())?;
            applied.push(format!("{}={}", k.trim(), v.trim()));
        }
        Ok(applied)
    }

    /// Apply every `QSTATE_<KEY>` variable found by `get` (e.g. `|k| std::env::var(k).ok()`).
    pub fn apply_env(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<Vec<String>, ConfigError> {
        let mut applied = Vec::new();
        for key in Self::keys() {
            let name = Self::env_name(&key);
            if let Some(v) = get(&name) {
                self.apply_override(&key, &v)?;
                applied.push(format!("{name}={v}"));
            }
        }
        Ok(applied)
    }

    /// Defaults, then `file`, then environment, then `overrides`; validated.
    pub fn resolve<S: AsRef<str>>(
        file: Option<&Path>,
        env: impl Fn(&str) -> Option<String>,
        overrides: &[S],
    ) -> Result<(Self, Provenance), ConfigError> {
        let mut cfg = match file {
            Some(p) => Self::from_path(p)?,
            None => Self::default(),
        };
        let env = cfg.apply_env(env)?;
        let cli = cfg.apply_overrides(overrides)?;
        cfg.validate()?;
        Ok((cfg, Provenance { file: file.map(|p| p.display().to_string()), env, cli }))
    }

    /// Check every field; all problems are reported together.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut p = Vec::new();
        let n = &self.network;
        let a = &self.adversary;
        if n.nodes == 0 {
            p.push("network.nodes must be at least 1".to_string());
        }
        if n.threshold == 0 || n.threshold > n.nodes {
            p.push(format!("network.threshold ({}) must be between 1 and network.nodes ({})", n.threshold, n.nodes));
        }
        if n.worker_threads > 1024 {
            p.push(format!("network.worker_threads ({}) must be at most 1024", n.worker_threads));
        }
        // The lab network's own limit (qstate-node refuses more), so a run cannot validate here and
        // then fail mid-run.
        if !(0.0..=0.9).contains(&n.latency.loss) {
            p.push(format!("network.latency.loss ({}) must satisfy 0.0 <= loss <= 0.9", n.latency.loss));
        }
        for (name, v) in [("mean_ms", n.latency.mean_ms), ("jitter_ms", n.latency.jitter_ms)] {
            if !(v.is_finite() && (0.0..=60_000.0).contains(&v)) {
                p.push(format!("network.latency.{name} ({v}) must be 0..=60000"));
            }
        }
        if n.latency.max_attempts == 0 || n.latency.max_attempts > 100 {
            p.push(format!("network.latency.max_attempts ({}) must be 1..=100", n.latency.max_attempts));
        }
        if n.latency.retry_timeout_ms > 60_000 {
            p.push(format!("network.latency.retry_timeout_ms ({}) must be <= 60000", n.latency.retry_timeout_ms));
        }
        let w = &self.workload;
        if w.tx_count == 0 {
            p.push("workload.tx_count must be at least 1".to_string());
        }
        if w.payload_bytes > qstate::chain::MAX_DATA_LEN {
            p.push(format!(
                "workload.payload_bytes ({}) exceeds the ledger limit {}",
                w.payload_bytes,
                qstate::chain::MAX_DATA_LEN
            ));
        }
        if !w.file.is_empty() && !Path::new(&w.file).is_file() {
            p.push(format!("workload.file {:?} does not exist", w.file));
        } else if !w.file.is_empty() {
            // Check the contents now, not mid-run: the lab runs transfer and data items only.
            match std::fs::read_to_string(&w.file) {
                Ok(text) => {
                    if let Err(e) = qstate_node::workload::parse_items(&text) {
                        p.push(format!("workload.file {:?}: {e}", w.file));
                    }
                }
                Err(e) => p.push(format!("workload.file {:?}: {e}", w.file)),
            }
        }
        if a.nodes_per_epoch > n.nodes {
            p.push(format!("adversary.nodes_per_epoch ({}) exceeds network.nodes ({})", a.nodes_per_epoch, n.nodes));
        }
        if a.compromise_every_epochs == 0 {
            p.push("adversary.compromise_every_epochs must be at least 1".to_string());
        }
        if let Err(e) = Capabilities::from_names(&a.capabilities) {
            p.push(format!("adversary.capabilities: {e}"));
        }
        if a.epochs == 0 || a.epochs > 1_000_000 {
            p.push(format!("adversary.epochs ({}) must be between 1 and 1,000,000", a.epochs));
        }
        if a.runs == 0 || a.runs > 100_000 {
            p.push(format!("adversary.runs ({}) must be between 1 and 100,000", a.runs));
        }
        if a.max_reconstructions == 0 {
            p.push("adversary.max_reconstructions must be at least 1".to_string());
        }
        if a.window_stride > n.nodes {
            p.push(format!("adversary.window_stride ({}) exceeds network.nodes ({})", a.window_stride, n.nodes));
        }
        let mut seen = [false; 256];
        for &i in &a.targets {
            if i == 0 || i > n.nodes {
                p.push(format!("adversary.targets: node {i} outside 1..={}", n.nodes));
            } else if std::mem::replace(&mut seen[i as usize], true) {
                p.push(format!("adversary.targets: node {i} listed twice"));
            }
        }
        if a.strategy == StrategyName::Fixed && !a.targets.is_empty() && a.targets.len() != a.nodes_per_epoch as usize {
            p.push(format!(
                "adversary.targets has {} nodes but strategy \"fixed\" needs exactly nodes_per_epoch = {} (or [] for 1..=k)",
                a.targets.len(),
                a.nodes_per_epoch
            ));
        }
        if a.refresh_sweep_ms.len() > 32 {
            p.push("adversary.refresh_sweep_ms: at most 32 intervals".to_string());
        }
        let b = &self.bench;
        if b.iterations == 0 {
            p.push("bench.iterations must be at least 1".to_string());
        }
        if b.threads.is_empty() || b.threads.iter().any(|&t| t == 0 || t > 1024) {
            p.push("bench.threads must be a non-empty list of thread counts in 1..=1024".to_string());
        }
        if b.compare_suites.len() > 51 {
            p.push("bench.compare_suites: at most 51 suites".to_string());
        }
        if b.refresh_nodes.iter().any(|&x| x == 0 || x > 128) || b.refresh_nodes.len() > 16 {
            p.push(
                "bench.refresh_nodes: at most 16 committee sizes, each in 1..=128 (the lab network's limit)"
                    .to_string(),
            );
        }
        if b.scaling_batch == 0 || b.scaling_reps == 0 {
            p.push("bench.scaling_batch and bench.scaling_reps must be at least 1".to_string());
        }
        if b.network_rounds == 0 {
            p.push("bench.network_rounds must be at least 1".to_string());
        }
        if self.report.formats.is_empty() {
            p.push("report.formats must name at least one of json, csv, md, html".to_string());
        }
        if self.report.out_dir.trim().is_empty() {
            p.push("report.out_dir must not be empty".to_string());
        }
        // The epoch-to-time conversion must stay within the interval sweep's limits (checked only
        // once everything it depends on is valid).
        if p.is_empty()
            && let Err(e) = self.validate_sweep()
        {
            p.push(format!("adversary.refresh_sweep_ms: {e}"));
        }
        if p.is_empty() { Ok(()) } else { Err(ConfigError(p)) }
    }

    /// Limits for runs started through the coordinator's REST API (`qstate-eval --api-budget`): a
    /// request must not be able to take the machine's memory or the evaluation slot for days.
    /// Command-line runs on one's own machine are not limited.
    pub fn api_budget_problems(&self) -> Vec<String> {
        let mut p = Vec::new();
        let b = &self.bench;
        let mut cap = |name: &str, v: u64, max: u64| {
            if v > max {
                p.push(format!("{name} ({v}) exceeds the API budget {max}"));
            }
        };
        cap("bench.iterations", b.iterations, API_MAX_ITERATIONS);
        cap("bench.warmup", b.warmup, 10_000);
        cap("bench.scaling_batch", b.scaling_batch, 10_000);
        cap("bench.scaling_reps", b.scaling_reps, 100);
        cap("bench.network_rounds", b.network_rounds, 1_000);
        cap("bench.rotations", b.rotations, 100);
        cap("bench.cpu_window_ms", b.cpu_window_ms, 60_000);
        cap("bench.threads (entries)", b.threads.len() as u64, 16);
        cap("workload.tx_count", self.workload.tx_count, 100_000);
        let a = &self.adversary;
        cap("adversary.epochs x adversary.runs", a.epochs.saturating_mul(a.runs), API_MAX_SIM_EPOCHS);
        p
    }

    fn validate_sweep(&self) -> Result<(), String> {
        self.interval_sweep_spec().validate().map_err(|e| e.to_string())
    }

    /// Duration of one simulator epoch in ms (the refresh interval, or 1000 ms if refresh is off).
    pub fn epoch_ms(&self) -> u64 {
        if self.network.refresh_interval_ms > 0 { self.network.refresh_interval_ms } else { 1000 }
    }

    /// The adversary's capabilities (validated by [`ScenarioConfig::validate`]).
    pub fn capabilities(&self) -> Capabilities {
        Capabilities::from_names(&self.adversary.capabilities).unwrap_or(Capabilities::NONE)
    }

    /// The configured strategy as a simulator [`Strategy`].
    pub fn strategy(&self) -> Strategy {
        self.strategy_named(self.adversary.strategy)
    }

    /// Strategy `name` with this scenario's target list and stride.
    pub fn strategy_named(&self, name: StrategyName) -> Strategy {
        let a = &self.adversary;
        match name {
            StrategyName::Random => Strategy::Random,
            StrategyName::Fixed if a.targets.len() == a.nodes_per_epoch as usize => Strategy::Fixed(a.targets.clone()),
            StrategyName::Fixed => Strategy::Fixed(Vec::new()),
            StrategyName::SlidingWindow => Strategy::SlidingWindow { stride: a.window_stride },
            StrategyName::AdaptiveGreedy => Strategy::AdaptiveGreedy,
            StrategyName::Targeted => Strategy::Targeted(a.targets.clone()),
        }
    }

    /// The scenario as one simulator run (seed-only key model; seed = `adversary.seed`).
    pub fn sim_config(&self) -> qstate::sim::SimConfig {
        let n = &self.network;
        let a = &self.adversary;
        qstate::sim::SimConfig::new(n.nodes, n.threshold, a.nodes_per_epoch, a.epochs)
            .with_refresh_period(if n.refresh_interval_ms > 0 { 1 } else { 0 })
            .with_rotation_every_refreshes(n.rotation_every_refreshes)
            .with_ratchet(n.ratchet)
            .with_strategy(self.strategy())
            .with_compromise_every(a.compromise_every_epochs)
            .with_capabilities(self.capabilities())
            .with_retained_stale_epochs(a.retained_stale_epochs)
            .with_max_reconstructions(a.max_reconstructions)
            .with_seed(a.seed)
            // qstate's Layer B: the custody shares are shares of the nodes' signing seeds (the lab
            // adversary counts the same path, `keys_via_custody`).
            .with_custody_of_seeds(true)
    }

    /// Refresh intervals of the compromise-window sweep.
    pub fn sweep_intervals_ms(&self) -> Vec<u64> {
        if !self.adversary.refresh_sweep_ms.is_empty() {
            return self.adversary.refresh_sweep_ms.clone();
        }
        // r/4 and r/2 only when exact, so the common tick stays coarse.
        let r = self.epoch_ms();
        let mut v: Vec<u64> = Vec::new();
        for d in [4, 2] {
            if r.is_multiple_of(d) && r / d > 0 {
                v.push(r / d);
            }
        }
        v.extend([r, r.saturating_mul(2), r.saturating_mul(4), r.saturating_mul(8)]);
        v.dedup();
        v.push(0);
        v
    }

    /// The compromise-window sweep: adversary speed fixed at `nodes_per_epoch` per
    /// `compromise_every_epochs * epoch_ms`, simulated time `epochs * epoch_ms`.
    pub fn interval_sweep_spec(&self) -> qstate::sim::IntervalSweepSpec {
        let intervals = self.sweep_intervals_ms();
        let period = self.adversary.compromise_every_epochs.max(1).saturating_mul(self.epoch_ms());
        qstate::sim::IntervalSweepSpec {
            base: self.sim_config(),
            tick_ms: qstate::sim::IntervalSweepSpec::common_tick_ms(period, &intervals),
            compromise_period_ms: period,
            refresh_intervals_ms: intervals,
            duration_ms: self.adversary.epochs.saturating_mul(self.epoch_ms()),
            runs: self.adversary.runs,
            base_seed: Some(self.adversary.seed),
        }
    }

    /// Flattened `key -> value` view (for reports).
    pub fn flatten(&self) -> BTreeMap<String, String> {
        let v = serde_json::to_value(self).expect("config serializes");
        let mut out = BTreeMap::new();
        flatten_into(&v, "", &mut out);
        out
    }
}

fn collect_keys(v: &Value, prefix: &str, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let p = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                collect_keys(x, &p, out);
            }
        }
        _ => out.push(prefix.to_string()),
    }
}

fn flatten_into(v: &Value, prefix: &str, out: &mut BTreeMap<String, String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let p = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                flatten_into(x, &p, out);
            }
        }
        Value::String(s) => {
            out.insert(prefix.to_string(), s.clone());
        }
        other => {
            out.insert(prefix.to_string(), other.to_string());
        }
    }
}

fn lookup_mut<'a>(root: &'a mut Value, key: &str) -> Option<&'a mut Value> {
    let mut cur = root;
    for part in key.split('.') {
        cur = cur.as_object_mut()?.get_mut(part)?;
    }
    if cur.is_object() { None } else { Some(cur) }
}

fn parse_scalar(like: &Value, s: &str) -> Result<Value, String> {
    let s = s.trim();
    match like {
        Value::Bool(_) => bool::from_str(s).map(Value::Bool).map_err(|_| format!("expected true or false, got {s:?}")),
        Value::Number(n) if n.is_f64() => s
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .ok_or_else(|| format!("expected a number, got {s:?}")),
        Value::Number(_) => s
            .parse::<u64>()
            .map(|x| Value::Number(x.into()))
            .map_err(|_| format!("expected a non-negative integer, got {s:?}")),
        _ => Ok(Value::String(s.trim_matches('"').to_string())),
    }
}

fn parse_like(like: &Value, s: &str) -> Result<Value, String> {
    match like {
        Value::Array(items) => {
            let t = s.trim();
            if t.starts_with('[') {
                return serde_json::from_str(t).map_err(|e| format!("not a JSON array: {e}"));
            }
            let elem = items.first().cloned();
            let mut out = Vec::new();
            for part in t.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                let v = match &elem {
                    Some(e) => parse_scalar(e, part)?,
                    // Unknown element type (empty default list): numbers if they parse.
                    None => match part.parse::<u64>() {
                        Ok(x) => Value::Number(x.into()),
                        Err(_) => Value::String(part.to_string()),
                    },
                };
                out.push(v);
            }
            Ok(Value::Array(out))
        }
        other => parse_scalar(other, s),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documented_defaults_are_the_defaults() {
        let parsed = ScenarioConfig::from_toml_str(DEFAULT_TOML).unwrap();
        assert_eq!(parsed, ScenarioConfig::default());
        assert!(parsed.validate().is_ok());
        // JSON round trip of the same schema.
        let json = serde_json::to_string(&parsed).unwrap();
        assert_eq!(ScenarioConfig::from_json_str(&json).unwrap(), parsed);
        // TOML round trip.
        assert_eq!(ScenarioConfig::from_toml_str(&parsed.to_toml()).unwrap(), parsed);
        // Empty file = defaults.
        assert_eq!(ScenarioConfig::from_toml_str("").unwrap(), ScenarioConfig::default());
        assert_eq!(ScenarioConfig::from_json_str("{}").unwrap(), ScenarioConfig::default());
    }

    #[test]
    fn unknown_keys_and_bad_values_are_rejected() {
        assert!(ScenarioConfig::from_toml_str("[network]\nnodez = 3\n").is_err());
        assert!(ScenarioConfig::from_toml_str("[network]\nsuite = \"rsa2048\"\n").is_err());
        assert!(ScenarioConfig::from_toml_str("[adversary]\nstrategy = \"psychic\"\n").is_err());
        let mut c = ScenarioConfig::default();
        c.network.threshold = 9;
        c.adversary.nodes_per_epoch = 9;
        c.adversary.capabilities.push("telepathy".into());
        c.network.latency.loss = 1.0;
        let e = c.validate().unwrap_err();
        assert_eq!(e.0.len(), 4, "{e}");
        assert!(e.to_string().contains("network.threshold (9)"));
        assert!(e.to_string().contains("telepathy"));
    }

    #[test]
    fn overrides_by_key_and_env() {
        let mut c = ScenarioConfig::default();
        c.apply_overrides(&[
            "network.nodes=7",
            "network.suite=mldsa65",
            "network.latency.loss=0.25",
            "adversary.capabilities=read-shares,crash",
            "adversary.targets=2,4",
            "adversary.strategy=targeted",
            "bench.threads=[1,3]",
            "report.formats=json,html",
        ])
        .unwrap();
        assert_eq!(c.network.nodes, 7);
        assert_eq!(c.network.suite.to_string(), "mldsa65");
        assert_eq!(c.network.latency.loss, 0.25);
        assert_eq!(c.adversary.capabilities, vec!["read-shares", "crash"]);
        assert_eq!(c.adversary.targets, vec![2, 4]);
        assert_eq!(c.strategy(), Strategy::Targeted(vec![2, 4]));
        assert_eq!(c.bench.threads, vec![1, 3]);
        assert_eq!(c.report.formats, vec![ReportFormat::Json, ReportFormat::Html]);
        assert!(c.validate().is_ok());
        assert!(c.apply_override("network.nodez", "3").is_err());
        assert!(c.apply_override("network.nodes", "many").is_err());
        assert!(c.apply_override("network.suite", "nope").is_err());
        assert!(c.apply_override("network", "3").is_err());

        let env = |k: &str| match k {
            "QSTATE_NETWORK_THRESHOLD" => Some("2".to_string()),
            "QSTATE_NETWORK_LATENCY_MEAN_MS" => Some("20".to_string()),
            _ => None,
        };
        let (c, prov) = ScenarioConfig::resolve(None, env, &["network.threshold=4"]).unwrap();
        assert_eq!(c.network.threshold, 4); // CLI beats env
        assert_eq!(c.network.latency.mean_ms, 20.0);
        assert_eq!(prov.env.len(), 2);
        assert_eq!(prov.cli, vec!["network.threshold=4"]);
        assert!(ScenarioConfig::keys().contains(&"network.latency.mean_ms".to_string()));
        assert_eq!(ScenarioConfig::env_name("network.latency.mean_ms"), "QSTATE_NETWORK_LATENCY_MEAN_MS");
    }

    #[test]
    fn sim_mapping_and_sweep() {
        let c = ScenarioConfig::default();
        let s = c.sim_config();
        assert_eq!((s.n, s.t, s.k, s.epochs), (5, 3, 1, 40));
        assert_eq!(s.refresh_period, 1);
        assert_eq!(s.rotation_every_refreshes, 10);
        assert_eq!(s.rng_seed, Some(1));
        let sw = c.interval_sweep_spec();
        assert_eq!(sw.refresh_intervals_ms, vec![250, 500, 1000, 2000, 4000, 8000, 0]);
        assert_eq!(sw.tick_ms, 250);
        assert_eq!(sw.compromise_period_ms, 1000);
        assert_eq!(sw.duration_ms, 40_000);
        assert!(sw.validate().is_ok());
        let mut c = ScenarioConfig::default();
        c.network.refresh_interval_ms = 250;
        assert_eq!(c.sweep_intervals_ms(), vec![125, 250, 500, 1000, 2000, 0]);
    }
}
