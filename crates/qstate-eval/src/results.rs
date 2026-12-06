//! The results model: what a run produces, before it is written in any format.
//!
//! A [`Results`] value holds run metadata (machine, git commit, crate versions, exact config,
//! command line, UTC timestamps, the honesty label and the disclaimer), the named checks with their
//! status and evidence, and the raw sample tables every number in the checks was computed from. The
//! writers in [`crate::export`] only render this value; nothing is typed in by hand.

use std::collections::BTreeMap;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{Provenance, ScenarioConfig};

/// Label carried by every adversary result (EVAL_DESIGN.md honesty rule 1).
pub const HONESTY_LABEL: &str =
    "simulated operational attack (classical simulation; no quantum cryptanalysis performed)";

/// Sentence carried by every report (EVAL_DESIGN.md honesty rule 2).
pub const DISCLAIMER: &str = "Experimental research software. Not audited. Not production-certified.";

/// What qstate claims about quantum resistance, and no more.
pub const QUANTUM_SCOPE: &str = "qstate uses the FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) algorithms, whose security rests on \
their stated assumptions. This evaluation simulates operational attacks (stolen, leaked, replayed or forged state) on a \
classical computer; it performs no cryptanalysis, quantum or classical, and does not test or prove quantum resistance.";

/// Version of the results schema.
pub const SCHEMA_VERSION: u32 = 1;

/// Check status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Status {
    /// The property the design claims for these parameters held in every recorded sample.
    Pass,
    /// A claimed property was violated, or the check could not establish it.
    Fail,
    /// The parameters reach or cross a documented security boundary or stated limitation; the
    /// check reports where the boundary is and what happened there (expected, not a bug).
    Boundary,
}

impl Status {
    /// `PASS` / `FAIL` / `BOUNDARY`.
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Boundary => "BOUNDARY",
        }
    }

    /// Worst of two statuses (FAIL > BOUNDARY > PASS).
    pub fn worst(self, other: Status) -> Status {
        match (self, other) {
            (Status::Fail, _) | (_, Status::Fail) => Status::Fail,
            (Status::Boundary, _) | (_, Status::Boundary) => Status::Boundary,
            _ => Status::Pass,
        }
    }
}

/// One named check.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CheckResult {
    /// Stable id, e.g. `threshold-compromise`.
    pub id: String,
    /// Human title.
    pub title: String,
    /// Group, e.g. `adversary`, `custody`, `ledger`, `primitives`.
    pub category: String,
    /// Outcome.
    pub status: Status,
    /// True for simulated operational attacks (then `label` is [`HONESTY_LABEL`]).
    pub simulated_attack: bool,
    /// The honesty label, for simulated attacks.
    pub label: Option<String>,
    /// One-line summary.
    pub summary: String,
    /// Evidence, one statement per line, every number taken from the recorded samples.
    pub evidence: Vec<String>,
    /// What the check does not cover.
    pub limitations: Vec<String>,
    /// Named numbers derived from the samples.
    pub metrics: BTreeMap<String, Value>,
    /// Names of the raw tables this check recorded.
    pub tables: Vec<String>,
    /// Wall-clock time the check took, in milliseconds.
    pub duration_ms: f64,
}

/// A sample table (exported as `csv/<name>.csv` and `json/<name>.json`).
///
/// A table with an empty [`RawTable::derived_from`] holds raw samples as recorded. A summary table
/// names the raw tables it was computed from; every summary number is a function of those rows.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RawTable {
    /// File-name-safe name, e.g. `adaptive_runs`.
    pub name: String,
    /// What one row is.
    pub description: String,
    /// Raw tables this summary table was computed from (empty = raw samples).
    #[serde(default)]
    pub derived_from: Vec<String>,
    /// Column names.
    pub columns: Vec<String>,
    /// Rows (numbers, strings, booleans or null).
    pub rows: Vec<Vec<Value>>,
}

impl RawTable {
    /// Empty table of raw samples.
    pub fn new(name: &str, description: &str, columns: &[&str]) -> Self {
        RawTable {
            name: name.to_string(),
            description: description.to_string(),
            derived_from: Vec::new(),
            columns: columns.iter().map(|c| c.to_string()).collect(),
            rows: Vec::new(),
        }
    }

    /// Empty summary table computed from the raw tables `from`.
    pub fn derived(name: &str, description: &str, from: &[&str], columns: &[&str]) -> Self {
        let mut t = Self::new(name, description, columns);
        t.derived_from = from.iter().map(|s| s.to_string()).collect();
        t
    }

    /// True for raw sample tables (not derived from other tables).
    pub fn is_raw(&self) -> bool {
        self.derived_from.is_empty()
    }

    /// Append a row (must have one value per column).
    pub fn push(&mut self, row: Vec<Value>) {
        debug_assert_eq!(row.len(), self.columns.len(), "table {}", self.name);
        self.rows.push(row);
    }

    /// Index of a column.
    pub fn col(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|c| c == name)
    }

    /// All values of a column (null where missing).
    pub fn column(&self, name: &str) -> Vec<&Value> {
        match self.col(name) {
            Some(i) => self.rows.iter().map(|r| r.get(i).unwrap_or(&Value::Null)).collect(),
            None => Vec::new(),
        }
    }
}

/// Machine the run happened on (no host name, no user name).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
pub struct MachineInfo {
    /// Operating system (long name and version).
    pub os: String,
    /// Kernel version.
    pub kernel: String,
    /// CPU architecture.
    pub arch: String,
    /// CPU brand string of the first core.
    pub cpu_brand: String,
    /// Logical CPUs.
    pub logical_cpus: usize,
    /// Physical cores, if the OS reports them.
    pub physical_cores: Option<usize>,
    /// Total memory in MiB.
    pub total_memory_mb: u64,
}

impl MachineInfo {
    /// Collect from the OS.
    pub fn collect() -> Self {
        use sysinfo::{CpuRefreshKind, MemoryRefreshKind, RefreshKind, System};
        let kind = RefreshKind::nothing()
            .with_cpu(CpuRefreshKind::nothing())
            .with_memory(MemoryRefreshKind::nothing().with_ram());
        let Ok(sys) = System::new_with_specifics(kind) else {
            return MachineInfo {
                arch: std::env::consts::ARCH.into(),
                logical_cpus: std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
                ..Default::default()
            };
        };
        MachineInfo {
            os: System::long_os_version().unwrap_or_else(|_| std::env::consts::OS.into()),
            kernel: System::kernel_version().unwrap_or_default(),
            arch: System::cpu_arch(),
            cpu_brand: sys.cpus().first().map(|c| c.brand().trim().to_string()).unwrap_or_default(),
            logical_cpus: sys.cpus().len(),
            physical_cores: System::physical_core_count().ok(),
            total_memory_mb: sys.total_memory() / (1024 * 1024),
        }
    }
}

/// Source revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GitInfo {
    /// `git rev-parse HEAD`, if the working directory is a git checkout.
    pub commit: Option<String>,
    /// Tracked files modified relative to `commit` (`git status --porcelain --untracked-files=no`).
    pub dirty: Option<bool>,
}

impl GitInfo {
    /// Ask git in the current directory, then in the source tree this binary was built from.
    pub fn collect() -> Self {
        let source_root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        for dir in [".", source_root] {
            let out = Command::new("git").args(["-C", dir, "rev-parse", "HEAD"]).output();
            if let Ok(o) = out
                && o.status.success()
            {
                let commit = String::from_utf8_lossy(&o.stdout).trim().to_string();
                let dirty = Command::new("git")
                    .args(["-C", dir, "status", "--porcelain", "--untracked-files=no"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| !o.stdout.is_empty());
                return GitInfo { commit: Some(commit), dirty };
            }
        }
        GitInfo::default()
    }
}

/// Everything about how a run was made.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Metadata {
    /// Tool name and version.
    pub tool: String,
    /// `security`, `bench`, ...
    pub kind: String,
    /// Run id (also the output directory name).
    pub run_id: String,
    /// [`DISCLAIMER`].
    pub disclaimer: String,
    /// [`HONESTY_LABEL`].
    pub honesty_label: String,
    /// [`QUANTUM_SCOPE`].
    pub quantum_scope: String,
    /// Start, UTC, RFC 3339.
    pub started_utc: String,
    /// End, UTC, RFC 3339.
    pub finished_utc: String,
    /// Wall-clock duration of the whole run, ms.
    pub duration_ms: f64,
    /// Exact command line (arguments as given).
    pub command_line: Vec<String>,
    /// Effective configuration.
    pub config: ScenarioConfig,
    /// Where the configuration came from.
    pub provenance: Provenance,
    /// Source revision.
    pub git: GitInfo,
    /// Crate versions from the workspace Cargo.lock at build time.
    pub crate_versions: BTreeMap<String, String>,
    /// `rustc --version` at build time.
    pub rustc: String,
    /// Build profile and optimization level, e.g. `release (opt-level 3)`.
    pub build: String,
    /// Target triple.
    pub target: String,
    /// Machine.
    pub machine: MachineInfo,
    /// Worker threads actually used.
    pub worker_threads_used: usize,
    /// Memory-limit note.
    pub memory_limit_note: String,
    /// Counting allocator the binary installed (heap figures), if any.
    #[serde(default)]
    pub heap_probe: Option<String>,
}

impl Metadata {
    /// Start a run's metadata now.
    pub fn start(
        kind: &str,
        config: &ScenarioConfig,
        provenance: &Provenance,
        command_line: Vec<String>,
        threads: usize,
    ) -> Self {
        let now = SystemTime::now();
        // What actually bounded this process: the cgroup limit it runs under (Linux containers),
        // not the configured node value. Docker's per-node caps apply to the live network's node
        // containers only; a report is produced by this one process.
        let effective = crate::resources::cgroup_memory_limit_mb();
        let effective_note = match effective {
            Some(mb) => format!("this process ran under a cgroup memory limit of {mb} MiB"),
            None => "no cgroup memory limit was found for this process".to_string(),
        };
        let memory_limit_note = if config.network.memory_limit_mb == 0 {
            format!("no memory limit configured; {effective_note}")
        } else {
            format!(
                "memory_limit_mb = {} (configured) is not enforced by qstate-eval; Docker enforces per-node limits on the live network's node containers only; {effective_note}",
                config.network.memory_limit_mb
            )
        };
        Metadata {
            tool: format!("qstate-eval {}", env!("CARGO_PKG_VERSION")),
            kind: kind.to_string(),
            run_id: format!("{kind}-{}", compact_utc(now)),
            disclaimer: DISCLAIMER.into(),
            honesty_label: HONESTY_LABEL.into(),
            quantum_scope: QUANTUM_SCOPE.into(),
            started_utc: rfc3339(now),
            finished_utc: String::new(),
            duration_ms: 0.0,
            command_line,
            config: config.clone(),
            provenance: provenance.clone(),
            git: GitInfo::collect(),
            crate_versions: crate_versions(),
            rustc: env!("QSTATE_EVAL_RUSTC").into(),
            build: format!("{} (opt-level {})", env!("QSTATE_EVAL_PROFILE"), env!("QSTATE_EVAL_OPT_LEVEL")),
            target: env!("QSTATE_EVAL_TARGET").into(),
            machine: MachineInfo::collect(),
            worker_threads_used: threads,
            memory_limit_note,
            heap_probe: crate::resources::heap_probe().map(|h| h.describe()),
        }
    }

    /// Stamp the end time.
    pub fn finish(&mut self, started: std::time::Instant) {
        self.finished_utc = rfc3339(SystemTime::now());
        self.duration_ms = started.elapsed().as_secs_f64() * 1e3;
    }
}

/// Counts per status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Summary {
    /// Checks that passed.
    pub pass: usize,
    /// Checks that failed.
    pub fail: usize,
    /// Checks at a boundary.
    pub boundary: usize,
}

/// Resource use of one measured phase (process-wide: every thread of this process counts).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
pub struct PhaseUsage {
    /// Wall-clock time, ms.
    pub wall_ms: f64,
    /// Process CPU time (user + system, all threads) spent in the phase, ms (OS timer granularity).
    pub cpu_ms: f64,
    /// `cpu_ms / wall_ms`: average number of cores kept busy (`None` for phases shorter than
    /// [`crate::resources::MIN_CPU_WINDOW_MS`], where the OS accounting granularity dominates).
    pub cores_busy: Option<f64>,
    /// `cores_busy / logical CPUs` (`None` like `cores_busy`).
    pub cpu_utilization: Option<f64>,
    /// Resident set size at the start, bytes.
    pub rss_start_bytes: u64,
    /// Resident set size at the end, bytes.
    pub rss_end_bytes: u64,
    /// Largest resident set size seen by the sampler during the phase, bytes.
    pub rss_peak_sampled_bytes: u64,
    /// Heap bytes allocated during the phase (counting allocator; `None` without one).
    pub heap_allocated_bytes: Option<u64>,
    /// Largest live heap seen by the sampler during the phase (counting allocator).
    pub heap_live_peak_sampled_bytes: Option<u64>,
    /// Largest live heap of the whole process up to the end of the phase (exact; counting allocator).
    pub heap_peak_process_bytes: Option<u64>,
    /// Sampling interval of the RSS / live-heap sampler, ms.
    pub sample_interval_ms: u64,
}

/// One measured section of a performance, network or tradeoff run (no PASS/FAIL: measurements).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Section {
    /// Stable id, e.g. `sign-verify`.
    pub id: String,
    /// Human title.
    pub title: String,
    /// Group: `bench`, `network` or `tradeoff`.
    pub category: String,
    /// True if the section contains simulated adversary results (then `label` is [`HONESTY_LABEL`]).
    pub simulated_attack: bool,
    /// The honesty label, if `simulated_attack`.
    pub label: Option<String>,
    /// One-paragraph summary computed from the summary tables.
    pub summary: String,
    /// How the numbers were measured.
    pub method: Vec<String>,
    /// Statements computed from the summary tables.
    pub findings: Vec<String>,
    /// What the section does not cover.
    pub limitations: Vec<String>,
    /// Named numbers derived from the samples.
    pub metrics: BTreeMap<String, Value>,
    /// Summary tables shown in the report (derived from raw tables).
    pub summary_tables: Vec<String>,
    /// Raw sample tables this section recorded.
    pub raw_tables: Vec<String>,
    /// Process resource use while the section ran.
    pub usage: PhaseUsage,
    /// Set if the section could not complete; nothing in it is then a measurement.
    pub error: Option<String>,
    /// Wall-clock time the section took, ms.
    pub duration_ms: f64,
}

/// One run's results.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Results {
    /// [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// How the run was made.
    pub metadata: Metadata,
    /// Status counts.
    pub summary: Summary,
    /// Named checks.
    pub checks: Vec<CheckResult>,
    /// Measured sections (performance, network, tradeoff).
    #[serde(default)]
    pub sections: Vec<Section>,
    /// Sample tables (raw, and summaries derived from them).
    pub tables: Vec<RawTable>,
}

impl Results {
    /// Assemble (computes the summary).
    pub fn new(metadata: Metadata, checks: Vec<CheckResult>, tables: Vec<RawTable>) -> Self {
        let mut summary = Summary::default();
        for c in &checks {
            match c.status {
                Status::Pass => summary.pass += 1,
                Status::Fail => summary.fail += 1,
                Status::Boundary => summary.boundary += 1,
            }
        }
        Results { schema_version: SCHEMA_VERSION, metadata, summary, checks, sections: Vec::new(), tables }
    }

    /// Add measured sections.
    pub fn with_sections(mut self, sections: Vec<Section>) -> Self {
        self.sections = sections;
        self
    }

    /// A table by name.
    pub fn table(&self, name: &str) -> Option<&RawTable> {
        self.tables.iter().find(|t| t.name == name)
    }

    /// True if any check failed or any section could not complete.
    pub fn has_failures(&self) -> bool {
        self.checks.iter().any(|c| c.status == Status::Fail) || self.sections.iter().any(|s| s.error.is_some())
    }
}

/// Compact reproducibility metadata stamped on every exported file (CSV comment header, JSON
/// `metadata` object). The full metadata is in `results.json` and the reports.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileMeta {
    /// Run id (= directory name).
    pub run_id: String,
    /// `security`, `bench`, `network`, `tradeoff` or `all`.
    pub kind: String,
    /// Tool and version.
    pub tool: String,
    /// Start, UTC.
    pub started_utc: String,
    /// End, UTC.
    pub finished_utc: String,
    /// Command line.
    pub command: String,
    /// Scenario file, if any.
    pub scenario_file: Option<String>,
    /// Environment and command-line overrides.
    pub overrides: Vec<String>,
    /// Git commit (with `+dirty` if tracked files were modified).
    pub git: String,
    /// Build profile, target, rustc.
    pub build: String,
    /// CPU, logical CPUs, memory, OS.
    pub machine: String,
    /// Where the full metadata and effective configuration are.
    pub see: String,
    /// [`DISCLAIMER`].
    pub disclaimer: String,
    /// [`HONESTY_LABEL`] on tables recorded by a simulated-attack check or section (each such file
    /// is served on its own, so it carries the label itself).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl FileMeta {
    /// The same metadata with the honesty label set.
    pub fn labelled(&self) -> Self {
        FileMeta { label: Some(HONESTY_LABEL.to_string()), ..self.clone() }
    }

    /// From a run's metadata.
    pub fn of(m: &Metadata) -> Self {
        let git = match (&m.git.commit, m.git.dirty) {
            (Some(c), Some(true)) => format!("{c}+dirty"),
            (Some(c), _) => c.clone(),
            (None, _) => "not a git checkout".into(),
        };
        let mut overrides = m.provenance.env.clone();
        overrides.extend(m.provenance.cli.iter().cloned());
        FileMeta {
            run_id: m.run_id.clone(),
            kind: m.kind.clone(),
            tool: m.tool.clone(),
            started_utc: m.started_utc.clone(),
            finished_utc: m.finished_utc.clone(),
            command: m.command_line.join(" "),
            scenario_file: m.provenance.file.clone(),
            overrides,
            git,
            build: format!("{}, target {}, {}", m.build, m.target, m.rustc),
            machine: format!(
                "{}, {} logical CPUs, {} MiB, {}",
                m.machine.cpu_brand, m.machine.logical_cpus, m.machine.total_memory_mb, m.machine.os
            ),
            see: "results.json (full metadata) and config.toml (effective configuration) in the run directory".into(),
            disclaimer: m.disclaimer.clone(),
            label: None,
        }
    }
}

/// Crate versions recorded by build.rs.
pub fn crate_versions() -> BTreeMap<String, String> {
    env!("QSTATE_EVAL_CRATE_VERSIONS")
        .split(';')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

fn split(t: SystemTime) -> (i64, u32, u32, u64, u64, u64, u32) {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let secs = d.as_secs();
    let (y, mo, da) = civil((secs / 86_400) as i64);
    let rem = secs % 86_400;
    (y, mo, da, rem / 3600, (rem % 3600) / 60, rem % 60, d.subsec_millis())
}

/// RFC 3339 UTC timestamp with milliseconds, e.g. `2026-12-06T01:23:45.678Z`.
pub fn rfc3339(t: SystemTime) -> String {
    let (y, mo, d, h, mi, s, ms) = split(t);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{ms:03}Z")
}

/// Compact UTC timestamp for ids, e.g. `20261206T012345Z`.
pub fn compact_utc(t: SystemTime) -> String {
    let (y, mo, d, h, mi, s, _) = split(t);
    format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        // 2026-12-06T01:23:45.5Z
        let t = UNIX_EPOCH + Duration::from_millis(1_796_520_225_500);
        assert_eq!(rfc3339(t), "2026-12-06T01:23:45.500Z");
        assert_eq!(compact_utc(t), "20261206T012345Z");
        // Leap day.
        let t = UNIX_EPOCH + Duration::from_secs(951_782_400); // 2000-02-29
        assert_eq!(rfc3339(t), "2000-02-29T00:00:00.000Z");
    }

    #[test]
    fn status_order_and_versions() {
        assert_eq!(Status::Pass.worst(Status::Boundary), Status::Boundary);
        assert_eq!(Status::Boundary.worst(Status::Fail), Status::Fail);
        assert_eq!(Status::Pass.worst(Status::Pass), Status::Pass);
        let v = crate_versions();
        assert!(v.contains_key("qstate") && v.contains_key("ml-dsa") && v.contains_key("slh-dsa"), "{v:?}");
    }
}
