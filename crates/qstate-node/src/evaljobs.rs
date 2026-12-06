//! Evaluation runs from the public API: `POST /api/v1/sim/run`, `POST /api/v1/bench/run`,
//! `GET /api/v1/reports` and `GET /api/v1/reports/{file}`.
//!
//! A run is the `qstate-eval` binary started as a child process (one at a time), writing its
//! report into the reports directory (`--reports-dir` / `QSTATE_REPORTS_DIR`, default `eval-out`).
//! A child process, rather than a library call, for two reasons: `qstate-eval` drives this crate's
//! lab network as a library (so this crate cannot depend on it), and a benchmark's process CPU and
//! memory figures must not include the coordinator's own work.
//!
//! The scenario starts from the live network's shape (nodes, threshold, suite, refresh interval,
//! rotation period, injected latency, worker threads); the request body can override any scenario
//! field except `report.*` (the API decides where reports go) and `workload.file` (no server-side
//! file reads through the API). Reports hold public data only (the qstate-eval secret-leak test).

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::{LabConfig, merge_patch};
use crate::coordinator::ApiError;
use crate::util::{self, lock};

/// Label carried by adversary results.
const LABEL: &str = crate::adversary::SIMULATED_LABEL;

/// Where runs come from and go to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvalSettings {
    /// The `qstate-eval` binary (`None`: next to this executable, then `qstate-eval` on `PATH`).
    pub binary: Option<PathBuf>,
    /// Reports directory (one subdirectory per run).
    pub reports_dir: PathBuf,
    /// Wall-clock limit of one run; it is killed after this (`QSTATE_EVAL_MAX_SECONDS`, default
    /// 3600; 0 = no limit).
    pub max_run: Option<Duration>,
}

impl EvalSettings {
    /// From `QSTATE_EVAL_BIN` and `QSTATE_REPORTS_DIR` (default `eval-out`).
    pub fn from_env() -> Self {
        EvalSettings {
            binary: std::env::var_os("QSTATE_EVAL_BIN").filter(|v| !v.is_empty()).map(PathBuf::from),
            reports_dir: std::env::var_os("QSTATE_REPORTS_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("eval-out")),
            max_run: match std::env::var("QSTATE_EVAL_MAX_SECONDS").ok().and_then(|v| v.trim().parse::<u64>().ok()) {
                Some(0) => None,
                Some(s) => Some(Duration::from_secs(s)),
                None => Some(Duration::from_secs(3600)),
            },
        }
    }

    /// The binary to start, if it can be found.
    pub fn resolve_binary(&self) -> Option<PathBuf> {
        if let Some(b) = &self.binary {
            // Absolute, because runs start inside the reports directory.
            return b.is_file().then(|| std::path::absolute(b).unwrap_or_else(|_| b.clone()));
        }
        let name = format!("qstate-eval{}", std::env::consts::EXE_SUFFIX);
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            // Next to this binary, or one level up (test binaries live in target/<profile>/deps).
            for d in [Some(dir), dir.parent()].into_iter().flatten() {
                let p = d.join(&name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        std::env::var_os("PATH")
            .and_then(|paths| std::env::split_paths(&paths).map(|d| d.join(&name)).find(|p| p.is_file()))
    }
}

/// State of one run started through the API.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct JobView {
    /// Run id (= report id and directory name).
    pub id: String,
    /// `security`, `bench`, `network`, `tradeoff` or `all`.
    pub kind: String,
    /// `running`, `succeeded`, `failed` (a check FAILed or a section could not complete; the
    /// report exists), `error` (no report), `killed`, `cancelled` (through the API) or
    /// `timed-out` (over `QSTATE_EVAL_MAX_SECONDS`).
    pub status: String,
    /// Exit code of the child process.
    pub exit_code: Option<i32>,
    /// Start, ms since the Unix epoch.
    pub started_ts_ms: u64,
    /// End, ms since the Unix epoch.
    pub finished_ts_ms: Option<u64>,
    /// Last lines of the run's console output when it did not succeed (public progress lines).
    pub log_tail: Vec<String>,
    /// Download paths of the report, once written.
    pub downloads: BTreeMap<String, String>,
    /// A cancel was requested through the API.
    #[serde(skip)]
    pub cancel_requested: bool,
}

/// Request body of `POST /api/v1/sim/run` and `POST /api/v1/bench/run`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunReq {
    /// `bench` (default for bench/run), `network`, `tradeoff`, `all`; sim/run accepts only `security`.
    #[serde(default)]
    pub kind: Option<String>,
    /// Scenario fields (JSON merge patch over the live network's shape), e.g.
    /// `{"adversary": {"runs": 4}, "bench": {"iterations": 20}}`.
    #[serde(default)]
    pub config: Option<Value>,
    /// `key=value` overrides applied last (as `qstate-eval --set`).
    #[serde(default)]
    pub set: Vec<String>,
    /// Security check ids (security and all only).
    #[serde(default)]
    pub only: Vec<String>,
    /// Start from the live network's shape (default true); false = qstate-eval's defaults.
    #[serde(default)]
    pub from_lab: Option<bool>,
}

/// Runs started through the API.
pub struct EvalJobs {
    settings: Mutex<EvalSettings>,
    jobs: Arc<Mutex<Vec<JobView>>>,
    child: Arc<Mutex<Option<Child>>>,
    /// Serializes `start` (check-then-spawn), so two requests cannot both start a run.
    starting: Mutex<()>,
}

impl Default for EvalJobs {
    fn default() -> Self {
        Self::new(EvalSettings::from_env())
    }
}

/// Scenario keys the API refuses (it chooses the output; it never reads server files).
fn forbidden_key(key: &str) -> bool {
    let k = key.trim();
    k == "report" || k.starts_with("report.") || k == "workload.file"
}

/// Environment-variable prefixes of qstate-eval scenario overrides: removed from the child's
/// environment, so only the scenario file and `--set` decide the run (some node variables, e.g.
/// `QSTATE_ADVERSARY_STRATEGY`, would otherwise be read as scenario overrides).
const EVAL_ENV_PREFIXES: [&str; 5] =
    ["QSTATE_NETWORK_", "QSTATE_WORKLOAD_", "QSTATE_ADVERSARY_", "QSTATE_BENCH_", "QSTATE_REPORT_"];

/// `[A-Za-z0-9._-]`, 1..=96, not starting with `.`: safe as a file name everywhere.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && !id.starts_with('.')
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `YYYYMMDDThhmmssZ` for a Unix time in ms (Howard Hinnant's civil-from-days).
pub fn compact_utc(ms: u64) -> String {
    let secs = ms / 1000;
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let rem = secs % 86_400;
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", rem / 3600, (rem % 3600) / 60, rem % 60)
}

/// The scenario fields a lab configuration determines.
pub fn scenario_from_lab(c: &LabConfig) -> Value {
    json!({
        "network": {
            "nodes": c.network.nodes,
            "threshold": c.network.threshold,
            "suite": c.network.suite.id(),
            "refresh_interval_ms": c.network.refresh_interval_ms,
            "rotation_every_refreshes": c.network.rotation_every_refreshes,
            "worker_threads": c.resources.worker_threads,
            "memory_limit_mb": c.resources.memory_limit_mb,
            "sign_fanout": c.network.sign_fanout,
            "latency": {
                "mean_ms": c.latency.mean_ms,
                "jitter_ms": c.latency.jitter_ms,
                "loss": c.latency.loss,
                "max_attempts": c.latency.max_attempts,
                "retry_timeout_ms": c.latency.retry_timeout_ms,
            },
        }
    })
}

fn downloads(id: &str) -> BTreeMap<String, String> {
    ["json", "md", "html", "csv", "toml"].iter().map(|e| (e.to_string(), format!("/api/v1/reports/{id}.{e}"))).collect()
}

fn tail(path: &Path, lines: usize) -> Vec<String> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].iter().map(|s| s.to_string()).collect()
}

impl EvalJobs {
    /// Jobs with these settings.
    pub fn new(settings: EvalSettings) -> Self {
        EvalJobs {
            settings: Mutex::new(settings),
            jobs: Arc::new(Mutex::new(Vec::new())),
            child: Arc::new(Mutex::new(None)),
            starting: Mutex::new(()),
        }
    }

    /// Replace the settings (applies to the next run and listing).
    pub fn configure(&self, s: EvalSettings) {
        *lock(&self.settings) = s;
    }

    /// Current settings.
    pub fn settings(&self) -> EvalSettings {
        lock(&self.settings).clone()
    }

    /// Kill a running child (coordinator shutdown).
    pub fn kill(&self) {
        if let Some(c) = lock(&self.child).as_mut() {
            let _ = c.kill();
        }
    }

    /// Cancel the running job `id` (`POST /api/v1/reports/{id}/cancel`): its process is killed and
    /// the job ends as `cancelled`.
    pub fn cancel(&self, id: &str) -> Result<JobView, ApiError> {
        let running = lock(&self.jobs).iter().find(|j| j.id == id).map(|j| j.status == "running");
        match running {
            None => Err(ApiError::not_found(format!("no job {id:?} started by this coordinator"))),
            Some(false) => Err(ApiError::conflict(format!("job {id:?} is not running"))),
            Some(true) => {
                if let Some(j) = lock(&self.jobs).iter_mut().find(|j| j.id == id) {
                    j.cancel_requested = true;
                }
                if let Some(c) = lock(&self.child).as_mut() {
                    c.kill().map_err(|e| ApiError::internal(format!("cannot stop the run: {e}")))?;
                }
                Ok(lock(&self.jobs).iter().find(|j| j.id == id).cloned().expect("job listed"))
            }
        }
    }

    /// Every job started by this process, newest first.
    pub fn jobs(&self) -> Vec<JobView> {
        let mut v = lock(&self.jobs).clone();
        v.reverse();
        v
    }

    /// Start a run of `kind` with the scenario `base` (merge-patched by `req.config`).
    pub fn start(&self, kind: &str, base: Value, req: &RunReq) -> Result<JobView, ApiError> {
        let _one_at_a_time = lock(&self.starting);
        if lock(&self.jobs).iter().any(|j| j.status == "running") {
            return Err(ApiError::conflict(
                "an evaluation run is already running (GET /api/v1/reports shows it); one at a time",
            ));
        }
        if let Some(bad) = req.set.iter().find(|s| forbidden_key(s.split('=').next().unwrap_or(""))) {
            return Err(ApiError::bad(format!(
                "override {bad:?} is not accepted through the API (report.* and workload.file)"
            )));
        }
        if req.set.iter().any(|s| !s.contains('=')) {
            return Err(ApiError::bad("every `set` entry must be key=value"));
        }
        if let Some(bad) = req.only.iter().find(|o| !valid_id(o)) {
            return Err(ApiError::bad(format!("invalid check id {bad:?}")));
        }
        let mut scenario = if req.from_lab.unwrap_or(true) { base } else { json!({}) };
        if let Some(patch) = &req.config {
            let obj =
                patch.as_object().ok_or_else(|| ApiError::bad("`config` must be a JSON object (scenario fields)"))?;
            if obj.contains_key("report") {
                return Err(ApiError::bad(
                    "`config.report` is not accepted through the API; reports go to the reports directory",
                ));
            }
            if patch["workload"].get("file").is_some_and(|f| f.as_str() != Some("")) {
                return Err(ApiError::bad(
                    "`config.workload.file` is not accepted through the API (no server-side file reads)",
                ));
            }
            merge_patch(&mut scenario, patch.clone());
        }
        let settings = self.settings();
        let bin = settings.resolve_binary().ok_or_else(|| {
            ApiError::unavailable(
                "the qstate-eval binary was not found (set QSTATE_EVAL_BIN or --eval-bin, or build it next to qstate-node: \
                 cargo build --release -p qstate-eval)",
            )
        })?;
        let dir = settings.reports_dir.clone();
        let jobs_dir = dir.join(".jobs");
        std::fs::create_dir_all(&jobs_dir)
            .map_err(|e| ApiError::internal(format!("cannot create the reports directory: {e}")))?;
        let now = util::now_ms();
        let mut id = format!("{kind}-{}", compact_utc(now));
        let mut k = 2;
        while dir.join(&id).exists() || lock(&self.jobs).iter().any(|j| j.id == id) {
            id = format!("{kind}-{}-{k}", compact_utc(now));
            k += 1;
        }
        let scenario_path = jobs_dir.join(format!("{id}.json"));
        std::fs::write(&scenario_path, serde_json::to_vec_pretty(&scenario).unwrap_or_default())
            .map_err(|e| ApiError::internal(format!("cannot write the scenario: {e}")))?;

        // The child runs inside the reports directory and gets relative paths only: reports record
        // their command line, and an absolute path can carry the OS user name.
        let mut common: Vec<String> = vec!["--config".into(), format!(".jobs/{id}.json")];
        for s in &req.set {
            common.push("--set".into());
            common.push(s.clone());
        }
        // Validate first (fast), so a bad scenario is a 400 with qstate-eval's own message.
        // Every API-started run is held to the API budget (bounded iterations, simulated epochs,
        // transactions), checked here and again by the run itself.
        common.push("--api-budget".into());
        let mut check = Command::new(&bin);
        check.arg("config").args(&common).current_dir(&dir).stdin(Stdio::null());
        strip_env(&mut check);
        let out = check.output().map_err(|e| ApiError::internal(format!("cannot start qstate-eval: {e}")))?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let _ = std::fs::remove_file(&scenario_path);
            return Err(ApiError::bad(format!("invalid scenario: {msg}")));
        }

        let log_path = jobs_dir.join(format!("{id}.log"));
        let log = std::fs::File::create(&log_path)
            .map_err(|e| ApiError::internal(format!("cannot create the run log: {e}")))?;
        let log2 = log.try_clone().map_err(|e| ApiError::internal(e.to_string()))?;
        let mut cmd = Command::new(&bin);
        cmd.arg(kind)
            .args(&common)
            .arg("--out")
            .arg(".")
            .arg("--run-id")
            .arg(&id)
            .current_dir(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log2));
        if !req.only.is_empty() {
            cmd.arg("--only").arg(req.only.join(","));
        }
        strip_env(&mut cmd);
        let child = cmd.spawn().map_err(|e| ApiError::internal(format!("cannot start qstate-eval: {e}")))?;
        let job = JobView {
            id: id.clone(),
            kind: kind.to_string(),
            status: "running".into(),
            exit_code: None,
            started_ts_ms: now,
            finished_ts_ms: None,
            log_tail: Vec::new(),
            downloads: downloads(&id),
            cancel_requested: false,
        };
        lock(&self.jobs).push(job.clone());
        *lock(&self.child) = Some(child);
        let (jobs, slot) = (self.jobs.clone(), self.child.clone());
        let report_dir = dir.join(&id);
        std::thread::Builder::new()
            .name("qstate-eval-job".into())
            .spawn(move || watch(id, jobs, slot, report_dir, log_path, settings.max_run))
            .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(job)
    }

    /// Completed runs found in the reports directory, newest first.
    pub fn list(&self) -> Vec<Value> {
        let dir = self.settings().reports_dir;
        let mut out: Vec<(String, Value)> = Vec::new();
        let Ok(rd) = std::fs::read_dir(&dir) else { return Vec::new() };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !valid_id(&name) || !e.path().join("results.json").is_file() {
                continue;
            }
            #[derive(Deserialize)]
            struct Head {
                metadata: Value,
                summary: Value,
                #[serde(default)]
                sections: Vec<SectionHead>,
            }
            #[derive(Deserialize)]
            struct SectionHead {
                id: String,
                #[serde(default)]
                error: Option<String>,
            }
            let Ok(f) = std::fs::File::open(e.path().join("results.json")) else { continue };
            let Ok(h) = serde_json::from_reader::<_, Head>(std::io::BufReader::new(f)) else { continue };
            let m = &h.metadata;
            let started = m["started_utc"].as_str().unwrap_or("").to_string();
            out.push((
                started.clone(),
                json!({
                    "id": name,
                    "kind": m["kind"],
                    "started_utc": started,
                    "finished_utc": m["finished_utc"],
                    "duration_ms": m["duration_ms"],
                    "git_commit": m["git"]["commit"],
                    "checks": h.summary,
                    "sections": h.sections.iter().map(|s| json!({"id": s.id, "completed": s.error.is_none()})).collect::<Vec<_>>(),
                    "downloads": downloads(&name),
                }),
            ));
        }
        out.sort_by(|a, b| b.0.cmp(&a.0));
        out.into_iter().map(|(_, v)| v).collect()
    }

    /// One report file: `<id>.json` (results.json), `.md`, `.html`, `.toml` (config.toml) or
    /// `.csv` (with `table`: that table; without: an index of the run's CSV tables).
    pub fn file(&self, file: &str, table: Option<&str>) -> Result<(&'static str, Vec<u8>), ApiError> {
        let (id, ext) =
            file.rsplit_once('.').ok_or_else(|| ApiError::bad("expected <report id>.<json|csv|md|html|toml>"))?;
        if !valid_id(id) || id.contains("..") {
            return Err(ApiError::bad(format!("invalid report id {id:?}")));
        }
        let dir = self.settings().reports_dir.join(id);
        if !dir.join("results.json").is_file() && !dir.join("config.toml").is_file() {
            return Err(ApiError::not_found(format!("no report {id:?}")));
        }
        let read = |p: PathBuf| {
            std::fs::read(&p).map_err(|_| ApiError::not_found(format!("{file}: not written for this run")))
        };
        match ext {
            "json" => Ok(("application/json", read(dir.join("results.json"))?)),
            "md" => Ok(("text/markdown; charset=utf-8", read(dir.join("report.md"))?)),
            "html" => Ok(("text/html; charset=utf-8", read(dir.join("report.html"))?)),
            "toml" => Ok(("application/toml", read(dir.join("config.toml"))?)),
            "csv" => match table {
                Some(t) => {
                    if !valid_id(t) || t.contains("..") {
                        return Err(ApiError::bad(format!("invalid table name {t:?}")));
                    }
                    Ok(("text/csv; charset=utf-8", read(dir.join("csv").join(format!("{t}.csv")))?))
                }
                None => {
                    let mut names: Vec<(String, u64)> = std::fs::read_dir(dir.join("csv"))
                        .map_err(|_| ApiError::not_found(format!("{file}: no CSV tables for this run")))?
                        .flatten()
                        .filter_map(|e| {
                            let n = e.file_name().to_string_lossy().to_string();
                            let stem = n.strip_suffix(".csv")?.to_string();
                            Some((stem, e.metadata().map(|m| m.len()).unwrap_or(0)))
                        })
                        .collect();
                    names.sort();
                    let mut s = Vec::new();
                    let _ = writeln!(s, "# CSV tables of qstate-eval run {id}; download one with ?table=<table>");
                    let _ = writeln!(s, "table,bytes,download");
                    for (n, b) in names {
                        let _ = writeln!(s, "{n},{b},/api/v1/reports/{id}.csv?table={n}");
                    }
                    Ok(("text/csv; charset=utf-8", s))
                }
            },
            other => Err(ApiError::bad(format!("unknown report format {other:?} (json, csv, md, html, toml)"))),
        }
    }

    /// The JSON answer of `GET /api/v1/reports`.
    pub fn view(&self) -> Value {
        json!({
            "notice": crate::coordinator::NOTICE,
            "label": LABEL,
            "runs": self.list(),
            "jobs": self.jobs(),
        })
    }
}

fn strip_env(cmd: &mut Command) {
    for (k, _) in std::env::vars_os() {
        let k = k.to_string_lossy();
        if EVAL_ENV_PREFIXES.iter().any(|p| k.starts_with(p)) {
            cmd.env_remove(k.as_ref());
        }
    }
}

/// Wait for the child of job `id`, then record how it ended.
fn watch(
    id: String,
    jobs: Arc<Mutex<Vec<JobView>>>,
    slot: Arc<Mutex<Option<Child>>>,
    report_dir: PathBuf,
    log: PathBuf,
    max_run: Option<Duration>,
) {
    let started = std::time::Instant::now();
    let mut timed_out = false;
    let status = loop {
        let r = match lock(&slot).as_mut() {
            Some(c) => {
                if !timed_out && max_run.is_some_and(|m| started.elapsed() > m) {
                    timed_out = true;
                    let _ = c.kill();
                }
                c.try_wait()
            }
            None => break None,
        };
        match r {
            Ok(Some(s)) => break Some(s),
            Ok(None) => std::thread::sleep(Duration::from_millis(200)),
            Err(_) => break None,
        }
    };
    *lock(&slot) = None;
    let code = status.and_then(|s| s.code());
    let written = report_dir.join("results.json").is_file();
    let st = match code {
        Some(0) => "succeeded",
        Some(1) if written => "failed",
        None if !written => "killed",
        _ if written => "failed",
        _ => "error",
    };
    let mut js = lock(&jobs);
    if let Some(j) = js.iter_mut().find(|j| j.id == id) {
        let st = if j.cancel_requested && st != "succeeded" {
            "cancelled"
        } else if timed_out && st != "succeeded" {
            "timed-out"
        } else {
            st
        };
        j.status = st.into();
        j.exit_code = code;
        j.finished_ts_ms = Some(util::now_ms());
        if st != "succeeded" {
            j.log_tail = tail(&log, 20);
        }
        if !written {
            j.downloads.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_timestamps() {
        assert!(valid_id("all-20261206T080000Z"));
        assert!(valid_id("bench-20261206T080000Z-2"));
        assert!(!valid_id("../etc"));
        assert!(!valid_id(".jobs"));
        assert!(!valid_id("a/b"));
        assert!(!valid_id(""));
        assert_eq!(compact_utc(0), "19700101T000000Z");
        assert_eq!(compact_utc(1_796_520_225_500), "20261206T012345Z");
        assert!(forbidden_key("report.out_dir"));
        assert!(forbidden_key(" workload.file"));
        assert!(!forbidden_key("workload.tx_count"));
    }

    #[test]
    fn lab_shape_maps_onto_scenario_fields() {
        let mut c = LabConfig::default();
        c.latency.mean_ms = 2.6;
        let v = scenario_from_lab(&c);
        assert_eq!(v["network"]["nodes"], 5);
        assert_eq!(v["network"]["suite"], "mldsa87+slh-shake-256f");
        // Review fix: carried exactly (it used to be rounded to whole ms, so 0.4 ms became "off"),
        // with the retry settings and the signing fan-out the lab runs with.
        assert_eq!(v["network"]["latency"]["mean_ms"], 2.6);
        assert_eq!(v["network"]["latency"]["max_attempts"], 8);
        assert_eq!(v["network"]["latency"]["retry_timeout_ms"], 50);
        assert_eq!(v["network"]["sign_fanout"], "all");
    }

    #[test]
    fn listing_an_empty_or_missing_directory() {
        let dir = std::env::temp_dir().join(format!("qstate-node-evaljobs-{}", std::process::id()));
        let j = EvalJobs::new(EvalSettings { binary: None, reports_dir: dir.join("missing"), max_run: None });
        assert!(j.list().is_empty());
        assert_eq!(j.file("nope-1.json", None).unwrap_err().status, axum::http::StatusCode::NOT_FOUND);
        assert_eq!(j.file("../x.json", None).unwrap_err().status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(j.file("noext", None).unwrap_err().status, axum::http::StatusCode::BAD_REQUEST);
    }
}
