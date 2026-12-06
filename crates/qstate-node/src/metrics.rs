//! Measurements recorded by the coordinator: raw samples, outcome counters, process usage.
//!
//! Percentiles are computed from the recorded samples (nearest-rank: the `p`-th percentile of `n`
//! sorted samples is sample number `ceil(p/100 * n)`), never estimated or written by hand. Every
//! series keeps at most [`MAX_SAMPLES`] samples; `truncated` says when that cap was hit.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

use crate::util;
use crate::wire::ProcessStats;

/// Per-series sample cap.
pub const MAX_SAMPLES: usize = 1_000_000;

/// The latency series the coordinator records (all in microseconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Series {
    /// Submission to ledger verdict of one transaction (signing round trip + ledger apply).
    TxLatency,
    /// One node signing one authorization (measured on the node).
    NodeSign,
    /// Coordinator checking one returned authorization (`KeySet::verify_authorization`).
    AuthVerify,
    /// Ledger validation + application of one signed transaction (re-verifies `t` signatures).
    LedgerApply,
    /// One custody refresh round, coordinator view (deal + validate + commit over the network).
    RefreshRound,
    /// Slowest node's compute time within a refresh round: per node, deal plus commit compute
    /// (the validation step reports no time), then the maximum over the dealers.
    RefreshNodeCompute,
    /// One key-set rotation (prepare, sign, ledger, commit, custody re-deal).
    Rotation,
    /// One node recovery (begin, helpers, reconstruct, verify).
    Recovery,
    /// One custody (re-)deal.
    CustodyDeal,
    /// Key generation on a node.
    Keygen,
}

impl Series {
    /// Every series.
    pub const ALL: [Series; 10] = [
        Series::TxLatency,
        Series::NodeSign,
        Series::AuthVerify,
        Series::LedgerApply,
        Series::RefreshRound,
        Series::RefreshNodeCompute,
        Series::Rotation,
        Series::Recovery,
        Series::CustodyDeal,
        Series::Keygen,
    ];
}

/// Summary of one series, milliseconds.
#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct Summary {
    /// Samples recorded.
    pub count: usize,
    /// Smallest.
    pub min_ms: f64,
    /// Arithmetic mean.
    pub mean_ms: f64,
    /// Median (nearest rank).
    pub p50_ms: f64,
    /// 95th percentile (nearest rank).
    pub p95_ms: f64,
    /// 99th percentile (nearest rank).
    pub p99_ms: f64,
    /// Largest.
    pub max_ms: f64,
    /// True if the sample cap was reached and later samples were not kept.
    pub truncated: bool,
}

/// Nearest-rank percentile of sorted, non-empty `sorted`.
pub fn nearest_rank(sorted: &[u64], p: f64) -> u64 {
    let n = sorted.len();
    let rank = ((p / 100.0) * n as f64).ceil() as usize;
    sorted[rank.clamp(1, n) - 1]
}

/// Summarize microsecond samples.
pub fn summarize(samples: &[u64], truncated: bool) -> Summary {
    if samples.is_empty() {
        return Summary { truncated, ..Default::default() };
    }
    let mut s = samples.to_vec();
    s.sort_unstable();
    let ms = |us: u64| us as f64 / 1000.0;
    let sum: u128 = s.iter().map(|&x| x as u128).sum();
    Summary {
        count: s.len(),
        min_ms: ms(s[0]),
        mean_ms: sum as f64 / s.len() as f64 / 1000.0,
        p50_ms: ms(nearest_rank(&s, 50.0)),
        p95_ms: ms(nearest_rank(&s, 95.0)),
        p99_ms: ms(nearest_rank(&s, 99.0)),
        max_ms: ms(s[s.len() - 1]),
        truncated,
    }
}

#[derive(Default)]
struct Inner {
    series: BTreeMap<Series, (Vec<u64>, bool)>,
    outcomes: BTreeMap<String, u64>,
    counters: BTreeMap<&'static str, u64>,
    first_tx: Option<Instant>,
    last_tx: Option<Instant>,
}

/// The coordinator's measurement store (reset with the network).
pub struct Metrics {
    started: Mutex<Instant>,
    inner: Mutex<Inner>,
    process: ProcessProbe,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    /// Empty store.
    pub fn new() -> Self {
        Metrics {
            started: Mutex::new(Instant::now()),
            inner: Mutex::new(Inner::default()),
            process: ProcessProbe::new(),
        }
    }

    /// Forget every sample (process CPU/RSS counters are cumulative and are not reset).
    pub fn reset(&self) {
        *util::lock(&self.inner) = Inner::default();
        *util::lock(&self.started) = Instant::now();
    }

    /// Time since the last reset.
    pub fn elapsed(&self) -> Duration {
        util::lock(&self.started).elapsed()
    }

    /// Record one sample.
    pub fn record(&self, s: Series, d: Duration) {
        self.record_us(s, util::us(d));
    }

    /// Record one sample given in microseconds.
    pub fn record_us(&self, s: Series, us: u64) {
        let mut i = util::lock(&self.inner);
        let (v, trunc) = i.series.entry(s).or_default();
        if v.len() < MAX_SAMPLES {
            v.push(us);
        } else {
            *trunc = true;
        }
    }

    /// Count one transaction outcome (`authorized`, `rejected: <reason>`, `failed: <reason>`).
    pub fn outcome(&self, key: &str) {
        let mut i = util::lock(&self.inner);
        *i.outcomes.entry(key.to_string()).or_default() += 1;
    }

    /// Mark a submitted transaction's time (for throughput).
    pub fn tx_seen(&self) {
        let mut i = util::lock(&self.inner);
        let now = Instant::now();
        i.first_tx.get_or_insert(now);
        i.last_tx = Some(now);
    }

    /// Bump a named counter.
    pub fn count(&self, name: &'static str) {
        *util::lock(&self.inner).counters.entry(name).or_default() += 1;
    }

    /// Value of a named counter.
    pub fn counter(&self, name: &'static str) -> u64 {
        util::lock(&self.inner).counters.get(name).copied().unwrap_or(0)
    }

    /// Summary of every series. The samples are copied under the lock and sorted outside it, so
    /// recording (on the transaction path) never waits for a sort. Call it off the async workers.
    pub fn summaries(&self) -> BTreeMap<Series, Summary> {
        let copies: Vec<(Series, Vec<u64>, bool)> = {
            let i = util::lock(&self.inner);
            Series::ALL
                .iter()
                .map(|s| {
                    let (v, t) = i.series.get(s).map(|(v, t)| (v.clone(), *t)).unwrap_or_default();
                    (*s, v, t)
                })
                .collect()
        };
        copies.into_iter().map(|(s, v, t)| (s, summarize(&v, t))).collect()
    }

    /// One page of raw samples (microseconds, recording order): for each selected series (all if
    /// `series` is `None`), `(total samples, samples[offset..offset + limit])`.
    pub fn raw_page(&self, series: Option<Series>, offset: usize, limit: usize) -> BTreeMap<Series, (usize, Vec<u64>)> {
        let i = util::lock(&self.inner);
        Series::ALL
            .iter()
            .filter(|s| series.is_none_or(|x| x == **s))
            .map(|s| {
                let v = i.series.get(s).map(|(v, _)| v.as_slice()).unwrap_or(&[]);
                let start = offset.min(v.len());
                let end = start.saturating_add(limit).min(v.len());
                (*s, (v.len(), v[start..end].to_vec()))
            })
            .collect()
    }

    /// Raw samples of every series, microseconds, in recording order.
    pub fn raw(&self) -> BTreeMap<Series, Vec<u64>> {
        let i = util::lock(&self.inner);
        Series::ALL.iter().map(|s| (*s, i.series.get(s).map(|(v, _)| v.clone()).unwrap_or_default())).collect()
    }

    /// Outcome counters.
    pub fn outcomes(&self) -> BTreeMap<String, u64> {
        util::lock(&self.inner).outcomes.clone()
    }

    /// Wall seconds between the first and the last submitted transaction (None before two).
    pub fn tx_span(&self) -> Option<Duration> {
        let i = util::lock(&self.inner);
        match (i.first_tx, i.last_tx) {
            (Some(a), Some(b)) if b > a => Some(b - a),
            _ => None,
        }
    }

    /// This process's resource usage now.
    pub fn process(&self) -> ProcessStats {
        self.process.sample()
    }
}

/// Samples this process's CPU time and RSS through `sysinfo`.
pub struct ProcessProbe {
    sys: Mutex<Option<System>>,
    pid: Option<Pid>,
    started: Instant,
    peak_rss: Mutex<u64>,
    cores: usize,
    /// (time, CPU ms) of the sample the recent rate is measured from.
    last: Mutex<Option<(Instant, u64)>>,
}

impl Default for ProcessProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessProbe {
    /// Probe for the current process.
    pub fn new() -> Self {
        let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        ProcessProbe {
            sys: Mutex::new(System::new().ok()),
            pid: sysinfo::get_current_pid().ok(),
            started: Instant::now(),
            peak_rss: Mutex::new(0),
            cores,
            last: Mutex::new(None),
        }
    }

    /// Current usage (zeros where the platform gives nothing).
    pub fn sample(&self) -> ProcessStats {
        let wall_ms = util::us(self.started.elapsed()) / 1000;
        let (mut cpu_time_ms, mut rss) = (0, 0);
        if let Some(pid) = self.pid {
            let mut sys = util::lock(&self.sys);
            if let Some(sys) = sys.as_mut() {
                sys.refresh_processes_specifics(
                    ProcessesToUpdate::Some(&[pid]),
                    false,
                    ProcessRefreshKind::nothing().with_cpu().with_memory(),
                );
                if let Some(p) = sys.process(pid) {
                    cpu_time_ms = p.accumulated_cpu_time();
                    rss = p.memory();
                }
            }
        }
        let peak = {
            let mut p = util::lock(&self.peak_rss);
            *p = (*p).max(rss);
            *p
        };
        let cores_busy = if wall_ms > 0 { cpu_time_ms as f64 / wall_ms as f64 } else { 0.0 };
        let cores_busy_recent = {
            let now = Instant::now();
            let mut last = util::lock(&self.last);
            match *last {
                Some((t, cpu)) if now.duration_since(t) >= Duration::from_millis(500) => {
                    let r = cpu_time_ms.saturating_sub(cpu) as f64 / util::ms(now.duration_since(t));
                    *last = Some((now, cpu_time_ms));
                    Some(r)
                }
                Some((t, cpu)) => {
                    // Too soon for a stable rate: report the rate over the elapsed part, keep the base.
                    let dt = util::ms(now.duration_since(t));
                    (dt > 0.0).then(|| cpu_time_ms.saturating_sub(cpu) as f64 / dt)
                }
                None => {
                    *last = Some((now, cpu_time_ms));
                    None
                }
            }
        };
        ProcessStats {
            pid: self.pid.map(|p| p.as_u32()).unwrap_or(0),
            cpu_time_ms,
            wall_ms,
            cores_busy,
            cores_busy_recent,
            cpu_utilization: cores_busy / self.cores as f64,
            rss_bytes: rss,
            peak_rss_bytes_sampled: peak,
            logical_cores: self.cores,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_percentiles() {
        let s: Vec<u64> = (1..=100).collect();
        assert_eq!(nearest_rank(&s, 50.0), 50);
        assert_eq!(nearest_rank(&s, 95.0), 95);
        assert_eq!(nearest_rank(&s, 99.0), 99);
        assert_eq!(nearest_rank(&s, 100.0), 100);
        assert_eq!(nearest_rank(&[7], 99.0), 7);
        let s = [10, 20, 30, 40];
        assert_eq!(nearest_rank(&s, 50.0), 20);
        assert_eq!(nearest_rank(&s, 95.0), 40);
    }

    #[test]
    fn summary_from_samples() {
        let sum = summarize(&[3000, 1000, 2000], false);
        assert_eq!(sum.count, 3);
        assert_eq!(sum.min_ms, 1.0);
        assert_eq!(sum.p50_ms, 2.0);
        assert_eq!(sum.max_ms, 3.0);
        assert_eq!(sum.mean_ms, 2.0);
        assert_eq!(summarize(&[], false).count, 0);
    }

    #[test]
    fn process_probe_reports_this_process() {
        let p = ProcessProbe::new().sample();
        assert!(p.logical_cores >= 1);
        assert_eq!(p.pid, std::process::id());
        assert!(p.rss_bytes > 0, "{p:?}");
    }
}
