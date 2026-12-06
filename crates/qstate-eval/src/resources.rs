//! Process resource measurement for performance phases: CPU time, CPU utilization, resident set
//! size (sampled peak) and, when the binary installs a counting allocator, heap statistics.
//!
//! Everything is process-wide: every thread of this process counts (worker pools, an in-process
//! lab network, and this module's own sampler thread). CPU time comes from the OS through the
//! `cpu-time` crate (`GetProcessTimes` on Windows, accounted at timer granularity; `clock_gettime`
//! elsewhere), RSS through `memory-stats` (`GetProcessMemoryInfo`, `/proc/self/statm`,
//! `task_info`). Both are single cheap system calls. The RSS peak is the largest value seen by a
//! sampler thread polling every [`SAMPLE_INTERVAL_MS`] ms, so a shorter spike can be missed (stated
//! in every report).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::results::PhaseUsage;

/// RSS / live-heap sampling interval, ms.
pub const SAMPLE_INTERVAL_MS: u64 = 20;

/// Phases shorter than this get no CPU ratio: process CPU time is accounted at OS timer
/// granularity (about 15.6 ms per thread on Windows).
pub const MIN_CPU_WINDOW_MS: f64 = 1000.0;

/// `cpu_ms / wall_ms` if the window is long enough to mean something.
pub fn cores_busy(cpu_ms: f64, wall_ms: f64) -> Option<f64> {
    (wall_ms >= MIN_CPU_WINDOW_MS).then(|| cpu_ms / wall_ms)
}

/// True while a loop that reports CPU per operation should continue: fewer than `min` operations
/// done, or the window not yet reached (up to `cap` operations).
pub fn keep_going(done: u64, min: u64, cap: u64, started: std::time::Instant, window_ms: u64) -> bool {
    done < min || (done < cap && started.elapsed() < Duration::from_millis(window_ms))
}

/// Heap statistics from a counting global allocator installed by the binary.
pub trait HeapProbe: Send + Sync {
    /// Live heap bytes now.
    fn live_bytes(&self) -> u64;
    /// Largest live heap since the process started (exact).
    fn peak_bytes(&self) -> u64;
    /// Bytes allocated since the process started (frees not subtracted).
    fn total_allocated_bytes(&self) -> u64;
    /// What the allocator is, for reports (e.g. `cap 0.1.2 (stats) over the system allocator`).
    fn describe(&self) -> String;
}

/// This process's CPU time and RSS.
pub struct ProcessProbe {
    cores: usize,
}

impl Default for ProcessProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessProbe {
    /// Probe for the current process.
    pub fn new() -> Self {
        ProcessProbe { cores: std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) }
    }

    /// `(accumulated process CPU time ms, RSS bytes)` now; zeros where the platform reports nothing.
    pub fn sample(&self) -> (u64, u64) {
        let cpu = cpu_time::ProcessTime::try_now().map(|t| t.as_duration().as_millis() as u64).unwrap_or(0);
        (cpu, rss_bytes())
    }

    /// Logical CPUs.
    pub fn logical_cpus(&self) -> usize {
        self.cores
    }
}

/// Resident set size now, bytes (0 if the platform reports nothing).
pub fn rss_bytes() -> u64 {
    memory_stats::memory_stats().map(|m| m.physical_mem as u64).unwrap_or(0)
}

struct Sampler {
    stop: Arc<AtomicBool>,
    rss_peak: Arc<AtomicU64>,
    heap_peak: Arc<AtomicU64>,
    handle: Option<JoinHandle<()>>,
}

/// Measures one phase: create with [`Meter::start`], end with [`Meter::finish`].
pub struct Meter<'a> {
    probe: &'a ProcessProbe,
    heap: Option<&'static dyn HeapProbe>,
    started: Instant,
    cpu0: u64,
    rss0: u64,
    heap_total0: u64,
    sampler: Sampler,
}

impl<'a> Meter<'a> {
    /// Start measuring now (spawns the sampler thread). Heap figures come from the probe
    /// registered with [`register_heap_probe`], if any.
    pub fn start(probe: &'a ProcessProbe) -> Self {
        let heap = heap_probe();
        let (cpu0, rss0) = probe.sample();
        let heap_total0 = heap.map_or(0, |h| h.total_allocated_bytes());
        let stop = Arc::new(AtomicBool::new(false));
        let rss_peak = Arc::new(AtomicU64::new(rss0));
        let heap_peak = Arc::new(AtomicU64::new(heap.map_or(0, |h| h.live_bytes())));
        let (s, rp, hp) = (stop.clone(), rss_peak.clone(), heap_peak.clone());
        let handle = std::thread::Builder::new()
            .name("qstate-eval-sampler".into())
            .spawn(move || {
                while !s.load(Ordering::Relaxed) {
                    rp.fetch_max(rss_bytes(), Ordering::Relaxed);
                    if let Some(h) = heap {
                        hp.fetch_max(h.live_bytes(), Ordering::Relaxed);
                    }
                    std::thread::sleep(Duration::from_millis(SAMPLE_INTERVAL_MS));
                }
            })
            .ok();
        Meter {
            probe,
            heap,
            started: Instant::now(),
            cpu0,
            rss0,
            heap_total0,
            sampler: Sampler { stop, rss_peak, heap_peak, handle },
        }
    }

    /// Stop measuring and return the phase's usage.
    pub fn finish(mut self) -> PhaseUsage {
        let wall = self.started.elapsed();
        self.sampler.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.sampler.handle.take() {
            let _ = h.join();
        }
        let (cpu1, rss1) = self.probe.sample();
        let wall_ms = wall.as_secs_f64() * 1e3;
        let cpu_ms = cpu1.saturating_sub(self.cpu0) as f64;
        let busy = cores_busy(cpu_ms, wall_ms);
        let heap = self.heap;
        let heap_live_end = heap.map(|h| h.live_bytes());
        PhaseUsage {
            wall_ms,
            cpu_ms,
            cores_busy: busy,
            cpu_utilization: busy.map(|b| b / self.probe.logical_cpus() as f64),
            rss_start_bytes: self.rss0,
            rss_end_bytes: rss1,
            rss_peak_sampled_bytes: self.sampler.rss_peak.load(Ordering::Relaxed).max(rss1).max(self.rss0),
            heap_allocated_bytes: heap.map(|h| h.total_allocated_bytes().saturating_sub(self.heap_total0)),
            heap_live_peak_sampled_bytes: heap
                .map(|_| self.sampler.heap_peak.load(Ordering::Relaxed).max(heap_live_end.unwrap_or(0))),
            heap_peak_process_bytes: heap.map(|h| h.peak_bytes()),
            sample_interval_ms: SAMPLE_INTERVAL_MS,
        }
    }
}

/// The heap probe registered for this process (set once by the binary).
static GLOBAL_HEAP: std::sync::OnceLock<&'static dyn HeapProbe> = std::sync::OnceLock::new();

/// Register the process's counting allocator (call once, from `main`). Returns false if one was
/// already registered.
pub fn register_heap_probe(p: &'static dyn HeapProbe) -> bool {
    GLOBAL_HEAP.set(p).is_ok()
}

/// The registered heap probe, if any.
pub fn heap_probe() -> Option<&'static dyn HeapProbe> {
    GLOBAL_HEAP.get().copied()
}

/// The memory limit of this process's cgroup in MiB, if it has one: cgroup v2 `memory.max` or
/// cgroup v1 `memory.limit_in_bytes` (Linux; `None` elsewhere or without a limit).
pub fn cgroup_memory_limit_mb() -> Option<u64> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    // The process's own cgroup path (v2: one line "0::/path").
    let own = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|t| t.lines().find_map(|l| l.strip_prefix("0::").map(|p| p.trim().to_string())));
    let mut candidates = Vec::new();
    if let Some(p) = own {
        candidates.push(format!("/sys/fs/cgroup{}/memory.max", if p == "/" { String::new() } else { p }));
    }
    candidates.push("/sys/fs/cgroup/memory.max".to_string());
    candidates.push("/sys/fs/cgroup/memory/memory.limit_in_bytes".to_string());
    for c in candidates {
        let Ok(v) = std::fs::read_to_string(&c) else { continue };
        let v = v.trim();
        if v == "max" {
            return None;
        }
        if let Ok(bytes) = v.parse::<u64>() {
            // cgroup v1 reports "no limit" as a huge page-aligned number.
            return (bytes < (1u64 << 60)).then_some(bytes / (1024 * 1024));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "calibration printout; run with --ignored --nocapture"]
    fn sample_cost() {
        // Why the probe does not use sysinfo: cost of 200 sysinfo process refreshes of this process.
        use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
        let p = ProcessProbe::new();
        let pid = sysinfo::get_current_pid().expect("pid");
        let mut sys = System::new().expect("sysinfo");
        let (c0, _) = p.sample();
        let t = std::time::Instant::now();
        for _ in 0..200 {
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[pid]),
                false,
                ProcessRefreshKind::nothing().with_cpu().with_memory(),
            );
            std::hint::black_box(sys.process(pid).map(|x| x.memory()));
        }
        let (c1, _) = p.sample();
        println!(
            "sysinfo 0.40, 200 process refreshes (cpu + memory, this pid only): wall {:?}, process CPU {} ms",
            t.elapsed(),
            c1 - c0
        );
        // The probe used by the harness (cpu-time + memory-stats).
        let (c0, _) = p.sample();
        let t = std::time::Instant::now();
        for _ in 0..200 {
            std::hint::black_box(p.sample());
        }
        let (c1, _) = p.sample();
        println!(
            "ProcessProbe (cpu-time + memory-stats), 200 samples: wall {:?}, process CPU {} ms",
            t.elapsed(),
            c1 - c0
        );
        let m = Meter::start(&p);
        std::thread::sleep(Duration::from_millis(3000));
        let u = m.finish();
        println!(
            "Meter over 3 s of sleep (sampler every {SAMPLE_INTERVAL_MS} ms): process CPU {} ms, cores busy {:?}",
            u.cpu_ms, u.cores_busy
        );
        // The lab's latency injection: what tokio::time::sleep of 1, 2, 5, 20 ms takes here.
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("runtime");
        for ms in [1u64, 2, 5, 20] {
            let xs: Vec<u64> = rt.block_on(async {
                let mut v = Vec::new();
                for _ in 0..20 {
                    let t0 = Instant::now();
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    v.push(t0.elapsed().as_micros() as u64);
                }
                v
            });
            let s = crate::stats::Summary::of_us_as_ms(&xs).expect("samples");
            println!("tokio::time::sleep({ms} ms) x20: min {:.3} ms, p50 {:.3} ms, max {:.3} ms", s.min, s.p50, s.max);
        }
    }

    #[test]
    fn meter_reports_this_process() {
        let probe = ProcessProbe::new();
        let m = Meter::start(&probe);
        // Burn a little CPU.
        let mut x = 0u64;
        for i in 0..2_000_000u64 {
            x = x.wrapping_mul(31).wrapping_add(i);
        }
        std::hint::black_box(x);
        let u = m.finish();
        assert!(u.wall_ms > 0.0);
        assert!(u.rss_peak_sampled_bytes >= u.rss_end_bytes);
        assert!(u.rss_end_bytes > 0, "{u:?}");
        assert_eq!(u.heap_allocated_bytes.is_some(), heap_probe().is_some());
    }
}
