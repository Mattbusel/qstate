//! `refresh`: custody refresh round latency and CPU time vs committee size, library only (no
//! network). A deployment holds one Shamir sharing of every node's 32-byte seed, so one round
//! refreshes `n` sharings: here `n` `proactive::Committee`s, each refreshed with
//! `Committee::refresh_round` (HJKY zero-sharing dealt by all `n` members, validated, applied,
//! re-committed; OS randomness, the production path). Rounds run on the worker pool.

use std::time::Instant;

use qstate::proactive::Committee;
use qstate::shamir::Params;
use rand_core::Rng;
use serde_json::Value;
use zeroize::Zeroizing;

use super::{PerfCtx, SUMMARY_COLS, SectionBuilder, SectionOutput, fmt_ms, ns, summary_values};
use crate::resources::keep_going;
use crate::results::RawTable;
use crate::stats::Summary;

/// Library refresh cost at one committee size.
#[derive(Clone, Copy, Debug)]
pub struct LibRefreshCost {
    /// Committee size.
    pub n: u8,
    /// Threshold.
    pub t: u8,
    /// Median wall time of one round (all `n` sharings), ms.
    pub p50_ms: f64,
    /// Process CPU time per round, ms (CPU over the measured rounds / rounds; `None` if the
    /// rounds took less than the CPU accounting window).
    pub cpu_ms_per_round: Option<f64>,
}

/// Run the section over committee sizes `points`; returns the section and the per-size costs.
pub fn run(ctx: &PerfCtx<'_>, points: &[(u8, u8)]) -> Result<(SectionOutput, Vec<LibRefreshCost>), String> {
    let mut sb = SectionBuilder::new("refresh", &ctx.probe);
    let (warmup, iters) = ctx.iterations();
    sb.method(format!(
        "For each committee size n (threshold t): n Committees (one 32-byte secret each, as every node's seed is shared) dealt \
         with Committee::deal; {warmup} unrecorded rounds, then {iters} timed rounds, each = Committee::refresh_round on \
         all n sharings (wall time per round). CPU per round = process CPU time of a separate untimed loop of whole rounds \
         spanning bench.cpu_window_ms = {} ms, divided by its rounds. Worker pool: {} threads.",
        ctx.cfg.bench.cpu_window_ms,
        crate::worker_threads(ctx.cfg)
    ));
    let mut raw = RawTable::new(
        "refresh_samples",
        "One row per measured library refresh round: n, t, iteration, wall time in ns (all n sharings refreshed).",
        &["n", "t", "iteration", "round_ns"],
    );
    let mut runs = RawTable::new(
        "refresh_runs",
        "One row per committee size: timed rounds (in refresh_samples), then a separate untimed loop of whole rounds for \
         CPU time: its rounds, wall time and process CPU time (ms).",
        &["n", "t", "timed_rounds", "cpu_loop_rounds", "cpu_loop_wall_ms", "cpu_loop_cpu_ms"],
    );
    let e = |x: qstate::Error| x.to_string();
    for &(n, t) in points {
        let mut rng = ctx.rng(&format!("refresh/{n}/{t}"));
        let params = Params::new(t, n).map_err(e)?;
        let mut committees = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let mut secret = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(secret.as_mut_slice());
            ctx.register(secret.as_slice());
            committees.push(Committee::deal(secret.as_slice(), params, &mut rng).map_err(e)?);
        }
        for _ in 0..warmup {
            for c in committees.iter_mut() {
                c.refresh_round().map_err(e)?;
            }
        }
        for i in 0..iters as u64 {
            let t0 = Instant::now();
            for c in committees.iter_mut() {
                c.refresh_round().map_err(e)?;
            }
            raw.push(vec![n.into(), t.into(), i.into(), ns(t0.elapsed()).into()]);
        }
        // CPU per round: a separate untimed loop of whole rounds spanning the CPU accounting window.
        let window = ctx.cfg.bench.cpu_window_ms;
        let (c0, _) = ctx.probe.sample();
        let start = Instant::now();
        let mut done = 0u64;
        while keep_going(done, 1, 10_000_000, start, window) {
            for c in committees.iter_mut() {
                c.refresh_round().map_err(e)?;
            }
            done += 1;
        }
        let wall = start.elapsed().as_secs_f64() * 1e3;
        let (c1, _) = ctx.probe.sample();
        runs.push(vec![
            n.into(),
            t.into(),
            (iters as u64).into(),
            done.into(),
            wall.into(),
            (c1.saturating_sub(c0) as f64).into(),
        ]);
    }

    let mut cols = vec!["n", "t"];
    cols.extend(SUMMARY_COLS);
    cols.extend(["cpu_ms_per_round", "cores_busy"]);
    let mut summary = RawTable::derived(
        "refresh_summary",
        "Per committee size: round latency order statistics (ms) from refresh_samples; CPU per round and cores busy from the \
         untimed loop in refresh_runs.",
        &["refresh_samples", "refresh_runs"],
        &cols,
    );
    let mut costs = Vec::new();
    for &(n, t) in points {
        let xs: Vec<f64> = raw
            .rows
            .iter()
            .filter(|r| r[0].as_u64() == Some(n as u64))
            .filter_map(|r| r[3].as_u64())
            .map(|x| x as f64 / 1e6)
            .collect();
        let s = Summary::of(&xs);
        let run = runs.rows.iter().find(|r| r[0].as_u64() == Some(n as u64));
        let g = |r: &Vec<Value>, i: usize| r[i].as_f64().unwrap_or(0.0);
        let (timed, rounds, wall, cpu) = run
            .map(|r| (r[2].as_u64().unwrap_or(0), r[3].as_u64().unwrap_or(0), g(r, 4), g(r, 5)))
            .unwrap_or((0, 0, 0.0, 0.0));
        let busy = crate::resources::cores_busy(cpu, wall);
        let cpu_per = (rounds > 0 && busy.is_some()).then(|| cpu / rounds as f64);
        let mut row: Vec<Value> = vec![n.into(), t.into()];
        row.extend(summary_values(s));
        row.push(cpu_per.map_or(Value::Null, Value::from));
        row.push(busy.map_or(Value::Null, Value::from));
        summary.push(row);
        if let Some(s) = s {
            costs.push(LibRefreshCost { n, t, p50_ms: s.p50, cpu_ms_per_round: cpu_per });
            sb.finding(format!(
                "n = {n}, t = {t}: refresh round p50 {} (p99 {}) over {timed} timed rounds; {} of process CPU per round \
                 (untimed loop of {rounds} rounds).",
                fmt_ms(s.p50),
                fmt_ms(s.p99),
                cpu_per.map_or("no CPU figure (window too short)".to_string(), |c| format!("{c:.3} ms"))
            ));
        }
    }
    sb.limitation(
        "Compute only: no serialization, network or commitment publication (see network-refresh). Process CPU time has the OS \
         timer's granularity; with few or very short rounds the per-round CPU figure is coarse.",
    );
    sb.limitation(
        "Committee::refresh_round parallelizes inside each round on the worker pool; for rounds of microseconds the pool's \
         idle threads spin between rounds, so CPU per round (and cores_busy) can exceed the round's wall time several times \
         over. That spin is real process CPU, but it is pool overhead, not refresh arithmetic (compare DESIGN.md Finding 3).",
    );
    sb.limitation("Refresh is not verifiable secret sharing (gap G2): honest dealers are assumed.");
    sb.table(raw);
    sb.table(runs);
    sb.table(summary);
    let sizes: Vec<String> = points.iter().map(|(n, t)| format!("{t}-of-{n}")).collect();
    Ok((sb.finish(format!("Library custody refresh rounds for committees {}.", sizes.join(", "))), costs))
}
