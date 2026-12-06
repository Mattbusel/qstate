//! `tradeoff`: the security-performance tradeoff as the refresh interval changes.
//!
//! For every refresh interval of the compromise-window sweep (`adversary.refresh_sweep_ms`, or the
//! intervals derived from `network.refresh_interval_ms`), the simulator (`qstate::sim::interval_sweep`,
//! an adversary of fixed speed, `adversary.runs` seeded runs) gives the compromise window in time:
//! how soon the custody secret falls and how long the adversary can sign. Next to it: what the
//! refresh cadence costs per hour, from operations measured in this run on the lab network (CPU
//! time and bytes per refresh round and per key-set rotation at the configured committee size) and
//! the library (compute-only CPU per refresh round), multiplied by the configured refresh and rotation
//! cadence of that interval (3.6e6 / interval refreshes per hour, divided by
//! `network.rotation_every_refreshes` for rotations). Review fix: the rates used to be event counts
//! inside the short simulated horizon, which dropped the final boundary and every rotation whose
//! period exceeded the horizon (0 rotations per hour at 4000 ms).
//!
//! The adversary results are a simulated operational attack (classical simulation; no quantum
//! cryptanalysis performed).

use qstate::sim;
use serde_json::Value;

use super::network::NetworkCosts;
use super::refresh::LibRefreshCost;
use super::{PerfCtx, SectionBuilder, SectionOutput, fmt_bytes};
use crate::results::RawTable;
use crate::security::model;

fn mean(xs: impl IntoIterator<Item = f64>) -> f64 {
    let (mut s, mut n) = (0.0, 0u64);
    for x in xs {
        s += x;
        n += 1;
    }
    if n == 0 { 0.0 } else { s / n as f64 }
}

/// Run the section with the measured costs.
pub fn run(ctx: &PerfCtx<'_>, net: &NetworkCosts, lib: Option<&LibRefreshCost>) -> Result<SectionOutput, String> {
    let cfg = ctx.cfg;
    let mut sb = SectionBuilder::new("tradeoff", &ctx.probe);
    sb.simulated();
    let spec = cfg.interval_sweep_spec();
    let rows = sim::interval_sweep(&spec).map_err(|e| e.to_string())?;
    let tick = spec.tick_ms;
    let epochs = spec.epochs();
    let horizon_ms = epochs * tick;
    sb.method(format!(
        "Simulator: {} runs per interval (seeds {}..), adversary {} taking {} node(s) every {} ms with capabilities [{}], \
         {} ms simulated per run, tick {tick} ms; key-set rotation every {} refreshes; ratchet {:?}. Compromise window = \
         simulated time during which the adversary held t current signing keys; custody falls when it holds t shares of one epoch.",
        spec.runs,
        cfg.adversary.seed,
        cfg.adversary.strategy.as_str(),
        cfg.adversary.nodes_per_epoch,
        spec.compromise_period_ms,
        cfg.adversary.capabilities.join(", "),
        spec.duration_ms,
        cfg.network.rotation_every_refreshes,
        cfg.network.ratchet,
    ));
    sb.method(format!(
        "Costs measured in this run at n = {}, t = {} on the lab network: {} and {} per refresh round{}. \
         Per hour = configured cadence of the interval (3.6e6 / interval refreshes, rotations = refreshes / \
         rotation_every_refreshes) x cost per operation; refreshes the simulator skipped for lack of live nodes are not \
         subtracted (simulated counts are in tradeoff_runs). Rows whose rotation period is at least the simulated horizon \
         are flagged signing_window_censored: their signing times end with the run, not at a rotation. Totals are left \
         empty when a rotation cost is needed but was not measured. The library column uses the compute-only CPU per \
         round of the refresh section (no serialization or HTTP).",
        net.n,
        net.t,
        net.refresh_cpu_ms.map_or("no process CPU figure".to_string(), |c| format!("{c:.3} ms process CPU")),
        fmt_bytes(net.refresh_bytes),
        match (net.rotation_cpu_ms, net.rotation_bytes) {
            (c, Some(b)) => format!(
                "; {} and {} per key-set rotation (including the custody re-deal)",
                c.map_or("no process CPU figure".to_string(), |c| format!("{c:.1} ms process CPU")),
                fmt_bytes(b)
            ),
            _ => "; no rotation measured (bench.rotations = 0), so rotation costs are left empty".into(),
        }
    ));

    let mut runs_t = RawTable::new(
        "tradeoff_runs",
        "One simulator run per refresh interval (fixed adversary speed): custody recovery and signing capability in time.",
        &[
            "refresh_interval_ms",
            "run",
            "seed",
            "secret_recovered",
            "recovery_time_ms",
            "signing_time_ms",
            "longest_signing_ms",
            "refreshes_completed",
            "refreshes_skipped",
            "key_evolutions",
        ],
    );
    for row in &rows {
        for (i, r) in row.runs.iter().enumerate() {
            runs_t.push(vec![
                row.refresh_interval_ms.into(),
                (i as u64).into(),
                r.seed.map_or(Value::Null, Value::from),
                r.recovered_at_epoch.is_some().into(),
                r.recovered_at_epoch.map_or(Value::Null, |e| (e * tick).into()),
                (r.signing_epochs * tick).into(),
                (r.longest_signing_run * tick).into(),
                r.refreshes_completed.into(),
                r.refreshes_skipped.into(),
                r.key_evolutions.into(),
            ]);
        }
    }
    let mut cost_t = RawTable::derived(
        "tradeoff_unit_costs",
        "Per-operation costs used by the tradeoff, as measured in this run (network-refresh and refresh sections).",
        &["network_refresh_runs", "network_refresh_traffic", "refresh_runs"],
        &["source", "n", "t", "quantity", "value", "unit"],
    );
    let mut push_cost = |source: &str, q: &str, v: Option<f64>, unit: &str| {
        cost_t.push(vec![
            source.into(),
            net.n.into(),
            net.t.into(),
            q.into(),
            v.map_or(Value::Null, Value::from),
            unit.into(),
        ]);
    };
    push_cost("lab network", "cpu_per_refresh_round", net.refresh_cpu_ms, "ms");
    push_cost("lab network", "bytes_per_refresh_round", Some(net.refresh_bytes), "bytes");
    push_cost("lab network", "cpu_per_rotation", net.rotation_cpu_ms, "ms");
    push_cost("lab network", "bytes_per_rotation", net.rotation_bytes, "bytes");
    push_cost("library", "cpu_per_refresh_round", lib.and_then(|l| l.cpu_ms_per_round), "ms");

    let mut sum = RawTable::derived(
        "tradeoff",
        "Per refresh interval: compromise window from tradeoff_runs (time units) next to the hourly overhead = configured refresh \
         and rotation cadence of the interval x tradeoff_unit_costs; signing_window_censored marks rows whose rotation \
         period reaches the simulated horizon. Claims from the security model (guaranteed = the adversary's budget stays below t in the window).",
        &["tradeoff_runs", "tradeoff_unit_costs"],
        &[
            "refresh_interval_ms",
            "runs",
            "custody_recovered_runs",
            "mean_recovery_time_ms",
            "signing_runs",
            "mean_signing_time_ms",
            "max_longest_signing_ms",
            "signing_time_fraction",
            "refreshes_per_hour",
            "rotations_per_hour",
            "rotation_period_ms",
            "signing_window_censored",
            "refresh_cpu_s_per_hour",
            "refresh_cpu_s_per_hour_library",
            "refresh_bytes_per_hour",
            "rotation_cpu_s_per_hour",
            "rotation_bytes_per_hour",
            "total_cpu_s_per_hour",
            "total_bytes_per_hour",
            "custody_claim",
            "signing_claim",
        ],
    );
    for row in &rows {
        let rs = &row.runs;
        let nr = rs.len() as u64;
        let rec: Vec<f64> = rs.iter().filter_map(|r| r.recovered_at_epoch.map(|e| (e * tick) as f64)).collect();
        let signing_runs = rs.iter().filter(|r| r.signing_epochs > 0).count() as u64;
        let mean_sign = mean(rs.iter().map(|r| (r.signing_epochs * tick) as f64));
        let max_longest = rs.iter().map(|r| r.longest_signing_run * tick).max().unwrap_or(0);
        let frac = mean(rs.iter().map(|r| r.signing_epochs as f64 / epochs.max(1) as f64));
        let (rph, kph, rot_period) =
            model::configured_rates(row.refresh_interval_ms, cfg.network.rotation_every_refreshes, row.config.ratchet);
        let censored = rot_period.is_none_or(|p| p >= horizon_ms);
        let ref_cpu = net.refresh_cpu_ms.map(|c| rph * c / 1e3);
        let ref_cpu_lib = lib.and_then(|l| l.cpu_ms_per_round).map(|c| rph * c / 1e3);
        let ref_bytes = rph * net.refresh_bytes;
        // No rotation at this interval costs nothing; a needed but unmeasured cost stays unknown.
        let rot_cpu = if kph == 0.0 { Some(0.0) } else { net.rotation_cpu_ms.map(|c| kph * c / 1e3) };
        let rot_bytes = if kph == 0.0 { Some(0.0) } else { net.rotation_bytes.map(|b| kph * b) };
        let total_cpu = ref_cpu.zip(rot_cpu).map(|(a, b)| a + b);
        let total_bytes = rot_bytes.map(|b| ref_bytes + b);
        let pred = model::predict(&row.config);
        let mean_rec = (!rec.is_empty()).then(|| mean(rec.iter().copied()));
        sum.push(vec![
            row.refresh_interval_ms.into(),
            nr.into(),
            (rec.len() as u64).into(),
            mean_rec.map_or(Value::Null, Value::from),
            signing_runs.into(),
            mean_sign.into(),
            max_longest.into(),
            frac.into(),
            rph.into(),
            kph.into(),
            rot_period.map_or(Value::Null, Value::from),
            censored.into(),
            ref_cpu.map_or(Value::Null, Value::from),
            ref_cpu_lib.map_or(Value::Null, Value::from),
            ref_bytes.into(),
            rot_cpu.map_or(Value::Null, Value::from),
            rot_bytes.map_or(Value::Null, Value::from),
            total_cpu.map_or(Value::Null, Value::from),
            total_bytes.map_or(Value::Null, Value::from),
            if pred.custody.guaranteed() { "guaranteed" } else { "not guaranteed" }.into(),
            if pred.signing.guaranteed() { "guaranteed" } else { "not guaranteed" }.into(),
        ]);
        let label = if row.refresh_interval_ms == 0 {
            "never".to_string()
        } else {
            format!("every {} ms", row.refresh_interval_ms)
        };
        sb.finding(format!(
            "Refresh {label}: custody secret recovered in {}/{nr} runs{}; signing capability in {signing_runs}/{nr} runs, mean {:.0} ms \
             ({:.1}% of the time{}). Configured overhead {:.1} refreshes and {:.2} rotations per hour = {} and {} per hour.",
            rec.len(),
            mean_rec.map_or(String::new(), |x| format!(" (mean at {x:.0} ms)")),
            mean_sign,
            frac * 100.0,
            if censored { format!("; censored at the {horizon_ms} ms horizon: no rotation inside the run") } else { String::new() },
            rph,
            kph,
            total_cpu.map_or("no CPU figure".to_string(), |r| format!("{r:.3} CPU-s")),
            total_bytes.map_or("unknown bytes (rotation not measured)".to_string(), fmt_bytes),
        ));
    }
    sb.limitation(
        "The compromise window is a simulated operational attack on the simulator's model (perfect erasure unless \
         retained_stale_epochs, no network timing, passive adversary unless malicious-dealer); it is not a measurement of a \
         deployment and performs no cryptanalysis.",
    );
    sb.limitation(
        "Hourly costs scale per-operation costs measured once in this run on this machine; they ignore idle overhead, \
         contention with transactions, and differences between the lab (one process, localhost HTTP) and separate machines.",
    );
    sb.limitation(
        "Custody refresh shortens the custody window only; the signing window follows the key-set rotation period \
         (network.rotation_every_refreshes), as DESIGN.md Finding 1 states.",
    );
    sb.metric("intervals", rows.len() as u64);
    sb.table(runs_t);
    sb.table(cost_t);
    sb.table(sum);
    Ok(sb.finish(format!(
        "Compromise window vs overhead for {} refresh intervals ({} simulator runs each) at {}-of-{}.",
        rows.len(),
        spec.runs,
        net.t,
        net.n
    )))
}
