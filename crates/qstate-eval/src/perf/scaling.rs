//! `scaling`: multicore scaling of signing AND verification. For every thread count in
//! `bench.threads`, a dedicated rayon pool of exactly that many threads runs the library's own
//! batch APIs (`parallel::batch_sign_seeded`, `parallel::batch_verify`) over `bench.scaling_batch`
//! messages, `bench.scaling_reps` times (after one unrecorded warm-up batch when `bench.warmup > 0`).
//! Throughput = batch / wall time; speedup is relative to the smallest thread count measured.

use std::time::Instant;

use qstate::chain::CHAIN_TX_CTX;
use qstate::hybrid::HybridSignature;
use qstate::parallel;
use qstate::{HybridSecretKey, keys::HybridPublicKey};
use serde_json::Value;

use super::{PerfCtx, SectionBuilder, SectionOutput, ns};
use crate::results::RawTable;
use crate::stats::{Summary, median};

/// Run the section.
pub fn run(ctx: &PerfCtx<'_>) -> Result<SectionOutput, String> {
    let cfg = ctx.cfg;
    let suite = cfg.network.suite;
    let mut sb = SectionBuilder::new("scaling", &ctx.probe);
    let batch = cfg.bench.scaling_batch as usize;
    let reps = cfg.bench.scaling_reps as usize;
    let warm = usize::from(cfg.bench.warmup > 0);
    let mut threads = cfg.bench.threads.clone();
    threads.sort_unstable();
    threads.dedup();
    let logical = ctx.probe.logical_cpus();
    sb.method(format!(
        "Suite {suite}; for each thread count a dedicated rayon pool (ThreadPoolBuilder::num_threads) runs \
         parallel::batch_sign_seeded over {batch} distinct 64-byte messages and parallel::batch_verify over the {batch} \
         resulting signatures; {reps} measured batches per thread count{}. ops_per_s = batch / wall time of the batch. \
         The machine has {logical} logical CPUs.",
        if warm > 0 { " after one unrecorded warm-up batch" } else { "" }
    ));
    sb.method(format!(
        "cores_busy = process CPU time / wall time over all measured batches of one (operation, thread count): it shows \
         how many cores the pool actually kept busy (process-wide). Left empty when those batches took less than {:.0} ms \
         in total, because the OS accounts CPU time at timer granularity.",
        crate::resources::MIN_CPU_WINDOW_MS
    ));

    let e = |x: qstate::Error| x.to_string();
    let mut rng = ctx.rng("scaling");
    let seed = ctx.seed(&mut rng)?;
    let sk = HybridSecretKey::from_seed(&seed, suite);
    drop(seed);
    let pk: HybridPublicKey = sk.public_key().clone();
    pk.expand();
    let msgs = ctx.messages("scaling", batch);
    let refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
    let hedge_seed = cfg.adversary.seed;
    let sigs: Vec<HybridSignature> = parallel::batch_sign_seeded(&sk, &refs, CHAIN_TX_CTX, hedge_seed).map_err(e)?;

    let mut raw = RawTable::new(
        "scaling_samples",
        "One row per measured batch: operation, suite, pool threads, repetition, batch size, wall ns, operations per second.",
        &["op", "suite", "threads", "rep", "batch", "wall_ns", "ops_per_s"],
    );
    let mut cpu: Vec<(&str, usize, f64, f64)> = Vec::new(); // (op, threads, cpu_ms, wall_ms)
    for &th in &threads {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(th)
            .thread_name(|i| format!("qstate-eval-scaling-{i}"))
            .build()
            .map_err(|x| x.to_string())?;
        for op in ["sign", "verify"] {
            let jobs: Vec<parallel::VerifyJob<'_>> =
                refs.iter().zip(&sigs).map(|(m, s)| (&pk, *m, CHAIN_TX_CTX, s)).collect();
            let (mut cpu_ms, mut wall_ms) = (0.0, 0.0);
            for rep in 0..(warm + reps) {
                let (c0, _) = ctx.probe.sample();
                let t = Instant::now();
                let ok = pool.install(|| match op {
                    "sign" => {
                        parallel::batch_sign_seeded(&sk, &refs, CHAIN_TX_CTX, hedge_seed.wrapping_add(rep as u64 + 1))
                            .map(|v| v.len() == batch)
                            .map_err(e)
                    }
                    _ => Ok(parallel::batch_verify_all(&jobs)),
                })?;
                let d = t.elapsed();
                let (c1, _) = ctx.probe.sample();
                if !ok {
                    return Err(format!("scaling: a {op} batch on {th} threads did not complete correctly"));
                }
                if rep >= warm {
                    cpu_ms += c1.saturating_sub(c0) as f64;
                    wall_ms += d.as_secs_f64() * 1e3;
                    let ops = batch as f64 / d.as_secs_f64();
                    raw.push(vec![
                        op.into(),
                        suite.id().into(),
                        (th as u64).into(),
                        ((rep - warm) as u64).into(),
                        (batch as u64).into(),
                        ns(d).into(),
                        ops.into(),
                    ]);
                }
            }
            cpu.push((op, th, cpu_ms, wall_ms));
        }
    }

    let mut summary = RawTable::derived(
        "scaling_summary",
        "Per operation and thread count, from scaling_samples: median throughput, speedup and parallel efficiency relative to \
         the smallest thread count, batch wall-time order statistics (ms), and cores kept busy.",
        &["scaling_samples"],
        &[
            "op",
            "suite",
            "threads",
            "reps",
            "batch",
            "median_ops_per_s",
            "speedup",
            "efficiency",
            "baseline_threads",
            "wall_p50_ms",
            "wall_max_ms",
            "cores_busy",
        ],
    );
    let base_th = threads[0];
    for op in ["sign", "verify"] {
        let ops_at = |th: usize| -> Vec<f64> {
            raw.rows
                .iter()
                .filter(|r| r[0].as_str() == Some(op) && r[2].as_u64() == Some(th as u64))
                .filter_map(|r| r[6].as_f64())
                .collect()
        };
        let base = median(&ops_at(base_th));
        let mut best: Option<(usize, f64)> = None;
        for &th in &threads {
            let o = ops_at(th);
            let m = median(&o);
            let walls: Vec<f64> = raw
                .rows
                .iter()
                .filter(|r| r[0].as_str() == Some(op) && r[2].as_u64() == Some(th as u64))
                .filter_map(|r| r[5].as_u64())
                .map(|x| x as f64 / 1e6)
                .collect();
            let w = Summary::of(&walls);
            let speedup = match (m, base) {
                (Some(m), Some(b)) if b > 0.0 => Some(m / b),
                _ => None,
            };
            let eff = speedup.map(|s| s * base_th as f64 / th as f64);
            let busy = cpu
                .iter()
                .find(|(o2, t2, _, _)| *o2 == op && *t2 == th)
                .and_then(|(_, _, c, w)| crate::resources::cores_busy(*c, *w));
            if let Some(s) = speedup
                && best.is_none_or(|(_, b)| s > b)
            {
                best = Some((th, s));
            }
            summary.push(vec![
                op.into(),
                suite.id().into(),
                (th as u64).into(),
                (o.len() as u64).into(),
                (batch as u64).into(),
                m.map_or(Value::Null, Value::from),
                speedup.map_or(Value::Null, Value::from),
                eff.map_or(Value::Null, Value::from),
                (base_th as u64).into(),
                w.map_or(Value::Null, |x| x.p50.into()),
                w.map_or(Value::Null, |x| x.max.into()),
                busy.map_or(Value::Null, Value::from),
            ]);
            if th == *threads.last().unwrap_or(&th) {
                sb.metric(&format!("{op}_speedup_at_{th}_threads"), speedup.map_or(Value::Null, Value::from));
            }
        }
        let b = base.unwrap_or(f64::NAN);
        if let Some((th, s)) = best {
            sb.finding(format!(
                "{op}: {b:.1} ops/s on {base_th} thread(s); best median speedup {s:.2}x at {th} threads (efficiency {:.0}%).",
                100.0 * s * base_th as f64 / th as f64
            ));
        }
        sb.metric(&format!("{op}_ops_per_s_at_{base_th}_threads"), b);
    }
    sb.limitation(
        "Speedup depends on the core mix (performance vs efficiency cores), turbo behaviour and whatever else runs on the \
         machine; small batches on many threads also measure pool overhead.",
    );
    sb.table(raw);
    sb.table(summary);
    Ok(sb.finish(format!(
        "Batch signing and verification throughput of {suite} on {} pool size(s): {:?} threads.",
        threads.len(),
        threads
    )))
}
