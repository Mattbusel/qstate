//! `authorization`: one synthetic transaction authorized and applied through the real
//! `qstate::chain::Ledger`, for a conventional static single key (a 1-of-1 account) and for
//! qstate's `t`-of-`n` policy (an account bound to the configured key set), same suite, same
//! payload, same ledger code. Equivalent security assumptions: the same FIPS 204 / 205 algorithms
//! and parameters; the difference measured is the policy layer (`t` signatures and `t`
//! verifications per transaction, larger signed transactions).
//!
//! Per transaction it records `sign` (the `t` member authorizations, produced in parallel on the
//! worker pool as co-located members would) and `ledger_apply` (`Ledger::apply`: all ledger rules
//! plus verification of every authorization, in parallel), and the signed transaction's encoded size.

use std::time::Instant;

use qstate::HybridSecretKey;
use qstate::chain::{Ledger, Payload, SignedTransaction, Transaction};
use qstate::policy::{Authorization, KeySet};
use rayon::prelude::*;
use serde_json::Value;

use super::{PerfCtx, SUMMARY_COLS, SectionBuilder, SectionOutput, fmt_bytes, fmt_ms, ns, summary_values};
use crate::results::RawTable;
use crate::stats::Summary;

/// Chain id of the benchmark ledger (any value; nothing depends on it).
const BENCH_CHAIN_ID: u64 = 0x5153_4245_4e43_4831;

struct Scheme {
    name: &'static str,
    n: u8,
    t: u8,
}

fn measure(ctx: &PerfCtx<'_>, s: &Scheme, raw: &mut RawTable) -> Result<(), String> {
    let cfg = ctx.cfg;
    let suite = cfg.network.suite;
    let (warmup, iters) = ctx.iterations();
    let label = format!("authorization/{}", s.name);
    let mut rng = ctx.rng(&label);
    let seeds = (0..s.n).map(|_| ctx.seed(&mut rng)).collect::<Result<Vec<_>, _>>()?;
    let keys: Vec<HybridSecretKey> = seeds.par_iter().map(|sd| HybridSecretKey::from_seed(sd, suite)).collect();
    drop(seeds);
    let e = |x: qstate::Error| x.to_string();
    let keyset = KeySet::new(0, s.t, keys.iter().map(|k| k.public_key().clone()).collect()).map_err(e)?;
    let mut ledger = Ledger::new(BENCH_CHAIN_ID);
    let account = ledger.create_account(keyset.clone(), 0).map_err(|r| format!("{r:?}"))?;
    let payload = qstate_node::workload::synthetic_payload(cfg.workload.payload_bytes, 0);
    for i in 0..(warmup + iters) {
        let tx = Transaction {
            chain_id: BENCH_CHAIN_ID,
            account,
            nonce: i as u64,
            epoch: 0,
            expiry_height: u64::MAX,
            payload: Payload::Data(payload.clone()),
        };
        // Per-signer hedging streams, derived before timing starts.
        let mut rngs: Vec<_> = (0..s.t).map(|j| ctx.rng(&format!("{label}/hedge/{i}/{j}"))).collect();
        let t0 = Instant::now();
        let auths: Vec<Authorization> = rngs
            .par_iter_mut()
            .enumerate()
            .map(|(j, r)| tx.authorize_with_rng(&keyset, j as u8, &keys[j], r))
            .collect::<qstate::Result<_>>()
            .map_err(e)?;
        let sign = t0.elapsed();
        let stx = SignedTransaction::new(tx, auths);
        let bytes = stx.encoded_len() as u64;
        let t1 = Instant::now();
        ledger.apply(&stx).map_err(|r| format!("{}: the ledger rejected a valid transaction: {r:?}", s.name))?;
        let apply = t1.elapsed();
        if i >= warmup {
            raw.push(vec![
                s.name.into(),
                s.n.into(),
                s.t.into(),
                ((i - warmup) as u64).into(),
                ns(sign).into(),
                ns(apply).into(),
                ns(sign + apply).into(),
                bytes.into(),
            ]);
        }
    }
    Ok(())
}

fn col(raw: &RawTable, scheme: &str, c: usize) -> Vec<f64> {
    raw.rows
        .iter()
        .filter(|r| r[0].as_str() == Some(scheme))
        .filter_map(|r| r[c].as_u64())
        .map(|x| x as f64 / 1e6)
        .collect()
}

/// Run the section.
pub fn run(ctx: &PerfCtx<'_>) -> Result<SectionOutput, String> {
    let cfg = ctx.cfg;
    let mut sb = SectionBuilder::new("authorization", &ctx.probe);
    let (n, t) = (cfg.network.nodes, cfg.network.threshold);
    let suite = cfg.network.suite;
    let (warmup, iters) = ctx.iterations();
    let schemes = [Scheme { name: "static-single-key", n: 1, t: 1 }, Scheme { name: "qstate-threshold", n, t }];
    sb.method(format!(
        "{iters} transactions per scheme after {warmup} warm-up transactions; each is a Data transaction with a \
         {}-byte synthetic payload, authorized over its sighash (FIPS context qstate/v1/chain-tx) and applied with \
         Ledger::apply. Suite {suite} for both schemes.",
        cfg.workload.payload_bytes
    ));
    sb.method(format!(
        "sign = wall time for all authorizations of one transaction, produced in parallel on the {}-thread worker pool \
         (co-located members); ledger_apply = Ledger::apply (ledger rules + parallel verification of every authorization). \
         Bytes = SignedTransaction::encoded_len.",
        crate::worker_threads(cfg)
    ));
    let mut raw = RawTable::new(
        "authorization_samples",
        "One row per measured transaction: scheme, n, t, iteration, sign / ledger_apply / total time in ns, signed transaction bytes.",
        &["scheme", "n", "t", "iteration", "sign_ns", "ledger_apply_ns", "total_ns", "signed_tx_bytes"],
    );
    for s in &schemes {
        measure(ctx, s, &mut raw)?;
    }
    let mut cols = vec!["scheme", "n", "t", "op"];
    cols.extend(SUMMARY_COLS);
    cols.extend(["tx_per_s_sequential", "signed_tx_bytes"]);
    let mut summary = RawTable::derived(
        "authorization_summary",
        "Per scheme and operation: latency order statistics (ms) of authorization_samples; tx_per_s_sequential = 1000 / mean total.",
        &["authorization_samples"],
        &cols,
    );
    let mut p50_total = Vec::new();
    let mut bytes = Vec::new();
    for s in &schemes {
        let total = Summary::of(&col(&raw, s.name, 6));
        let tps = total.filter(|x| x.mean > 0.0).map(|x| 1000.0 / x.mean);
        let b =
            raw.rows.iter().filter(|r| r[0].as_str() == Some(s.name)).filter_map(|r| r[7].as_u64()).max().unwrap_or(0);
        for (op, c) in [("sign", 4), ("ledger_apply", 5), ("total", 6)] {
            let sm = Summary::of(&col(&raw, s.name, c));
            let mut row: Vec<Value> = vec![s.name.into(), s.n.into(), s.t.into(), op.into()];
            row.extend(summary_values(sm));
            row.push(if op == "total" { tps.map_or(Value::Null, Value::from) } else { Value::Null });
            row.push(b.into());
            summary.push(row);
        }
        p50_total.push(total.map(|x| x.p50).unwrap_or(f64::NAN));
        bytes.push(b as f64);
        if let Some(x) = total {
            sb.metric(&format!("{}_total_p50_ms", s.name), x.p50);
            sb.metric(&format!("{}_total_p99_ms", s.name), x.p99);
        }
        sb.metric(&format!("{}_signed_tx_bytes", s.name), b);
    }
    sb.finding(format!(
        "Per transaction ({suite}): static single key total p50 {} ({} signed), qstate {t}-of-{n} total p50 {} ({} signed): \
         {:.2}x the latency and {:.2}x the bytes. CPU work per transaction is {t} signatures and {t} verifications instead of 1.",
        fmt_ms(p50_total[0]),
        fmt_bytes(bytes[0]),
        fmt_ms(p50_total[1]),
        fmt_bytes(bytes[1]),
        p50_total[1] / p50_total[0],
        bytes[1] / bytes[0],
    ));
    sb.limitation(
        "Members sign in one process on a shared pool; in a deployment they sign on separate machines in parallel and the \
         network round trip is added (see network-e2e). Key evolution and refresh costs are not per transaction; they are in \
         sign-verify (evolve), network-refresh and tradeoff.",
    );
    sb.table(raw);
    sb.table(summary);
    Ok(sb.finish(format!(
        "Static single-key vs qstate {t}-of-{n} transaction authorization through the real ledger, suite {suite}."
    )))
}
