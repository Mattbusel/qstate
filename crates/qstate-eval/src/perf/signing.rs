//! `sign-verify`: sign and verify latency with a static key vs an evolving key of the same suite,
//! for the configured suite and every suite in `bench.compare_suites`.
//!
//! Static key: one key pair for every iteration; the verifier holds the public key already
//! decoded and expanded (a long-lived verifier). Evolving key: a `qstate::ratchet::NodeKeyState`
//! evolved before EVERY signature (the worst case: one signature per key epoch). Per iteration it
//! records `evolve` (ratchet + derivation of the new key pair), `sign`, `pk_decode_expand` (a
//! verifier decoding the new public key from its encoding and expanding the ML-DSA matrix, paid
//! once per key epoch per verifier) and `verify`. Same 64-byte messages and the same reproducible
//! hedging randomness stream for both, so the static / evolving difference is the key handling only.

use std::time::Instant;

use qstate::chain::CHAIN_TX_CTX;
use qstate::keys::HybridPublicKey;
use qstate::ratchet::NodeKeyState;
use qstate::{HybridSecretKey, SignatureSuite, hybrid};
use rand_core::Rng;
use serde_json::Value;
use zeroize::Zeroizing;

use super::{PerfCtx, SUMMARY_COLS, SectionBuilder, SectionOutput, fmt_ms, ns, summary_values};
use crate::results::RawTable;
use crate::stats::Summary;

/// Operations recorded per key mode.
const OPS: [(&str, &str); 6] = [
    ("static", "sign"),
    ("static", "verify"),
    ("evolving", "evolve"),
    ("evolving", "sign"),
    ("evolving", "pk_decode_expand"),
    ("evolving", "verify"),
];

/// Encoded sizes of one suite, measured from the objects produced in the run.
struct Sizes {
    public_key: usize,
    signature: usize,
}

fn measure_suite(ctx: &PerfCtx<'_>, suite: SignatureSuite, raw: &mut RawTable) -> Result<Sizes, String> {
    let (warmup, iters) = ctx.iterations();
    let total = warmup + iters;
    let label = format!("sign-verify/{suite}");
    let mut rng = ctx.rng(&label);
    let static_seed = ctx.seed(&mut rng)?;
    let sk = HybridSecretKey::from_seed(&static_seed, suite);
    let pk = sk.public_key().clone();
    pk.expand();
    let mut state = Some(NodeKeyState::new(ctx.seed(&mut rng)?, 0, suite));
    let mut hedge = ctx.rng(&format!("{label}/hedge"));
    let msgs = ctx.messages(&label, total);
    let mut sizes = Sizes { public_key: pk.as_bytes().len(), signature: 0 };
    let e = |x: qstate::Error| x.to_string();
    let sid = suite.id();
    for (i, m) in msgs.iter().enumerate() {
        let rec = i >= warmup;
        let it = i.saturating_sub(warmup) as u64;
        let mut push = |mode: &str, op: &str, d: std::time::Duration| {
            if rec {
                raw.push(vec![sid.clone().into(), mode.into(), op.into(), it.into(), ns(d).into()]);
            }
        };

        // Static key.
        let t = Instant::now();
        let sig = hybrid::sign_with_rng(&sk, m, CHAIN_TX_CTX, &mut hedge).map_err(e)?;
        push("static", "sign", t.elapsed());
        sizes.signature = sig.to_bytes().len();
        let t = Instant::now();
        let ok = hybrid::verify(&pk, m, CHAIN_TX_CTX, &sig);
        push("static", "verify", t.elapsed());
        if !ok {
            return Err(format!("{sid}: a static-key signature did not verify"));
        }

        // Evolving key: evolve, sign with the new key, a verifier decodes the new public key.
        let mut fresh = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(fresh.as_mut_slice());
        ctx.register(fresh.as_slice());
        let cur = state.take().ok_or("key state missing")?;
        let t = Instant::now();
        let (next, _statement) = cur.evolve(fresh.as_slice()).map_err(e)?;
        push("evolving", "evolve", t.elapsed());
        ctx.register(next.seed().expose_secret());
        let pk_bytes = next.public_key().to_bytes();
        let t = Instant::now();
        let sig = hybrid::sign_with_rng(next.secret_key(), m, CHAIN_TX_CTX, &mut hedge).map_err(e)?;
        push("evolving", "sign", t.elapsed());
        let t = Instant::now();
        let vpk = HybridPublicKey::from_bytes(&pk_bytes).map_err(e)?;
        vpk.expand();
        push("evolving", "pk_decode_expand", t.elapsed());
        let t = Instant::now();
        let ok = hybrid::verify(&vpk, m, CHAIN_TX_CTX, &sig);
        push("evolving", "verify", t.elapsed());
        if !ok {
            return Err(format!("{sid}: an evolving-key signature did not verify"));
        }
        state = Some(next);
    }
    Ok(sizes)
}

fn samples_ms(raw: &RawTable, suite: &str, mode: &str, op: &str) -> Vec<f64> {
    raw.rows
        .iter()
        .filter(|r| r[0].as_str() == Some(suite) && r[1].as_str() == Some(mode) && r[2].as_str() == Some(op))
        .filter_map(|r| r[4].as_u64())
        .map(|x| x as f64 / 1e6)
        .collect()
}

/// Run the section.
pub fn run(ctx: &PerfCtx<'_>) -> Result<SectionOutput, String> {
    let cfg = ctx.cfg;
    let mut sb = SectionBuilder::new("sign-verify", &ctx.probe);
    let mut suites = vec![cfg.network.suite];
    for s in &cfg.bench.compare_suites {
        if !suites.contains(s) {
            suites.push(*s);
        }
    }
    let (warmup, iters) = ctx.iterations();
    sb.method(format!(
        "{iters} measured iterations per suite after {warmup} unrecorded warm-up iterations, one thread, timed with \
         std::time::Instant around each call; 64-byte messages (the size of a transaction sighash) under the FIPS context \
         string qstate/v1/chain-tx; hedging randomness from a ChaCha20 stream seeded by adversary.seed."
    ));
    sb.method(
        "static: one key pair for every iteration, the verifier's public key already decoded and expanded. evolving: \
         NodeKeyState::evolve before every signature (ratchet + derivation of the new key pair, the worst case of one \
         signature per key epoch), then sign with the new key; the verifier decodes the new public key from its encoding \
         and expands it (pk_decode_expand) before verifying.",
    );
    sb.method("Throughput columns are 1000 / mean latency (one thread, sequential); multicore throughput is in the scaling section.");

    let mut raw = RawTable::new(
        "sign_verify_samples",
        "One row per measured operation: suite, key mode (static | evolving), operation, iteration, latency in nanoseconds.",
        &["suite", "key_mode", "op", "iteration", "latency_ns"],
    );
    let mut sizes = Vec::new();
    for &suite in &suites {
        sizes.push((suite, measure_suite(ctx, suite, &mut raw)?));
    }

    let mut cols = vec!["suite", "nist_category", "key_mode", "op"];
    cols.extend(SUMMARY_COLS);
    cols.push("ops_per_s_one_thread");
    let mut summary = RawTable::derived(
        "sign_verify_summary",
        "Per suite, key mode and operation: latency order statistics (nearest rank) of the raw samples, in ms.",
        &["sign_verify_samples"],
        &cols,
    );
    let mut cmp = RawTable::derived(
        "suite_comparison",
        "Per suite: encoded sizes of the objects produced in the run and median latencies (ms) from sign_verify_samples.",
        &["sign_verify_samples"],
        &[
            "suite",
            "nist_category",
            "public_key_bytes",
            "signature_bytes",
            "sign_p50_ms",
            "verify_p50_ms",
            "evolve_p50_ms",
            "pk_decode_expand_p50_ms",
            "evolving_sign_p50_ms",
            "evolving_verify_p50_ms",
            "sign_ops_per_s_one_thread",
            "verify_ops_per_s_one_thread",
        ],
    );
    let mut all_ordered = true;
    for (suite, sz) in &sizes {
        let sid = suite.id();
        let mut p50 = std::collections::BTreeMap::new();
        let mut means = std::collections::BTreeMap::new();
        for (mode, op) in OPS {
            let s = Summary::of(&samples_ms(&raw, &sid, mode, op));
            all_ordered &= s.is_none_or(|s| s.ordered());
            if let Some(s) = s {
                p50.insert((mode, op), s.p50);
                means.insert((mode, op), s.mean);
            }
            let mut row: Vec<Value> = vec![sid.clone().into(), suite.nist_category().into(), mode.into(), op.into()];
            row.extend(summary_values(s));
            row.push(s.filter(|s| s.mean > 0.0).map_or(Value::Null, |s| (1000.0 / s.mean).into()));
            summary.push(row);
        }
        let g = |k: (&str, &str)| p50.get(&k).copied().map_or(Value::Null, Value::from);
        let ops =
            |k: (&str, &str)| means.get(&k).copied().filter(|m| *m > 0.0).map_or(Value::Null, |m| (1000.0 / m).into());
        cmp.push(vec![
            sid.clone().into(),
            suite.nist_category().into(),
            (sz.public_key as u64).into(),
            (sz.signature as u64).into(),
            g(("static", "sign")),
            g(("static", "verify")),
            g(("evolving", "evolve")),
            g(("evolving", "pk_decode_expand")),
            g(("evolving", "sign")),
            g(("evolving", "verify")),
            ops(("static", "sign")),
            ops(("static", "verify")),
        ]);
        if *suite == cfg.network.suite {
            let f = |k: (&str, &str)| p50.get(&k).copied().unwrap_or(f64::NAN);
            let (ss, es, sv, ev) =
                (f(("static", "sign")), f(("evolving", "sign")), f(("static", "verify")), f(("evolving", "verify")));
            sb.finding(format!(
                "{sid} (NIST category {}): sign p50 {} with a static key vs {} with an evolving key ({:.2}x); verify p50 {} vs {} ({:.2}x). \
                 Same algorithm and parameters, so differences come from key handling and machine noise.",
                suite.nist_category(),
                fmt_ms(ss),
                fmt_ms(es),
                es / ss,
                fmt_ms(sv),
                fmt_ms(ev),
                ev / sv
            ));
            sb.finding(format!(
                "Evolving keys add work outside signing: key evolution p50 {} per node per rotation, and every verifier decodes and \
                 expands each new public key once per key epoch (p50 {}). Public key {} bytes, signature {} bytes.",
                fmt_ms(f(("evolving", "evolve"))),
                fmt_ms(f(("evolving", "pk_decode_expand"))),
                sz.public_key,
                sz.signature
            ));
            sb.metric("static_sign_p50_ms", ss);
            sb.metric("evolving_sign_p50_ms", es);
            sb.metric("static_verify_p50_ms", sv);
            sb.metric("evolving_verify_p50_ms", ev);
            sb.metric("evolve_p50_ms", f(("evolving", "evolve")));
            sb.metric("pk_decode_expand_p50_ms", f(("evolving", "pk_decode_expand")));
            sb.metric("public_key_bytes", sz.public_key as u64);
            sb.metric("signature_bytes", sz.signature as u64);
        }
    }
    if suites.len() > 1 {
        sb.finding(format!(
            "Compared {} suites (suite_comparison). Each suite's NIST category is from FIPS 204/205; a hybrid reports the lower of its halves.",
            suites.len()
        ));
    }
    sb.metric("suites", suites.len() as u64);
    sb.metric("percentiles_ordered", all_ordered);
    sb.limitation(
        "Single-thread latencies on a possibly shared machine; the SLH-DSA halves dominate hybrid signing. Compare medians, \
         not single samples, and re-run on an idle machine before drawing conclusions.",
    );
    sb.limitation("No side-channel or constant-time measurement (gap G4).");
    sb.table(raw);
    sb.table(summary);
    sb.table(cmp);
    let suite = cfg.network.suite;
    Ok(sb.finish(format!(
        "Sign / verify latency for {} suite(s) ({} measured iterations each); configured suite {suite}.",
        suites.len(),
        iters
    )))
}
