//! Simulator-driven checks: adaptive adversary over time, simultaneous threshold compromise and the
//! compromise window as a function of the refresh interval.

use qstate::chain::{Ledger, Payload, SignedTransaction, Transaction};
use qstate::policy::KeySet;
use qstate::sim::{self, Capabilities, KeyModel, SimConfig, SimReport, Strategy};
use rayon::prelude::*;
use serde_json::Value;

use super::model::{self, Claim};
use super::{Check, CheckOutput, Ctx, e2s, mean, opt};
use crate::config::StrategyName;
use crate::results::{RawTable, Status};

/// One simulated run, as recorded.
struct RunRow {
    run: u64,
    seed: u64,
    variant: &'static str,
    strategy: String,
    recovered_at: Option<u64>,
    signing_epochs: u64,
    longest_run: u64,
    first_signing: Option<u64>,
    max_shares_one_epoch: u64,
    distinct_nodes: u64,
    shares_captured: u64,
    mixes_tried: u64,
    mixes_hit: u64,
    no_liveness_epochs: u64,
    refreshes_completed: u64,
    refreshes_skipped: u64,
    key_evolutions: u64,
    malicious_dealings: u64,
    corrupted_from: Option<u64>,
    detected: u64,
    undetected: u64,
}

impl RunRow {
    fn from(run: u64, variant: &'static str, r: &SimReport) -> Self {
        let d = r.dealer.clone().unwrap_or_default();
        RunRow {
            run,
            seed: r.config.rng_seed.unwrap_or(0),
            variant,
            strategy: r.config.strategy.label(),
            recovered_at: r.recovered_at_epoch,
            signing_epochs: r.usable_compromise_window.epochs,
            longest_run: r.usable_compromise_window.longest_run,
            first_signing: r.first_signing_epoch,
            max_shares_one_epoch: r.max_shares_one_share_epoch as u64,
            distinct_nodes: r.distinct_nodes_corrupted as u64,
            shares_captured: r.shares_captured,
            mixes_tried: r.reconstruction.cross_epoch_tried,
            mixes_hit: r.reconstruction.cross_epoch_hits,
            no_liveness_epochs: r.epochs_without_liveness.len() as u64,
            refreshes_completed: r.refreshes_completed,
            refreshes_skipped: r.refreshes_skipped,
            key_evolutions: r.final_key_epoch,
            malicious_dealings: d.malicious_dealings,
            corrupted_from: d.corrupted_from_share_epoch,
            detected: d.detected_share_epochs.len() as u64,
            undetected: d.undetected_share_epochs.len() as u64,
        }
    }

    const COLUMNS: [&'static str; 21] = [
        "run",
        "seed",
        "variant",
        "strategy",
        "secret_recovered",
        "recovered_at_epoch",
        "signing_epochs",
        "longest_signing_run",
        "first_signing_epoch",
        "max_shares_one_share_epoch",
        "distinct_nodes_corrupted",
        "shares_captured",
        "cross_epoch_mixes_tried",
        "cross_epoch_mixes_hit",
        "epochs_without_liveness",
        "refreshes_completed",
        "refreshes_skipped",
        "key_evolutions",
        "malicious_dealings",
        "corrupted_from_share_epoch",
        "corrupted_detected_epochs",
    ];

    fn values(&self) -> Vec<Value> {
        vec![
            self.run.into(),
            self.seed.into(),
            self.variant.into(),
            self.strategy.clone().into(),
            self.recovered_at.is_some().into(),
            opt(self.recovered_at),
            self.signing_epochs.into(),
            self.longest_run.into(),
            opt(self.first_signing),
            self.max_shares_one_epoch.into(),
            self.distinct_nodes.into(),
            self.shares_captured.into(),
            self.mixes_tried.into(),
            self.mixes_hit.into(),
            self.no_liveness_epochs.into(),
            self.refreshes_completed.into(),
            self.refreshes_skipped.into(),
            self.key_evolutions.into(),
            self.malicious_dealings.into(),
            opt(self.corrupted_from),
            self.detected.into(),
        ]
    }
}

/// Aggregates over recorded rows.
struct Agg {
    runs: u64,
    recovered: u64,
    mean_recovered_at: Option<f64>,
    signing_runs: u64,
    mean_signing_epochs: f64,
    max_longest: u64,
    mixes_tried: u64,
    mixes_hit: u64,
    liveness_lost_runs: u64,
    corrupted_runs: u64,
    detected_runs: u64,
    undetected_runs: u64,
}

fn agg(rows: &[&RunRow]) -> Agg {
    let rec: Vec<f64> = rows.iter().filter_map(|r| r.recovered_at.map(|e| e as f64)).collect();
    Agg {
        runs: rows.len() as u64,
        recovered: rec.len() as u64,
        mean_recovered_at: (!rec.is_empty()).then(|| mean(rec.iter().copied())),
        signing_runs: rows.iter().filter(|r| r.signing_epochs > 0).count() as u64,
        mean_signing_epochs: mean(rows.iter().map(|r| r.signing_epochs as f64)),
        max_longest: rows.iter().map(|r| r.longest_run).max().unwrap_or(0),
        mixes_tried: rows.iter().map(|r| r.mixes_tried).sum(),
        mixes_hit: rows.iter().map(|r| r.mixes_hit).sum(),
        liveness_lost_runs: rows.iter().filter(|r| r.no_liveness_epochs > 0).count() as u64,
        corrupted_runs: rows.iter().filter(|r| r.corrupted_from.is_some()).count() as u64,
        detected_runs: rows.iter().filter(|r| r.detected > 0).count() as u64,
        undetected_runs: rows.iter().filter(|r| r.undetected > 0).count() as u64,
    }
}

fn fmt_mean(x: Option<f64>) -> String {
    x.map_or("-".into(), |v| format!("{v:.1}"))
}

fn property_line(name: &str, claim: &Claim, status: Status, observed: String) -> String {
    let kind = if claim.guaranteed() { "guaranteed" } else { "not guaranteed" };
    format!("{name}: {} ({kind}: {}). Observed: {observed}.", status.as_str(), claim.reason())
}

pub(super) fn adaptive_adversary(ctx: &Ctx<'_>) -> Result<CheckOutput, String> {
    let cfg = ctx.cfg;
    let mut ck = Check::new("adaptive-adversary", "adversary", true);
    let base = cfg.sim_config();
    base.validate().map_err(e2s)?;
    let pred = model::predict(&base);
    let runs = cfg.adversary.runs;
    let seed0 = cfg.adversary.seed;

    let comps: Vec<(u64, sim::Comparison)> = (0..runs)
        .into_par_iter()
        .map(|r| sim::run_with_baseline(&base.clone().with_seed(seed0.wrapping_add(r))).map(|c| (r, c)))
        .collect::<qstate::Result<_>>()
        .map_err(e2s)?;
    let mut rows: Vec<RunRow> = Vec::new();
    for (r, c) in &comps {
        rows.push(RunRow::from(*r, "evolving", &c.evolving));
        rows.push(RunRow::from(*r, "static-baseline", &c.baseline));
    }
    let mut t = RawTable::new(
        "adaptive_runs",
        "One simulator run of the configured scenario (variant evolving) and of its static baseline (no refresh, static keys, same randomness).",
        &RunRow::COLUMNS,
    );
    for r in &rows {
        t.push(r.values());
    }
    ck.table(t);

    let ev: Vec<&RunRow> = rows.iter().filter(|r| r.variant == "evolving").collect();
    let st: Vec<&RunRow> = rows.iter().filter(|r| r.variant == "static-baseline").collect();
    let (a, b) = (agg(&ev), agg(&st));

    let custody_status = pred.custody.status(a.recovered);
    let signing_status = pred.signing.status(a.signing_runs);
    let liveness_status = pred.liveness.status(a.liveness_lost_runs);
    let integrity_status = pred.integrity.status(a.corrupted_runs);
    let status = custody_status.worst(signing_status).worst(liveness_status).worst(integrity_status);

    ck.ev(format!("Scenario: {} ({} runs, seeds {}..{}).", base.label(), runs, seed0, seed0.wrapping_add(runs - 1)));
    ck.ev(property_line(
        "Custody confidentiality",
        &pred.custody,
        custody_status,
        format!(
            "{}/{} runs recovered the custody secret (mean recovery epoch {}); static baseline {}/{} (mean epoch {})",
            a.recovered,
            a.runs,
            fmt_mean(a.mean_recovered_at),
            b.recovered,
            b.runs,
            fmt_mean(b.mean_recovered_at)
        ),
    ));
    ck.ev(property_line(
        "Signing",
        &pred.signing,
        signing_status,
        format!(
            "{}/{} runs had signing capability, mean {:.1} signing-capable epochs of {}, longest stretch {} epochs; static baseline {}/{} runs, mean {:.1}, longest {}",
            a.signing_runs,
            a.runs,
            a.mean_signing_epochs,
            base.epochs,
            a.max_longest,
            b.signing_runs,
            b.runs,
            b.mean_signing_epochs,
            b.max_longest
        ),
    ));
    ck.ev(property_line(
        "Liveness",
        &pred.liveness,
        liveness_status,
        format!("{}/{} runs had epochs with fewer than t live nodes", a.liveness_lost_runs, a.runs),
    ));
    ck.ev(property_line(
        "Custody integrity",
        &pred.integrity,
        integrity_status,
        format!(
            "{}/{} runs ended with a corrupted sharing ({} with corruption the all-shares consistency check detected, {} undetected)",
            a.corrupted_runs, a.runs, a.detected_runs, a.undetected_runs
        ),
    ));
    ck.ev(format!(
        "Cross-epoch share mixes tried by the adversary in the evolving runs: {} ({} reconstructed the secret).",
        a.mixes_tried, a.mixes_hit
    ));

    // Strategy comparison under the same scenario.
    let mut srows: Vec<RunRow> = Vec::new();
    for name in StrategyName::ALL {
        let strat = cfg.strategy_named(name);
        let c0 = base.clone().with_strategy(strat);
        if let Err(e) = c0.validate() {
            ck.ev(format!("Strategy {} skipped: {e}", name.as_str()));
            continue;
        }
        let reps: Vec<(u64, SimReport)> = (0..runs)
            .into_par_iter()
            .map(|r| sim::run(&c0.clone().with_seed(seed0.wrapping_add(r))).map(|x| (r, x)))
            .collect::<qstate::Result<_>>()
            .map_err(e2s)?;
        srows.extend(reps.iter().map(|(r, x)| RunRow::from(*r, "evolving", x)));
    }
    let mut t = RawTable::new(
        "strategy_runs",
        "The configured scenario re-run with each adversary strategy (evolving system only).",
        &RunRow::COLUMNS,
    );
    for r in &srows {
        t.push(r.values());
    }
    ck.table(t);
    let mut labels: Vec<String> = srows.iter().map(|r| r.strategy.clone()).collect();
    labels.dedup();
    for l in &labels {
        let rs: Vec<&RunRow> = srows.iter().filter(|r| &r.strategy == l).collect();
        let g = agg(&rs);
        ck.ev(format!(
            "Strategy {l}: {}/{} runs recovered the secret, {}/{} could sign (mean {:.1} signing epochs, longest {}).",
            g.recovered, g.runs, g.signing_runs, g.runs, g.mean_signing_epochs, g.max_longest
        ));
        ck.metric(&format!("strategy.{l}.recovered_runs"), g.recovered);
        ck.metric(&format!("strategy.{l}.signing_runs"), g.signing_runs);
    }

    ck.metric("runs", a.runs);
    ck.metric("evolving.recovered_runs", a.recovered);
    ck.metric("evolving.signing_runs", a.signing_runs);
    ck.metric("evolving.mean_signing_epochs", a.mean_signing_epochs);
    ck.metric("evolving.max_longest_signing_run", a.max_longest);
    ck.metric("evolving.cross_epoch_mixes_tried", a.mixes_tried);
    ck.metric("evolving.cross_epoch_mixes_hit", a.mixes_hit);
    ck.metric("static.recovered_runs", b.recovered);
    ck.metric("static.signing_runs", b.signing_runs);
    ck.metric("static.mean_signing_epochs", b.mean_signing_epochs);
    if let Some(x) = a.mean_recovered_at {
        ck.metric("evolving.mean_recovered_at_epoch", x);
    }
    if let Some(x) = b.mean_recovered_at {
        ck.metric("static.mean_recovered_at_epoch", x);
    }
    ck.lim("Seed-only key model: capability is decided by comparing seeds; the threshold-compromise check signs with real keys.");
    ck.lim("Network timing and asynchrony are not modeled (gap G5); one epoch = one refresh interval.");
    ck.lim("A non-empty signing window is a lower bound on damage: a signed key-set rotation would make a takeover permanent.");
    let summary = format!(
        "custody {} ({}/{} runs recovered), signing {} ({}/{} runs could sign, mean {:.1} epochs), liveness {}, integrity {}",
        custody_status.as_str(),
        a.recovered,
        a.runs,
        signing_status.as_str(),
        a.signing_runs,
        a.runs,
        a.mean_signing_epochs,
        liveness_status.as_str(),
        integrity_status.as_str()
    );
    Ok(ck.finish(status, summary))
}

pub(super) fn threshold_compromise(ctx: &Ctx<'_>) -> Result<CheckOutput, String> {
    let cfg = ctx.cfg;
    let mut ck = Check::new("threshold-compromise", "adversary", true);
    let (n, t) = (cfg.network.nodes, cfg.network.threshold);
    let suite = ctx.suite();
    let ks: Vec<u8> = [t.saturating_sub(1), t, t.saturating_add(1)].into_iter().filter(|&k| k <= n).collect();

    // Real ledger account with n member keys of the configured suite, plus an attacker account.
    let (seeds, keys) = ctx.keys("threshold-compromise/members", n as usize).map_err(e2s)?;
    let (_aseed, akey) = ctx.keys("threshold-compromise/attacker", 1).map_err(e2s)?;
    let keyset = KeySet::new(0, t, keys.iter().map(|k| k.public_key().clone()).collect()).map_err(e2s)?;
    let mut ledger = Ledger::new(1);
    let victim = ledger.create_account(keyset.clone(), 1_000_000).map_err(|e| e.to_string())?;
    let thief = ledger
        .create_account(KeySet::new(0, 1, vec![akey[0].public_key().clone()]).map_err(e2s)?, 0)
        .map_err(|e| e.to_string())?;

    let mut table = RawTable::new(
        "threshold_compromise",
        "k nodes compromised simultaneously in one epoch: simulator outcome with real keys of the configured suite, and a theft transaction on a ledger fixture signed with keys re-derived from the seeds a read-seed adversary copies from the fixture's k compromised members (at most t used).",
        &[
            "k",
            "t",
            "n",
            "secret_recovered",
            "can_sign",
            "probe_signatures_attempted",
            "probe_signatures_verified",
            "theft_tx_signatures",
            "theft_tx_accepted",
            "theft_tx_rejection",
        ],
    );
    let mut boundary: Option<u8> = None;
    let mut consistent = true;
    for &k in &ks {
        let c = SimConfig::new(n, t, k, 1)
            .with_strategy(Strategy::Fixed(Vec::new()))
            .with_capabilities(Capabilities::from_names(&["read-shares", "read-seed"]).map_err(e2s)?)
            .with_key_model(KeyModel::FullHybrid { suite, prove_with_signatures: true })
            .with_seed(cfg.adversary.seed);
        let r = sim::run(&c).map_err(e2s)?;
        let can_sign = r.first_signing_epoch == Some(0);
        let (att, ver) = r.signature_proof.map_or((0, 0), |p| (p.attempted, p.verified));
        // Theft on the ledger fixture: the same Fixed strategy corrupts members 1..k there; with
        // read-seed the adversary copies their seeds and derives the signing keys itself (never the
        // honest key objects), using at most t of them.
        let stolen: Vec<(u8, qstate::HybridSecretKey)> = (0..k.min(t))
            .map(|i| {
                let copy = qstate::keys::MasterSeed::from_slice(seeds[i as usize].expose_secret())?;
                Ok((i, qstate::HybridSecretKey::from_seed(&copy, suite)))
            })
            .collect::<qstate::Result<_>>()
            .map_err(e2s)?;
        let signers: Vec<(u8, &qstate::HybridSecretKey)> = stolen.iter().map(|(i, key)| (*i, key)).collect();
        let tx = Transaction {
            chain_id: ledger.chain_id(),
            account: victim,
            nonce: ledger.account(&victim).map_or(0, |a| a.nonce()),
            epoch: 0,
            expiry_height: u64::MAX,
            payload: Payload::Transfer { to: thief, amount: 1_000 },
        };
        let stx = SignedTransaction::sign(tx, &keyset, &signers).map_err(e2s)?;
        let verdict = ledger.validate(&stx);
        let accepted = verdict.is_ok();
        let compromised = r.secret_recovered || can_sign || accepted;
        if compromised && boundary.is_none() {
            boundary = Some(k);
        }
        let expect = k >= t;
        if r.secret_recovered != expect || can_sign != expect || accepted != expect || (expect && ver != t) {
            consistent = false;
        }
        table.push(vec![
            k.into(),
            t.into(),
            n.into(),
            r.secret_recovered.into(),
            can_sign.into(),
            att.into(),
            ver.into(),
            (signers.len() as u64).into(),
            accepted.into(),
            verdict.err().map_or(Value::Null, |e| e.to_string().into()),
        ]);
        ck.ev(format!(
            "k = {k}: simulator: custody secret {}, signing capability {}, {ver}/{att} probe signatures verified under the victims' real public keys; ledger fixture: theft transaction signed with {} key(s) re-derived from copied seeds of the k compromised members {}.",
            if r.secret_recovered { "recovered" } else { "not recovered" },
            if can_sign { "yes" } else { "no" },
            signers.len(),
            if accepted { "ACCEPTED by the ledger" } else { "rejected" }
        ));
    }
    ck.table(table);
    ck.metric("t", t);
    ck.metric("n", n);
    ck.metric("boundary_k", boundary.map_or(Value::Null, Value::from));
    ck.ev(format!("Suite {} (NIST category {}).", suite, suite.nist_category()));
    ck.lim("Simultaneous compromise of t nodes is total by design: t-of-n policy authorization cannot survive t stolen keys (no threshold scheme can).");
    ck.lim("Probe and theft signatures are real FIPS 204/205 signatures made with keys derived from copied seeds; no signature was forged without a key.");
    ck.lim("The simulator run and the ledger fixture use separate key material: the simulator proves capability against its own nodes (probe signatures), the fixture shows what the ledger does with k keys re-derived from the members' copied seeds. The theft row is the policy consequence of k stolen keys (accepted exactly when k >= t), not an independent attack path.");
    let status = if consistent && boundary == Some(t) { Status::Boundary } else { Status::Fail };
    let summary = match boundary {
        Some(b) if consistent && b == t => format!(
            "boundary at k = t = {t}: k = {} compromised nodes give nothing, k >= {t} give the custody secret, signing and an accepted theft transaction",
            t.saturating_sub(1)
        ),
        Some(b) => format!("unexpected boundary at k = {b} (design says t = {t})"),
        None => format!("no compromise for k in {ks:?}; expected one at k = t = {t}"),
    };
    Ok(ck.finish(status, summary))
}

/// One run of an interval-sweep row, as recorded.
struct WindowRow {
    interval_ms: u64,
    period_ticks: u64,
    run: u64,
    seed: u64,
    recovered_at: Option<u64>,
    signing_epochs: u64,
    longest: u64,
    refreshes: u64,
    skipped: u64,
    key_evolutions: u64,
}

pub(super) fn compromise_window(ctx: &Ctx<'_>) -> Result<CheckOutput, String> {
    let cfg = ctx.cfg;
    let mut ck = Check::new("compromise-window", "adversary", true);
    let spec = cfg.interval_sweep_spec();
    let rows = sim::interval_sweep(&spec).map_err(e2s)?;
    let tick = spec.tick_ms;
    let epochs = spec.epochs();

    let mut runs_t = RawTable::new(
        "window_runs",
        "One simulator run per refresh interval at fixed adversary speed; times = epochs x tick.",
        &[
            "refresh_interval_ms",
            "refresh_period_ticks",
            "tick_ms",
            "run",
            "seed",
            "secret_recovered",
            "recovered_at_epoch",
            "recovery_time_ms",
            "signing_epochs",
            "signing_time_ms",
            "longest_signing_ms",
            "refreshes_completed",
            "refreshes_skipped",
            "key_evolutions",
        ],
    );
    let mut wrows: Vec<WindowRow> = Vec::new();
    for row in &rows {
        for (i, r) in row.runs.iter().enumerate() {
            let w = WindowRow {
                interval_ms: row.refresh_interval_ms,
                period_ticks: row.config.refresh_period,
                run: i as u64,
                seed: r.seed.unwrap_or(0),
                recovered_at: r.recovered_at_epoch,
                signing_epochs: r.signing_epochs,
                longest: r.longest_signing_run,
                refreshes: r.refreshes_completed,
                skipped: r.refreshes_skipped,
                key_evolutions: r.key_evolutions,
            };
            runs_t.push(vec![
                w.interval_ms.into(),
                w.period_ticks.into(),
                tick.into(),
                w.run.into(),
                w.seed.into(),
                w.recovered_at.is_some().into(),
                opt(w.recovered_at),
                opt(w.recovered_at.map(|e| e * tick)),
                w.signing_epochs.into(),
                (w.signing_epochs * tick).into(),
                (w.longest * tick).into(),
                w.refreshes.into(),
                w.skipped.into(),
                w.key_evolutions.into(),
            ]);
            wrows.push(w);
        }
    }

    let mut sum_t = RawTable::new(
        "window_sweep",
        "Per refresh interval, derived from window_runs: compromise window in time; refresh and key-rotation rates are the configured cadence (window_runs has the simulated counts); signing_window_censored marks rows with no rotation inside the simulated horizon.",
        &[
            "refresh_interval_ms",
            "runs",
            "recovered_runs",
            "mean_recovery_time_ms",
            "signing_runs",
            "mean_signing_time_ms",
            "max_longest_signing_ms",
            "signing_time_fraction",
            "refreshes_per_hour",
            "key_evolutions_per_hour",
            "rotation_period_ms",
            "signing_window_censored",
            "custody_claim",
            "signing_claim",
        ],
    );
    let horizon_ms = epochs * tick;
    let mut status = Status::Pass;
    let (mut custody_safe, mut custody_lost, mut signing_safe, mut signing_lost) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for row in &rows {
        let rs: Vec<&WindowRow> = wrows.iter().filter(|w| w.interval_ms == row.refresh_interval_ms).collect();
        let nr = rs.len() as u64;
        let rec: Vec<f64> = rs.iter().filter_map(|w| w.recovered_at.map(|e| (e * tick) as f64)).collect();
        let recovered = rec.len() as u64;
        let signing_runs = rs.iter().filter(|w| w.signing_epochs > 0).count() as u64;
        let mean_sign_ms = mean(rs.iter().map(|w| (w.signing_epochs * tick) as f64));
        let max_longest = rs.iter().map(|w| w.longest * tick).max().unwrap_or(0);
        let frac = mean(rs.iter().map(|w| w.signing_epochs as f64 / epochs as f64));
        // Configured cadence (not event counts in the short horizon); simulated counts stay in window_runs.
        let (rph, kph, rot_period) =
            model::configured_rates(row.refresh_interval_ms, cfg.network.rotation_every_refreshes, row.config.ratchet);
        // A signing window can only close at a rotation: with no rotation inside the horizon the
        // measured signing times are cut off by the end of the run.
        let censored = rot_period.is_none_or(|p| p >= horizon_ms);
        let pred = model::predict(&row.config);
        let st = pred.custody.status(recovered).worst(pred.signing.status(signing_runs));
        status = status.worst(st);
        if recovered == 0 { &mut custody_safe } else { &mut custody_lost }.push(row.refresh_interval_ms);
        if signing_runs == 0 { &mut signing_safe } else { &mut signing_lost }.push(row.refresh_interval_ms);
        let mean_rec = (!rec.is_empty()).then(|| mean(rec.iter().copied()));
        sum_t.push(vec![
            row.refresh_interval_ms.into(),
            nr.into(),
            recovered.into(),
            mean_rec.map_or(Value::Null, Value::from),
            signing_runs.into(),
            mean_sign_ms.into(),
            max_longest.into(),
            frac.into(),
            rph.into(),
            kph.into(),
            rot_period.map_or(Value::Null, Value::from),
            censored.into(),
            if pred.custody.guaranteed() { "guaranteed" } else { "not guaranteed" }.into(),
            if pred.signing.guaranteed() { "guaranteed" } else { "not guaranteed" }.into(),
        ]);
        let label = if row.refresh_interval_ms == 0 {
            "never (static)".to_string()
        } else {
            format!("{} ms", row.refresh_interval_ms)
        };
        ck.ev(format!(
            "Refresh {label}: {recovered}/{nr} runs recovered the custody secret (mean at {} ms); {signing_runs}/{nr} could sign, mean {:.0} ms of signing capability per run (longest stretch {max_longest} ms, {:.1}% of the time{}); configured cadence {:.1} refreshes and {:.1} key rotations per hour. {}",
            mean_rec.map_or("-".into(), |x| format!("{x:.0}")),
            mean_sign_ms,
            frac * 100.0,
            if censored { format!("; censored: no key rotation within the {horizon_ms} ms run, so signing times are cut off by the run's end") } else { String::new() },
            rph,
            kph,
            st.as_str()
        ));
    }
    ck.table(runs_t);
    ck.table(sum_t);
    ck.ev(format!(
        "Adversary speed held fixed: {} node(s) every {} ms; {} runs of {} ms simulated time ({} ticks of {} ms) per interval, seeds {}..{}.",
        spec.base.k,
        spec.compromise_period_ms,
        spec.runs,
        epochs * tick,
        epochs,
        tick,
        cfg.adversary.seed,
        cfg.adversary.seed.wrapping_add(spec.runs - 1)
    ));
    ck.ev(format!(
        "Keys rotate every {} completed refreshes ({}): the signing window follows the rotation period, not the refresh period (DESIGN.md Finding 1).",
        cfg.network.rotation_every_refreshes,
        if cfg.network.rotation_every_refreshes == 0 { "never" } else { "as configured" }
    ));
    ck.metric("tick_ms", tick);
    ck.metric("simulated_ms_per_run", epochs * tick);
    ck.metric("custody_safe_intervals_ms", Value::from(custody_safe.clone()));
    ck.metric("custody_recovered_intervals_ms", Value::from(custody_lost.clone()));
    ck.metric("signing_safe_intervals_ms", Value::from(signing_safe.clone()));
    ck.metric("signing_possible_intervals_ms", Value::from(signing_lost.clone()));
    ck.lim("Refresh overhead in CPU time and bytes per hour is measured by the performance harness (qstate-eval bench), not by this simulation.");
    ck.lim("Time is discretized into ticks; the adversary acts at tick boundaries and refreshes happen at the end of a tick.");
    let list = |v: &[u64]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ");
    let phrase = |what: &str, lost: &[u64], safe: &[u64]| match (lost.is_empty(), safe.is_empty()) {
        (true, _) => format!("{what} at no interval ({} ms)", list(safe)),
        (false, true) => format!("{what} at every interval ({} ms)", list(lost)),
        (false, false) => format!("{what} at {} ms, not at {} ms", list(lost), list(safe)),
    };
    let summary = format!(
        "{}; {} (0 = never refresh; keys rotate every {} refreshes)",
        phrase("custody secret recovered", &custody_lost, &custody_safe),
        phrase("signing possible", &signing_lost, &signing_safe),
        cfg.network.rotation_every_refreshes
    );
    Ok(ck.finish(status, summary))
}
