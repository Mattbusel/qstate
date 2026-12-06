//! Layer B (custody) checks on the real objects: combining shares across epochs, malicious refresh
//! dealing, and what a memory snapshot of a node's live structures contains.

use qstate::keys::MasterSeed;
use qstate::proactive::{self, Committee, ZeroPolyDealing, ZeroShare};
use qstate::ratchet::NodeKeyState;
use qstate::shamir::{self, Params, Share};
use qstate::sim::{self, Capabilities, DealerAttack, SimConfig, Strategy};
use qstate::{Error, SignatureSuite};
use rand::rngs::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};
use rayon::prelude::*;
use serde_json::Value;
use zeroize::Zeroizing;

use super::{Check, CheckOutput, Ctx, e2s, opt};
use crate::results::{RawTable, Status};

const SECRET_LEN: usize = 32;

/// Constant-time comparison of secret byte strings.
fn ct_equal(a: &[u8], b: &[u8]) -> bool {
    bool::from(subtle::ConstantTimeEq::ct_eq(a, b))
}

fn secret(ctx: &Ctx<'_>, rng: &mut ChaCha20Rng) -> Zeroizing<Vec<u8>> {
    let mut s = Zeroizing::new(vec![0u8; SECRET_LEN]);
    rng.fill_bytes(&mut s);
    ctx.register(&s);
    s
}

fn refresh_rngs(ctx: &Ctx<'_>, label: &str) -> impl Fn(u8, u64) -> ChaCha20Rng + Sync {
    let mut key = [0u8; 32];
    ctx.rng(label).fill_bytes(&mut key);
    move |d, e| {
        let mut k = key;
        k[0] ^= d;
        k[1..9].iter_mut().zip(e.to_le_bytes()).for_each(|(a, b)| *a ^= b);
        ChaCha20Rng::from_seed(k)
    }
}

/// Visit every `t`-combination of `0..m` until `f` returns false.
fn combinations(m: usize, t: usize, mut f: impl FnMut(&[usize]) -> bool) {
    if t == 0 || t > m {
        return;
    }
    let mut c: Vec<usize> = (0..t).collect();
    loop {
        if !f(&c) {
            return;
        }
        let mut i = t;
        while i > 0 && c[i - 1] == m - t + (i - 1) {
            i -= 1;
        }
        if i == 0 {
            return;
        }
        c[i - 1] += 1;
        for j in i..t {
            c[j] = c[j - 1] + 1;
        }
    }
}

fn relabel(s: &Share, epoch: u64) -> qstate::Result<Share> {
    Share::new(s.index(), s.threshold(), epoch, s.expose_data().to_vec())
}

pub(super) fn share_combination(ctx: &Ctx<'_>) -> Result<CheckOutput, String> {
    let cfg = ctx.cfg;
    let mut ck = Check::new("share-combination", "custody", true);
    let (n, t) = (cfg.network.nodes, cfg.network.threshold);
    if t < 2 {
        ck.ev(format!("t = {t}: every single share equals the secret, so custody gives no threshold protection and share mixing is meaningless."));
        return Ok(ck.finish(Status::Boundary, "t = 1: each share is the secret (no threshold protection to test)"));
    }
    let params = Params::new(t, n).map_err(e2s)?;
    let trials = cfg.adversary.runs.min(64);
    let cap = cfg.adversary.max_reconstructions;
    let mut table = RawTable::new(
        "share_combination_trials",
        "One fresh t-of-n sharing of a random 32-byte secret refreshed once (epoch 0 -> 1); historical (epoch 0) and current (epoch 1) shares combined every way.",
        &[
            "trial",
            "same_epoch_controls_ok",
            "checked_mix_rejected_with",
            "raw_mix_gives_secret",
            "relabelled_mix_gives_secret",
            "relabelled_plus_extra_rejected_with",
            "cross_epoch_mixes_tried",
            "cross_epoch_mixes_hit",
            "exhaustive",
            "relabel_only_control_hit",
        ],
    );
    let mut ok = true;
    let (mut tried_total, mut hits_total) = (0u64, 0u64);
    for trial in 0..trials {
        let mut rng = ctx.rng(&format!("share-combination/{trial}"));
        let s = secret(ctx, &mut rng);
        let mut c = Committee::deal(&s, params, &mut rng).map_err(e2s)?;
        let old: Vec<Share> = c.shares().to_vec();
        c.refresh_round_with(refresh_rngs(ctx, &format!("share-combination/{trial}/refresh"))).map_err(e2s)?;
        let new: Vec<Share> = c.shares().to_vec();
        for sh in old.iter().chain(&new) {
            ctx.register(sh.expose_data());
        }
        let tu = t as usize;
        let controls = ct_equal(&shamir::reconstruct(&old[..tu]).map_err(e2s)?, &s)
            && ct_equal(&shamir::reconstruct(&new[..tu]).map_err(e2s)?, &s);
        // t - 1 historical shares plus one current share, distinct indices 1..=t.
        let mut mix: Vec<Share> = old[..tu - 1].to_vec();
        mix.push(new[tu - 1].clone());
        let checked = match shamir::reconstruct(&mix) {
            Ok(_) => "accepted".to_string(),
            Err(Error::EpochMismatch { .. }) => "EpochMismatch".to_string(),
            Err(e) => format!("other: {e}"),
        };
        let raw_hit = ct_equal(&shamir::reconstruct_unchecked(&mix).map_err(e2s)?, &s);
        let mut relabelled: Vec<Share> =
            old[..tu - 1].iter().map(|x| relabel(x, 1)).collect::<qstate::Result<_>>().map_err(e2s)?;
        relabelled.push(new[tu - 1].clone());
        let relabelled_hit = match shamir::reconstruct(&relabelled) {
            Ok(v) => ct_equal(&v, &s),
            Err(_) => false,
        };
        let extra = if n > t {
            let mut r2 = relabelled.clone();
            r2.push(new[tu].clone());
            match shamir::reconstruct(&r2) {
                Err(Error::InconsistentShares) => "InconsistentShares".to_string(),
                Ok(_) => "accepted".to_string(),
                Err(e) => format!("other: {e}"),
            }
        } else {
            "n/a (n = t)".to_string()
        };
        // Every cross-epoch mix: t distinct indices, each from epoch 0 or 1, not all from one epoch.
        let (mut tried, mut hits, mut exhaustive) = (0u64, 0u64, true);
        combinations(n as usize, tu, |idx| {
            for mask in 1u64..(1u64 << tu) - 1 {
                if tried >= cap {
                    exhaustive = false;
                    return false;
                }
                let pick: Vec<&Share> =
                    idx.iter().enumerate().map(|(j, &i)| if mask >> j & 1 == 1 { &new[i] } else { &old[i] }).collect();
                if let Ok(v) = shamir::reconstruct_unchecked(&pick)
                    && ct_equal(&v, &s)
                {
                    hits += 1;
                }
                tried += 1;
            }
            true
        });
        // Negative control: a "refresh" that only relabels (same polynomial) must be caught.
        let fake: Vec<Share> = old.iter().map(|x| relabel(x, 1)).collect::<qstate::Result<_>>().map_err(e2s)?;
        let mut neg: Vec<&Share> = old[..tu - 1].iter().collect();
        neg.push(&fake[tu - 1]);
        let neg_hit = shamir::reconstruct_unchecked(&neg).map(|v| ct_equal(&v, &s)).unwrap_or(false);

        let trial_ok = controls
            && checked == "EpochMismatch"
            && !raw_hit
            && !relabelled_hit
            && (n == t || extra == "InconsistentShares")
            && hits == 0
            && neg_hit;
        ok &= trial_ok;
        tried_total += tried;
        hits_total += hits;
        table.push(vec![
            trial.into(),
            controls.into(),
            checked.into(),
            raw_hit.into(),
            relabelled_hit.into(),
            extra.into(),
            tried.into(),
            hits.into(),
            exhaustive.into(),
            neg_hit.into(),
        ]);
    }
    let rows = table.rows.len() as u64;
    let col = |name: &str, want: Value| table.column(name).iter().filter(|v| **v == &want).count() as u64;
    let controls_ok = col("same_epoch_controls_ok", Value::Bool(true));
    let rejected = col("checked_mix_rejected_with", Value::from("EpochMismatch"));
    let raw_hits = col("raw_mix_gives_secret", Value::Bool(true));
    let relabel_hits = col("relabelled_mix_gives_secret", Value::Bool(true));
    let extra_rej = col("relabelled_plus_extra_rejected_with", Value::from("InconsistentShares"));
    let neg_hits = col("relabel_only_control_hit", Value::Bool(true));
    ck.table(table);
    ck.ev(format!("{rows} independent {t}-of-{n} sharings, each refreshed once with the real HJKY round."));
    ck.ev(format!(
        "Positive control: t shares of one epoch reconstruct the secret in {controls_ok}/{rows} trials (both epochs)."
    ));
    ck.ev(format!(
        "Checked API: t - 1 historical shares + 1 current share rejected with EpochMismatch in {rejected}/{rows} trials."
    ));
    ck.ev(format!(
        "Raw interpolation of the same mix (epoch tags ignored) gave the secret in {raw_hits}/{rows} trials."
    ));
    ck.ev(format!(
        "Historical shares relabelled to the current epoch: checked reconstruct accepted them and gave the secret in {relabel_hits}/{rows} trials; adding one more current share was rejected with InconsistentShares in {extra_rej}/{rows} trials{}.",
        if n == t { " (not applicable: n = t, no extra share exists)" } else { "" }
    ));
    ck.ev(format!(
        "Every cross-epoch mix (t distinct indices, shares from both epochs): {tried_total} tried, {hits_total} gave the secret."
    ));
    ck.ev(format!(
        "Negative control (a refresh that only relabels epochs, no new polynomial): the mix recovered the secret in {neg_hits}/{rows} trials, so the test can see a broken refresh."
    ));
    ck.metric("trials", rows);
    ck.metric("cross_epoch_mixes_tried", tried_total);
    ck.metric("cross_epoch_mixes_hit", hits_total);
    ck.metric("negative_control_hits", neg_hits);
    ck.lim("Holds with honest dealers; see malicious-dealer for what a dishonest dealer does to the sharing.");
    ck.lim("With perfect erasure; see memory-exposure and the adaptive-adversary capability memory-snapshot for stale copies.");
    ck.lim("Tests the library's refresh mechanism (one real HJKY round per trial) at the scenario's n and t; whether a deployment refreshes at all is the scenario's network.refresh_interval_ms.");
    if !ok {
        return Ok(ck.finish(
            Status::Fail,
            format!("{hits_total} of {tried_total} historical+current share mixes reconstructed the secret, or a control failed"),
        ));
    }
    if cfg.network.refresh_interval_ms == 0 {
        // The configured deployment never refreshes: there are no historical shares to combine,
        // every share ever read belongs to the one share epoch.
        ck.ev("This scenario disables refresh (network.refresh_interval_ms = 0): its shares never change, so shares read at any time combine directly (t reads over the whole run reconstruct). The mechanism above is what refresh would add.".to_string());
        return Ok(ck.finish(
            Status::Boundary,
            "not applicable to this scenario: refresh is disabled, so every share read at any time is a current share (the library mechanism itself held: 0 cross-epoch mixes reconstructed)",
        ));
    }
    Ok(ck.finish(
        Status::Pass,
        format!("{hits_total} of {tried_total} historical+current share mixes reconstructed the secret; checked API rejected every mix; negative control caught a relabel-only refresh"),
    ))
}

/// Deal one refresh round in which node `cheater` deviates; returns the refreshed shares and the
/// cheater's full (pooled) set of evaluations, as shares at x = 1..=n, for the pooling analysis.
fn malicious_round(
    ctx: &Ctx<'_>,
    shares: &[Share],
    params: Params,
    cheater: u8,
    attack: DealerAttack,
    label: &str,
) -> qstate::Result<(Vec<Share>, Vec<Share>, u8)> {
    let epoch = shares[0].epoch();
    let n = params.n as usize;
    let mut inbox: Vec<Vec<ZeroShare>> = (0..n).map(|_| Vec::new()).collect();
    let mut pooled = Vec::new();
    let victim = (1..=params.n).find(|&j| j != cheater).unwrap_or(cheater);
    for d in 1..=params.n {
        let mut rng = ctx.rng(&format!("{label}/dealer/{d}"));
        let dealing = ZeroPolyDealing::new(d, epoch, &params, SECRET_LEN, &mut rng)?;
        if d != cheater {
            for (j, z) in dealing.into_shares().into_iter().enumerate() {
                inbox[j].push(z);
            }
            continue;
        }
        let mut delta = Zeroizing::new([0u8; SECRET_LEN]);
        rng.fill_bytes(delta.as_mut_slice());
        delta[0] |= 1;
        ctx.register(delta.as_slice());
        for (j, z) in dealing.into_shares().into_iter().enumerate() {
            let recipient = j as u8 + 1;
            let mut data = z.expose_data().to_vec();
            if attack == DealerAttack::ShiftSecret || recipient == victim {
                data.iter_mut().zip(delta.iter()).for_each(|(a, b)| *a ^= b);
            }
            ctx.register(&data);
            pooled.push(Share::new(recipient, params.t, epoch, data.clone())?);
            inbox[j].push(ZeroShare::new(d, recipient, epoch, data)?);
        }
    }
    let mut out = shares.to_vec();
    for (s, rx) in out.iter_mut().zip(&inbox) {
        proactive::refresh_share_in_place(s, rx)?;
        ctx.register(s.expose_data());
    }
    Ok((out, pooled, victim))
}

pub(super) fn malicious_dealer(ctx: &Ctx<'_>) -> Result<CheckOutput, String> {
    let cfg = ctx.cfg;
    let mut ck = Check::new("malicious-dealer", "custody", true);
    let (n, t) = (cfg.network.nodes, cfg.network.threshold);
    let params = Params::new(t, n).map_err(e2s)?;
    let tu = t as usize;
    let mut demo = RawTable::new(
        "malicious_dealer_demo",
        "One real refresh round in which node 1 deals maliciously, on a fresh t-of-n sharing of a random secret.",
        &[
            "attack",
            "n",
            "t",
            "t_subsets",
            "t_subsets_giving_secret",
            "all_n_consistency_check",
            "commitments_verify",
            "pooled_dealing_constant_is_zero",
            "pooled_dealing_consistent",
            "victim",
        ],
    );
    let mut expected = true;
    for attack in [DealerAttack::ShiftSecret, DealerAttack::Inconsistent] {
        let label = format!("malicious-dealer/{}", attack.label());
        let mut rng = ctx.rng(&label);
        let s = secret(ctx, &mut rng);
        let c = Committee::deal(&s, params, &mut rng).map_err(e2s)?;
        let (shares, pooled, victim) = malicious_round(ctx, c.shares(), params, 1, attack, &label).map_err(e2s)?;
        let (mut subsets, mut good) = (0u64, 0u64);
        combinations(n as usize, tu, |idx| {
            let pick: Vec<&Share> = idx.iter().map(|&i| &shares[i]).collect();
            if let Ok(v) = shamir::reconstruct(&pick)
                && ct_equal(&v, &s)
            {
                good += 1;
            }
            subsets += 1;
            subsets < 1_000_000
        });
        let consistency = if n == t {
            "n/a (n = t: no extra share)".to_string()
        } else {
            match shamir::reconstruct(&shares) {
                Ok(_) => "passed".to_string(),
                Err(Error::InconsistentShares) => "detected (InconsistentShares)".to_string(),
                Err(e) => format!("error: {e}"),
            }
        };
        let commitments = Committee::from_shares(shares.clone()).map(|c| c.verify_integrity()).map_err(e2s)?;
        // What a pooled check of the cheater's evaluations would see (not a deployable protocol).
        let pooled_zero =
            shamir::reconstruct_unchecked(&pooled[..tu]).map(|v| v.iter().all(|&b| b == 0)).unwrap_or(false);
        let pooled_consistent = n == t || shamir::reconstruct(&pooled).is_ok();
        let exp = match attack {
            DealerAttack::ShiftSecret => {
                good == 0 && (n == t || consistency == "passed") && commitments && !pooled_zero && pooled_consistent
            }
            DealerAttack::Inconsistent => {
                good < subsets
                    && (n == t || consistency.starts_with("detected"))
                    && commitments
                    && (n == t || !pooled_consistent)
            }
        };
        expected &= exp;
        demo.push(vec![
            attack.label().into(),
            n.into(),
            t.into(),
            subsets.into(),
            good.into(),
            consistency.clone().into(),
            commitments.into(),
            pooled_zero.into(),
            pooled_consistent.into(),
            victim.into(),
        ]);
        match attack {
            DealerAttack::ShiftSecret => ck.ev(format!(
                "shift-secret: after one round, {good}/{subsets} t-subsets of the shares reconstruct the real secret (the shared value moved); consistency check over all {n} shares: {consistency}; every holder's new commitment verifies: {commitments}. The corruption is invisible to anything that looks only at the shares."
            )),
            DealerAttack::Inconsistent => ck.ev(format!(
                "inconsistent: one error sent to node {victim}; {good}/{subsets} t-subsets still give the real secret (those without node {victim}); consistency check over all {n} shares: {consistency}; commitments verify: {commitments}. With exactly t shares nothing can be detected, and InconsistentShares does not say whether the dealer or a holder cheated."
            )),
        }
    }
    ck.table(demo);
    ck.ev(
        "Pooling every evaluation of one dealing would expose a nonzero constant (shift-secret) or an off-polynomial value (inconsistent), \
         but published evaluations let anyone holding a node's old share compute its new one, defeating the refresh. HJKY avoids this with \
         verifiable secret sharing (Feldman/Pedersen commitments), which rests on discrete logarithms and is not post-quantum: research gap G2."
            .to_string(),
    );

    // The same attack inside the configured adversary scenario.
    let mut runs_t = RawTable::new(
        "malicious_dealer_runs",
        "The configured scenario with the malicious-dealer capability added (adversary also keeps its configured capabilities).",
        &[
            "attack",
            "run",
            "seed",
            "malicious_dealings",
            "corrupted_from_share_epoch",
            "detected_share_epochs",
            "undetected_share_epochs",
            "secret_recovered",
        ],
    );
    for attack in [DealerAttack::ShiftSecret, DealerAttack::Inconsistent] {
        let caps = Capabilities { malicious_dealer: Some(attack), crash: false, ..cfg.capabilities() };
        let base = cfg.sim_config().with_capabilities(caps);
        let reps: Vec<(u64, sim::SimReport)> = (0..cfg.adversary.runs)
            .into_par_iter()
            .map(|r| sim::run(&base.clone().with_seed(cfg.adversary.seed.wrapping_add(r))).map(|x| (r, x)))
            .collect::<qstate::Result<_>>()
            .map_err(e2s)?;
        let (mut corrupted, mut det, mut undet, mut dealings) = (0u64, 0u64, 0u64, 0u64);
        for (r, x) in &reps {
            let d = x.dealer.clone().unwrap_or_default();
            corrupted += d.corrupted_from_share_epoch.is_some() as u64;
            det += (!d.detected_share_epochs.is_empty()) as u64;
            undet += (!d.undetected_share_epochs.is_empty()) as u64;
            dealings += d.malicious_dealings;
            runs_t.push(vec![
                attack.label().into(),
                (*r).into(),
                x.config.rng_seed.unwrap_or(0).into(),
                d.malicious_dealings.into(),
                opt(d.corrupted_from_share_epoch),
                (d.detected_share_epochs.len() as u64).into(),
                (d.undetected_share_epochs.len() as u64).into(),
                x.secret_recovered.into(),
            ]);
        }
        ck.ev(format!(
            "Scenario runs with {}: {dealings} malicious dealings over {} runs; {corrupted} runs ended with a corrupted sharing ({det} detected by the all-shares check, {undet} undetected).",
            attack.label(),
            reps.len()
        ));
        ck.metric(&format!("{}.corrupted_runs", attack.label()), corrupted);
        ck.metric(&format!("{}.detected_runs", attack.label()), det);
        ck.metric(&format!("{}.undetected_runs", attack.label()), undet);
    }
    ck.table(runs_t);
    ck.lim("The all-shares consistency check is simulator ground truth: in a deployment it needs more than t shares in one place, which reconstructs the secret there.");
    ck.lim("Integrity under malicious dealing is not claimed by qstate (honest-dealer assumption, gap G2); this check measures the damage, it does not mitigate it.");
    let status = if expected { Status::Boundary } else { Status::Fail };
    Ok(ck.finish(
        status,
        "a malicious dealer corrupts the shared secret: the shift attack passes every consistency check, the inconsistent attack is detectable only with more than t shares and without attribution (gap G2)",
    ))
}

/// A memory snapshot of a node: every byte reachable from its live structures through the public API.
struct Snapshot {
    regions: Vec<(String, Zeroizing<Vec<u8>>)>,
}

impl Snapshot {
    fn take(
        node: &NodeKeyState,
        committee: &Committee,
        index: u8,
        extra: Option<(&str, &[u8])>,
    ) -> qstate::Result<Self> {
        let share = committee.share(index).ok_or(Error::UnknownShareIndex(index))?;
        let salt = committee.salt(index).ok_or(Error::UnknownShareIndex(index))?;
        let mut regions = vec![
            ("key-state seed".to_string(), Zeroizing::new(node.seed().expose_secret().to_vec())),
            ("custody share (encoded)".to_string(), Zeroizing::new(share.to_bytes().to_vec())),
            ("commitment salt".to_string(), Zeroizing::new(salt.expose_secret().to_vec())),
            ("public key".to_string(), Zeroizing::new(node.public_key().to_bytes())),
            (
                "epochs".to_string(),
                Zeroizing::new([node.epoch().to_le_bytes(), committee.epoch().to_le_bytes()].concat()),
            ),
        ];
        if let Some((name, bytes)) = extra {
            regions.push((name.to_string(), Zeroizing::new(bytes.to_vec())));
        }
        Ok(Snapshot { regions })
    }

    fn bytes(&self) -> usize {
        self.regions.iter().map(|(_, b)| b.len()).sum()
    }

    /// Does any `len`-byte window of any region hash to `h`?
    fn contains(&self, len: usize, h: &[u8; 32]) -> bool {
        self.regions.iter().any(|(_, b)| b.len() >= len && b.windows(len).any(|w| &digest(w) == h))
    }
}

fn digest(b: &[u8]) -> [u8; 32] {
    qstate::hash::sha3_256_ds("eval-memory-scan", &[b])
}

/// Hash of one piece of secret state, recorded before the state was erased.
struct Recorded {
    epoch: u64,
    kind: &'static str,
    len: usize,
    hash: [u8; 32],
}

fn record(out: &mut Vec<Recorded>, epoch: u64, kind: &'static str, bytes: &[u8]) {
    out.push(Recorded { epoch, kind, len: bytes.len(), hash: digest(bytes) });
}

pub(super) fn memory_exposure(ctx: &Ctx<'_>) -> Result<CheckOutput, String> {
    let cfg = ctx.cfg;
    let mut ck = Check::new("memory-exposure", "custody", true);
    let (n, t) = (cfg.network.nodes, cfg.network.threshold);
    let suite: SignatureSuite = ctx.suite();
    let params = Params::new(t, n).map_err(e2s)?;
    let epochs = 4u64;
    let mut rng = ctx.rng("memory-exposure");
    let seed = MasterSeed::from_rng(&mut rng).map_err(e2s)?;
    ctx.register(seed.expose_secret());
    // The node's custody sharing of its own seed; the node holds share index 1 and its salt.
    let mut committee = Committee::deal(seed.expose_secret(), params, &mut rng).map_err(e2s)?;
    let mut node = NodeKeyState::new(seed, 0, suite);
    let mut recorded = Vec::new();
    let mut retained_old_seed: Option<Zeroizing<Vec<u8>>> = None;
    let refresh = refresh_rngs(ctx, "memory-exposure/refresh");
    for e in 0..epochs {
        let share = committee.share(1).ok_or("no share 1")?;
        let salt = committee.salt(1).ok_or("no salt 1")?;
        for s in [node.seed().expose_secret().as_slice(), share.expose_data(), salt.expose_secret().as_slice()] {
            ctx.register(s);
        }
        record(&mut recorded, e, "seed", node.seed().expose_secret());
        record(&mut recorded, e, "custody share", share.expose_data());
        record(&mut recorded, e, "commitment salt", salt.expose_secret());
        if e + 1 < epochs {
            if e + 2 == epochs {
                // Kept only for the negative control below (a simulated erasure failure).
                retained_old_seed = Some(Zeroizing::new(node.seed().expose_secret().to_vec()));
            }
            let mut fresh = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(fresh.as_mut_slice());
            node = node.evolve(fresh.as_slice()).map_err(e2s)?.0;
            committee.refresh_round_with(&refresh).map_err(e2s)?;
        }
    }
    let current = epochs - 1;
    let snap = Snapshot::take(&node, &committee, 1, None).map_err(e2s)?;
    let mut table = RawTable::new(
        "memory_snapshot_scan",
        "Secret state of one node per epoch (identified by a hash recorded before erasure) searched for in a snapshot of the node's live structures taken in the last epoch (every window of the item's length, compared by SHA3-256).",
        &["epoch", "item", "bytes", "is_current_epoch", "found_in_snapshot", "found_in_control_snapshot"],
    );
    let control = Snapshot::take(
        &node,
        &committee,
        1,
        retained_old_seed
            .as_ref()
            .map(|s| ("retained copy of the previous seed (simulated erasure failure)", s.as_slice())),
    )
    .map_err(e2s)?;
    let (mut past_found, mut current_missing) = (0u64, 0u64);
    let mut control_found_old_seed = false;
    for r in &recorded {
        let found = snap.contains(r.len, &r.hash);
        let found_c = control.contains(r.len, &r.hash);
        let is_current = r.epoch == current;
        if is_current && !found {
            current_missing += 1;
        }
        if !is_current && found {
            past_found += 1;
        }
        if r.epoch + 1 == current && r.kind == "seed" && found_c {
            control_found_old_seed = true;
        }
        table.push(vec![
            r.epoch.into(),
            r.kind.into(),
            (r.len as u64).into(),
            is_current.into(),
            found.into(),
            found_c.into(),
        ]);
    }
    ck.table(table);
    let past_items = recorded.iter().filter(|r| r.epoch != current).count();
    ck.ev(format!(
        "Node with a {suite} key state evolved {} times (fresh entropy) and its {t}-of-{n} custody share refreshed {} times; snapshot of {} bytes in {} regions ({}).",
        epochs - 1,
        epochs - 1,
        snap.bytes(),
        snap.regions.len(),
        snap.regions.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(", ")
    ));
    ck.ev(format!(
        "Present now: the current epoch's seed, custody share and salt were found in the snapshot ({} of 3 missing). A memory read during an epoch yields that epoch's key and share; that is the capability the simulator models.",
        current_missing
    ));
    ck.ev(format!(
        "Past-epoch values in the current structures: {past_found} of {past_items} (seeds, shares and salts of epochs 0..{}). The scanned regions ARE the current values read through the public API, so 0 is expected by construction: this does not show that the old buffers were zeroized (see limitations).",
        current - 1
    ));
    ck.ev(format!(
        "Negative control: with a retained copy of the previous seed added to the node's structures, the scan {} it.",
        if control_found_old_seed { "found" } else { "did NOT find" }
    ));

    // Simulator: what failed erasure gives an adversary that can read memory.
    let k = t.div_ceil(2).min(n);
    let retained = cfg.adversary.retained_stale_epochs.max(1);
    let mut sim_t = RawTable::new(
        "memory_snapshot_sim",
        "Simulated erasure failure (nodes keep stale shares) against a sliding-window adversary, with and without the memory-snapshot capability.",
        &["capabilities", "k", "retained_stale_epochs", "run", "seed", "secret_recovered", "recovered_at_epoch"],
    );
    let mut rec = [0u64; 2];
    for (vi, names) in
        [vec!["read-shares", "read-seed", "memory-snapshot"], vec!["read-shares", "read-seed"]].iter().enumerate()
    {
        let caps = Capabilities::from_names(names).map_err(e2s)?;
        let base = SimConfig::new(n, t, k, cfg.adversary.epochs)
            .with_strategy(Strategy::SlidingWindow { stride: 0 })
            .with_retained_stale_epochs(retained)
            .with_capabilities(caps)
            .with_max_reconstructions(cfg.adversary.max_reconstructions);
        let reps: Vec<(u64, sim::SimReport)> = (0..cfg.adversary.runs)
            .into_par_iter()
            .map(|r| sim::run(&base.clone().with_seed(cfg.adversary.seed.wrapping_add(r))).map(|x| (r, x)))
            .collect::<qstate::Result<_>>()
            .map_err(e2s)?;
        for (r, x) in &reps {
            rec[vi] += x.secret_recovered as u64;
            sim_t.push(vec![
                names.join("+").into(),
                k.into(),
                retained.into(),
                (*r).into(),
                x.config.rng_seed.unwrap_or(0).into(),
                x.secret_recovered.into(),
                opt(x.recovered_at_epoch),
            ]);
        }
    }
    ck.table(sim_t);
    ck.ev(format!(
        "Simulated erasure failure ({retained} stale share epoch(s) kept, sliding window of k = {k} < t = {t}): with memory-snapshot {}/{} runs recovered the custody secret, without it {}/{}.",
        rec[0], cfg.adversary.runs, rec[1], cfg.adversary.runs
    ));
    ck.metric("past_epoch_items_found", past_found);
    ck.metric("current_items_missing", current_missing);
    ck.metric("control_found_retained_seed", control_found_old_seed);
    ck.metric("sim.recovered_runs_with_snapshot", rec[0]);
    ck.metric("sim.recovered_runs_without_snapshot", rec[1]);
    ck.lim("Covers only the node's own structures reachable from safe Rust (seed, share, salt, public key, epochs). It cannot see: swap or page files, freed heap the allocator has not reused, copies made by dependencies, CPU caches and registers, core dumps.");
    ck.lim("Not covered and known to leak: ml-dsa 0.1.2 does not zeroize per-signature intermediates (y, rho''); a later read of that residue can expose the ML-DSA half of an already erased key (DESIGN.md G3). slh-dsa 0.2.0 residue was not examined.");
    ck.lim("The signing keys' expanded forms (inside ml-dsa / slh-dsa types) are not reachable through the public API, so they are not in the snapshot; they zeroize on drop through the crates' zeroize features.");
    ck.lim("Erasure of past buffers is not testable from safe Rust here: the old key state is consumed by evolve() and old shares are overwritten in place, so a zeroization bug would leave the result unchanged. What is tested elsewhere: the library's unit test observes MasterSeed drops during evolve() and checks the bytes were zeroed (src/keys.rs test hooks); allocator remnants are out of scope (DESIGN.md G3).");
    let scanner_ok = current_missing == 0 && control_found_old_seed;
    let no_erasure = cfg.network.refresh_interval_ms == 0
        || cfg.network.ratchet == qstate::sim::RatchetMode::Off
        || cfg.network.rotation_every_refreshes == 0;
    if no_erasure {
        ck.ev("This scenario never evolves keys or never refreshes (refresh_interval_ms = 0, ratchet = off or rotation_every_refreshes = 0): the configured deployment keeps the same seed (and, without refresh, the same share) for the whole run, so a memory read at any time yields them. The evolution above is the library mechanism, not this deployment.".to_string());
    }
    let status = if !scanner_ok || past_found > 0 { Status::Fail } else { Status::Boundary };
    let summary = if status == Status::Fail {
        format!(
            "scanner check failed: {current_missing} of 3 current items missing, control {}, {past_found} past-epoch values present in the current structures",
            if control_found_old_seed { "found the retained seed" } else { "missed the retained seed" }
        )
    } else if no_erasure {
        "this scenario keeps one seed (and share) for the whole run: a memory read at any time yields the current key material; erasure is not part of this deployment".to_string()
    } else {
        "a memory read yields the current epoch's seed, share and salt (what the simulator models); erasure of past buffers is not observable from safe Rust (limitation, not a pass)".to_string()
    };
    Ok(ck.finish(status, summary))
}
