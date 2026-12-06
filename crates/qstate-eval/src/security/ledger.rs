//! Layer A checks on the real ledger and policy objects with keys of the configured suite: replay,
//! equivocation, junk authorizations, and node failures (liveness and custody recovery).

use qstate::chain::{AccountId, CHAIN_TX_CTX, Ledger, Payload, Rejection, SignedTransaction, Transaction};
use qstate::keys::MasterSeed;
use qstate::policy::{Authorization, KeySet, KeySetTransition};
use qstate::proactive::{self, Committee, ZeroPolyDealing, ZeroShare};
use qstate::shamir::Params;
use qstate::sim::{self, Capabilities, SimConfig, Strategy};
use qstate::{Error, HybridSecretKey};
use rayon::prelude::*;
use serde_json::Value;

use super::{Check, CheckOutput, Ctx, e2s, mean};
use crate::results::{RawTable, Status};

/// A funded account with `n` member keys and a payee account.
struct Fixture {
    seeds: Vec<MasterSeed>,
    keys: Vec<HybridSecretKey>,
    keyset: KeySet,
    ledger: Ledger,
    account: AccountId,
    payee: AccountId,
}

impl Fixture {
    fn new(ctx: &Ctx<'_>, label: &str, chain_id: u64) -> Result<Self, String> {
        let (n, t) = (ctx.cfg.network.nodes, ctx.cfg.network.threshold);
        let (seeds, keys) = ctx.keys(&format!("{label}/members"), n as usize).map_err(e2s)?;
        let (_ps, pkey) = ctx.keys(&format!("{label}/payee"), 1).map_err(e2s)?;
        let keyset = KeySet::new(0, t, keys.iter().map(|k| k.public_key().clone()).collect()).map_err(e2s)?;
        let mut ledger = Ledger::new(chain_id);
        let account = ledger.create_account(keyset.clone(), 1_000_000).map_err(|e| e.to_string())?;
        let payee = ledger
            .create_account(KeySet::new(0, 1, vec![pkey[0].public_key().clone()]).map_err(e2s)?, 0)
            .map_err(|e| e.to_string())?;
        Ok(Fixture { seeds, keys, keyset, ledger, account, payee })
    }

    fn tx(&self, nonce: u64, epoch: u64, expiry: u64, amount: u64) -> Transaction {
        Transaction {
            chain_id: self.ledger.chain_id(),
            account: self.account,
            nonce,
            epoch,
            expiry_height: expiry,
            payload: Payload::Transfer { to: self.payee, amount },
        }
    }

    fn sign(
        &self,
        keyset: &KeySet,
        keys: &[HybridSecretKey],
        tx: Transaction,
        signers: &[usize],
    ) -> Result<SignedTransaction, String> {
        let s: Vec<(u8, &HybridSecretKey)> = signers.iter().map(|&i| (i as u8, &keys[i])).collect();
        SignedTransaction::sign(tx, keyset, &s).map_err(e2s)
    }

    fn first_t(&self) -> Vec<usize> {
        (0..self.keyset.threshold() as usize).collect()
    }
}

fn rejection_name(r: &Result<qstate::chain::Receipt, Rejection>) -> String {
    match r {
        Ok(_) => "applied".into(),
        Err(Rejection::WrongChain { .. }) => "WrongChain".into(),
        Err(Rejection::Expired { .. }) => "Expired".into(),
        Err(Rejection::EpochMismatch { .. }) => "EpochMismatch".into(),
        Err(Rejection::BadNonce { .. }) => "BadNonce".into(),
        Err(Rejection::Unauthorized(Error::ThresholdNotMet { .. })) => "Unauthorized(ThresholdNotMet)".into(),
        Err(Rejection::Unauthorized(Error::Policy(_))) => "Unauthorized(Policy)".into(),
        Err(Rejection::Unauthorized(_)) => "Unauthorized".into(),
        Err(other) => format!("{other:?}"),
    }
}

fn validate_name(r: &Result<qstate::policy::ThresholdApproval, Rejection>) -> String {
    match r {
        Ok(_) => "valid".into(),
        Err(e) => rejection_name(&Err(e.clone())),
    }
}

/// Record one step: `(attack, expected, observed)`.
struct Steps {
    table: RawTable,
    ok: bool,
}

impl Steps {
    fn new(name: &str, description: &str) -> Self {
        Steps {
            table: RawTable::new(name, description, &["step", "attack", "expected", "observed", "as_expected"]),
            ok: true,
        }
    }

    fn add(&mut self, attack: &str, expected: &str, observed: String) {
        let good = observed == expected;
        self.ok &= good;
        let step = self.table.rows.len() as u64 + 1;
        self.table.push(vec![step.into(), attack.into(), expected.into(), observed.into(), good.into()]);
    }

    fn evidence(&self) -> Vec<String> {
        self.table
            .rows
            .iter()
            .map(|r| {
                format!(
                    "{}: expected {}, observed {}{}",
                    r[1].as_str().unwrap_or(""),
                    r[2].as_str().unwrap_or(""),
                    r[3].as_str().unwrap_or(""),
                    if r[4] == Value::Bool(true) { "" } else { " (UNEXPECTED)" }
                )
            })
            .collect()
    }
}

pub(super) fn replay(ctx: &Ctx<'_>) -> Result<CheckOutput, String> {
    let mut ck = Check::new("replay", "ledger", true);
    let mut f = Fixture::new(ctx, "replay", 1)?;
    let (n, t) = (ctx.cfg.network.nodes, ctx.cfg.network.threshold);
    let signers = f.first_t();
    let mut s =
        Steps::new("replay_steps", "Replay attempts against the ledger state machine, in order, with real signatures.");
    let far = u64::MAX;

    let tx0 = f.sign(&f.keyset, &f.keys, f.tx(0, 0, far, 10), &signers)?;
    s.add("honest transfer (nonce 0)", "applied", rejection_name(&f.ledger.apply(&tx0)));
    s.add("same-chain replay of the applied transaction", "BadNonce", rejection_name(&f.ledger.apply(&tx0)));

    let mut other = Ledger::new(2);
    other.create_account(f.keyset.clone(), 1_000_000).map_err(|e| e.to_string())?;
    s.add(
        "cross-chain replay on a chain with the same accounts (chain 2)",
        "WrongChain",
        rejection_name(&other.apply(&tx0)),
    );

    let tx1 = f.sign(&f.keyset, &f.keys, f.tx(1, 0, far, 11), &signers)?;
    let tx2 = f.sign(&f.keyset, &f.keys, f.tx(2, 0, far, 12), &signers)?;
    s.add("reordered: nonce 2 before nonce 1", "BadNonce", rejection_name(&f.ledger.apply(&tx2)));
    s.add("nonce 1 (fills the gap)", "applied", rejection_name(&f.ledger.apply(&tx1)));
    s.add("nonce 2 after the gap is filled", "applied", rejection_name(&f.ledger.apply(&tx2)));

    let h = f.ledger.height();
    let tx3 = f.sign(&f.keyset, &f.keys, f.tx(3, 0, h, 13), &signers)?;
    f.ledger.advance_height(1).map_err(|e| e.to_string())?;
    s.add("expired transaction (valid through the previous height)", "Expired", rejection_name(&f.ledger.apply(&tx3)));

    // Rotate to fresh keys (epoch 0 -> 1), authorized by t current members.
    let (_new_seeds, new_keys) = ctx.keys("replay/rotated", n as usize).map_err(e2s)?;
    let trans =
        KeySetTransition::new(&f.keyset, t, new_keys.iter().map(|k| k.public_key().clone()).collect()).map_err(e2s)?;
    let new_keyset = trans.new_keyset().clone();
    let rot = Transaction {
        chain_id: f.ledger.chain_id(),
        account: f.account,
        nonce: 3,
        epoch: 0,
        expiry_height: far,
        payload: Payload::RotateKeySet(trans),
    };
    let rot = f.sign(&f.keyset, &f.keys, rot, &signers)?;
    s.add(
        "key-set rotation epoch 0 -> 1 signed by t current members",
        "applied",
        rejection_name(&f.ledger.apply(&rot)),
    );
    let stale = f.sign(&f.keyset, &f.keys, f.tx(4, 0, far, 14), &signers)?;
    s.add(
        "stale epoch: new transaction under the retired key set (epoch 0)",
        "EpochMismatch",
        rejection_name(&f.ledger.apply(&stale)),
    );
    // The library refuses to sign under a member index with a non-member key, so build the
    // authorizations the way an attacker holding the retired keys would: sign the new key set's
    // authorization message directly.
    let tx_new = f.tx(4, 1, far, 15);
    let forged: Vec<Authorization> = signers
        .iter()
        .map(|&i| {
            let msg = new_keyset.authorization_message(i as u8, &tx_new.sighash());
            qstate::hybrid::sign(&f.keys[i], &msg, CHAIN_TX_CTX).map(|sig| Authorization { signer_index: i as u8, sig })
        })
        .collect::<qstate::Result<_>>()
        .map_err(e2s)?;
    let old_keys_new_epoch = SignedTransaction::new(tx_new, forged);
    s.add(
        "retired keys signing for the new epoch",
        "Unauthorized(Policy)",
        rejection_name(&f.ledger.apply(&old_keys_new_epoch)),
    );
    let fresh = f.sign(&new_keyset, &new_keys, f.tx(4, 1, far, 16), &signers)?;
    s.add("positive control: new keys, new epoch", "applied", rejection_name(&f.ledger.apply(&fresh)));
    // The ledger checks the key-set epoch before the nonce (DESIGN.md: cheapest rules first).
    s.add(
        "replay of a pre-rotation transaction after the rotation (epoch checked before nonce)",
        "EpochMismatch",
        rejection_name(&f.ledger.apply(&tx1)),
    );

    for line in s.evidence() {
        ck.ev(line);
    }
    let steps = s.table.rows.len() as u64;
    let good = s.table.column("as_expected").iter().filter(|v| ***v == Value::Bool(true)).count() as u64;
    ck.ev(format!(
        "Account: {t}-of-{n} key set of suite {}; chain id 1 (cross-chain ledger: chain id 2).",
        ctx.suite()
    ));
    ck.metric("steps", steps);
    ck.metric("steps_as_expected", good);
    ck.lim("Ledger rules only (chain id, expiry, key-set epoch, strict sequential nonces). Mempool and network-level replay handling (deduplicate by wtxid) is the integrator's job.");
    let status = if s.ok { Status::Pass } else { Status::Fail };
    let summary = format!("{good}/{steps} replay, reorder, expiry and stale-epoch steps behaved as specified");
    ck.table(s.table);
    Ok(ck.finish(status, summary))
}

pub(super) fn equivocating_signer(ctx: &Ctx<'_>) -> Result<CheckOutput, String> {
    let mut ck = Check::new("equivocating-signer", "ledger", true);
    let mut f = Fixture::new(ctx, "equivocation", 1)?;
    let (n, t) = (ctx.cfg.network.nodes as usize, ctx.cfg.network.threshold as usize);
    let far = u64::MAX;
    let mut s = Steps::new(
        "equivocation_steps",
        "Conflicting transactions for the same nonce, signed by an equivocating member and by colluding members.",
    );

    // (a) One equivocating member (index 0) signs two conflicting transfers at nonce 0; the honest
    // members sign only A.
    let a = f.tx(0, 0, far, 1);
    let b = f.tx(0, 0, far, 999);
    let signers_a: Vec<usize> = (0..t).collect();
    let sa = f.sign(&f.keyset, &f.keys, a.clone(), &signers_a)?;
    let sb = f.sign(&f.keyset, &f.keys, b.clone(), &[0])?;
    let auth_a = sa.auths.iter().find(|x| x.signer_index == 0).cloned().ok_or("no authorization from member 0")?;
    let auth_b = sb.auths[0].clone();
    let both_valid = f.keyset.verify_authorization(&a.sighash(), CHAIN_TX_CTX, &auth_a)
        && f.keyset.verify_authorization(&b.sighash(), CHAIN_TX_CTX, &auth_b);
    s.add(
        "member 0 signs two conflicting transfers for nonce 0 (both signatures individually valid)",
        "true",
        both_valid.to_string(),
    );
    let expect_b = if t <= 1 { "valid" } else { "Unauthorized(ThresholdNotMet)" };
    s.add(
        "conflicting transfer B with only the equivocator's signature",
        expect_b,
        validate_name(&f.ledger.validate(&sb)),
    );
    s.add("transfer A with t signatures", "applied", rejection_name(&f.ledger.apply(&sa)));
    s.add("transfer B after A", "BadNonce", rejection_name(&f.ledger.apply(&sb)));

    // (b) t colluding members sign both A' and B' for nonce 1: both valid, only the first applies.
    let a2 = f.sign(&f.keyset, &f.keys, f.tx(1, 0, far, 2), &signers_a)?;
    let b2 = f.sign(&f.keyset, &f.keys, f.tx(1, 0, far, 998), &signers_a)?;
    s.add("t colluding members: conflicting A' valid before ordering", "valid", validate_name(&f.ledger.validate(&a2)));
    s.add("t colluding members: conflicting B' valid before ordering", "valid", validate_name(&f.ledger.validate(&b2)));
    s.add("apply B' first", "applied", rejection_name(&f.ledger.apply(&b2)));
    s.add("apply A' second (double spend attempt)", "BadNonce", rejection_name(&f.ledger.apply(&a2)));
    let bal = f.ledger.account(&f.payee).map_or(0, |x| x.balance());
    s.add("payee balance after both pairs (1 + 998, nothing applied twice)", "999", bal.to_string());

    for line in s.evidence() {
        ck.ev(line);
    }
    ck.ev(format!(
        "Two valid conflicting authorizations from one member are evidence of equivocation that anyone can check, but qstate has no slashing or evidence handling: the {t}-of-{n} policy only guarantees that fewer than t equivocators cannot authorize anything and that a nonce is used once."
    ));
    ck.lim("Which of two fully authorized conflicting transactions wins is decided by ordering (the ledger applies the first), not by the protocol.");
    let steps = s.table.rows.len() as u64;
    ck.metric("steps", steps);
    let status = if s.ok { Status::Pass } else { Status::Fail };
    let summary = format!(
        "an equivocating minority cannot authorize a conflicting transaction; t colluders can, but each nonce applies once ({}/{steps} steps as expected)",
        s.table.column("as_expected").iter().filter(|v| ***v == Value::Bool(true)).count()
    );
    ck.table(s.table);
    Ok(ck.finish(status, summary))
}

pub(super) fn junk_authorization(ctx: &Ctx<'_>) -> Result<CheckOutput, String> {
    let mut ck = Check::new("junk-authorization", "ledger", true);
    let mut f = Fixture::new(ctx, "junk", 1)?;
    let (n, t) = (ctx.cfg.network.nodes as usize, ctx.cfg.network.threshold as usize);
    let far = u64::MAX;
    let signers = f.first_t();
    let mut s = Steps::new("junk_steps", "Malformed or wrong authorizations attached to a transaction.");
    let honest = f.sign(&f.keyset, &f.keys, f.tx(0, 0, far, 5), &signers)?;
    // A well-formed signature by a real member, but over an unrelated message.
    let junk_member = if n > t { t } else { 0 };
    let wrong_sig = f.keys[junk_member].sign(b"unrelated message", CHAIN_TX_CTX).map_err(e2s)?;
    let junk = Authorization { signer_index: junk_member as u8, sig: wrong_sig.clone() };

    let mut with_junk = honest.auths.clone();
    if n > t {
        with_junk.push(junk.clone());
    } else {
        with_junk[0] = junk.clone();
    }
    let stx_junk = SignedTransaction::new(honest.tx.clone(), with_junk);
    s.add(
        "valid transaction plus one junk authorization (real member key, wrong message)",
        "Unauthorized(Policy)",
        rejection_name(&f.ledger.apply(&stx_junk)),
    );
    s.add("junk variant keeps the txid", "true", (stx_junk.tx.txid() == honest.tx.txid()).to_string());
    s.add("junk variant gets a different wtxid", "true", (stx_junk.wtxid() != honest.wtxid()).to_string());
    s.add(
        "honest variant still applies after the junk variant was rejected",
        "applied",
        rejection_name(&f.ledger.apply(&honest)),
    );

    let tx1 = f.tx(1, 0, far, 6);
    let junk_only: Vec<Authorization> = (0..t)
        .map(|i| {
            f.keys[i].sign(b"unrelated message", CHAIN_TX_CTX).map(|sig| Authorization { signer_index: i as u8, sig })
        })
        .collect::<qstate::Result<_>>()
        .map_err(e2s)?;
    s.add(
        "t authorizations, all over the wrong message",
        "Unauthorized(Policy)",
        rejection_name(&f.ledger.apply(&SignedTransaction::new(tx1.clone(), junk_only))),
    );
    let good1 = f.sign(&f.keyset, &f.keys, tx1.clone(), &signers)?;
    let mut out_of_range = good1.auths.clone();
    out_of_range[0].signer_index = n as u8 + 1;
    s.add(
        "signer index outside the key set",
        "Unauthorized(Policy)",
        rejection_name(&f.ledger.apply(&SignedTransaction::new(tx1.clone(), out_of_range))),
    );
    if t >= 2 {
        let mut dup = good1.auths.clone();
        dup[1] = dup[0].clone();
        s.add(
            "the same member's authorization counted twice",
            "Unauthorized(Policy)",
            rejection_name(&f.ledger.apply(&SignedTransaction::new(tx1.clone(), dup))),
        );
    }
    let mut swapped = good1.auths.clone();
    if n > 1 {
        swapped[0].signer_index =
            if swapped[0].signer_index as usize + 1 < n { swapped[0].signer_index + 1 } else { 0 };
        let expected = "Unauthorized(Policy)";
        s.add(
            "a member's signature presented under another member's index",
            expected,
            rejection_name(&f.ledger.apply(&SignedTransaction::new(tx1.clone(), swapped))),
        );
    }
    s.add("positive control: the honest authorizations", "applied", rejection_name(&f.ledger.apply(&good1)));

    for line in s.evidence() {
        ck.ev(line);
    }
    ck.ev(
        "Verification is strict: any failing authorization rejects the transaction, so anyone relaying it can turn a valid transaction into a \
         rejected one with the same txid. Relays and mempools must deduplicate by wtxid (DESIGN.md, policy notes)."
            .to_string(),
    );
    let steps = s.table.rows.len() as u64;
    ck.metric("steps", steps);
    let status = if s.ok { Status::Pass } else { Status::Fail };
    let summary = format!(
        "every junk, out-of-range, duplicate or misattributed authorization was rejected and the honest variant still applied ({}/{steps} steps as expected)",
        s.table.column("as_expected").iter().filter(|v| ***v == Value::Bool(true)).count()
    );
    ck.table(s.table);
    Ok(ck.finish(status, summary))
}

pub(super) fn node_failures(ctx: &Ctx<'_>) -> Result<CheckOutput, String> {
    let cfg = ctx.cfg;
    let mut ck = Check::new("node-failures", "liveness", true);
    let mut f = Fixture::new(ctx, "node-failures", 1)?;
    let (n, t) = (cfg.network.nodes, cfg.network.threshold);
    let (nu, tu) = (n as usize, t as usize);
    let far = u64::MAX;
    let params = Params::new(t, n).map_err(e2s)?;
    // Custody of the last node's seed: every node holds one share (index = node + 1).
    let lost = nu - 1;
    let mut rng = ctx.rng("node-failures/custody");
    let committee = Committee::deal(f.seeds[lost].expose_secret(), params, &mut rng).map_err(e2s)?;
    for s in committee.shares() {
        ctx.register(s.expose_data());
    }

    let mut table = RawTable::new(
        "node_failures",
        "c of n nodes crashed at once (the last c): can the live nodes sign, recover the crashed node's seed from custody shares, and run a refresh?",
        &[
            "crashed",
            "live",
            "signing",
            "signing_expected",
            "seed_recovery",
            "seed_recovery_expected",
            "refresh",
            "refresh_expected",
        ],
    );
    let mut ok = true;
    let mut nonce = 0u64;
    for c in 0..=nu {
        let live: Vec<usize> = (0..nu - c).collect();
        // Signing with the live members.
        let signing = if live.is_empty() {
            "no live signer".to_string()
        } else {
            let who: Vec<usize> = live.iter().copied().take(tu).collect();
            let stx = f.sign(&f.keyset, &f.keys, f.tx(nonce, 0, far, 1), &who)?;
            let r = f.ledger.apply(&stx);
            if r.is_ok() {
                nonce += 1;
            }
            rejection_name(&r)
        };
        let signing_expected = if live.len() >= tu {
            "applied"
        } else if live.is_empty() {
            "no live signer"
        } else {
            "Unauthorized(ThresholdNotMet)"
        };
        // Custody recovery of the last node's seed from the live custodians' shares.
        let (recovery, recovery_expected) = if c == 0 {
            ("n/a (nothing crashed)".to_string(), "n/a (nothing crashed)")
        } else {
            let idx: Vec<u8> = live.iter().map(|&i| i as u8 + 1).take(tu.max(1)).collect();
            let got = if idx.is_empty() {
                "no live custodian".to_string()
            } else {
                match committee.reconstruct(&idx) {
                    Ok(seed) => {
                        let ms = MasterSeed::from_slice(&seed).map_err(e2s)?;
                        let pk = HybridSecretKey::from_seed(&ms, ctx.suite()).public_key().clone();
                        if f.keyset.member(lost as u8) == Some(&pk) {
                            "recovered (key matches)".into()
                        } else {
                            "wrong key".into()
                        }
                    }
                    Err(Error::NotEnoughShares { .. }) => "NotEnoughShares".into(),
                    Err(e) => format!("error: {e}"),
                }
            };
            let exp = if live.len() >= tu {
                "recovered (key matches)"
            } else if live.is_empty() {
                "no live custodian"
            } else {
                "NotEnoughShares"
            };
            (got, exp)
        };
        // A refresh among the live nodes: every live dealer deals; each live recipient validates.
        let refresh = if live.is_empty() {
            "no live node".to_string()
        } else {
            let dealings: Vec<ZeroPolyDealing> = live
                .iter()
                .map(|&d| {
                    ZeroPolyDealing::new(
                        d as u8 + 1,
                        0,
                        &params,
                        32,
                        &mut ctx.rng(&format!("node-failures/refresh/{c}/{d}")),
                    )
                })
                .collect::<qstate::Result<_>>()
                .map_err(e2s)?;
            let mut verdict = "ok".to_string();
            for &r in &live {
                let rx: Vec<&ZeroShare> = dealings.iter().filter_map(|d| d.share_for(r as u8 + 1)).collect();
                if let Err(e) = proactive::validate_refresh(&committee.shares()[r], &rx) {
                    verdict = match e {
                        Error::NotEnoughShares { .. } => "NotEnoughShares".into(),
                        other => format!("error: {other}"),
                    };
                    break;
                }
            }
            verdict
        };
        let refresh_expected = if live.is_empty() {
            "no live node"
        } else if live.len() >= tu {
            "ok"
        } else {
            "NotEnoughShares"
        };
        let row_ok = signing == signing_expected && recovery == recovery_expected && refresh == refresh_expected;
        ok &= row_ok;
        table.push(vec![
            (c as u64).into(),
            (live.len() as u64).into(),
            signing.into(),
            signing_expected.into(),
            recovery.into(),
            recovery_expected.into(),
            refresh.into(),
            refresh_expected.into(),
        ]);
    }
    // Recovery after the outage: every node is back, t members sign again.
    let back = f.sign(&f.keyset, &f.keys, f.tx(nonce, 0, far, 1), &f.first_t())?;
    let back_r = rejection_name(&f.ledger.apply(&back));
    ok &= back_r == "applied";
    let boundary = n - t + 1;
    ck.ev(format!(
        "{t}-of-{n}: with up to {} crashed nodes the live nodes signed, recovered the crashed node's seed (the derived public key matched the key set) and could run a refresh; from {boundary} crashed nodes on, each of the three failed as specified (rows in node_failures).",
        n - t
    ));
    ck.ev(format!("After the outage, with all nodes back, a {t}-signature transaction: {back_r}."));
    ck.table(table);

    // Simulator: an adversary that crashes nodes.
    let mut sim_t = RawTable::new(
        "crash_sim_runs",
        "Simulated adversary with the crash capability (and, in the last variant, also reading state).",
        &[
            "variant",
            "k",
            "run",
            "seed",
            "epochs_without_liveness",
            "refreshes_completed",
            "refreshes_skipped",
            "secret_recovered",
        ],
    );
    let mut variants: Vec<(String, u8, Capabilities)> = Vec::new();
    let crash = Capabilities { crash: true, ..Capabilities::NONE };
    if n > t {
        variants.push(("crash only".into(), n - t, crash));
    }
    variants.push(("crash only".into(), boundary, crash));
    if boundary < t {
        variants.push((
            "read only".into(),
            boundary,
            Capabilities::from_names(&["read-shares", "read-seed"]).map_err(e2s)?,
        ));
        variants.push((
            "crash + read".into(),
            boundary,
            Capabilities { crash: true, ..Capabilities::from_names(&["read-shares", "read-seed"]).map_err(e2s)? },
        ));
    }
    for (name, k, caps) in &variants {
        let base = SimConfig::new(n, t, *k, cfg.adversary.epochs)
            .with_strategy(Strategy::AdaptiveGreedy)
            .with_capabilities(*caps)
            .with_max_reconstructions(cfg.adversary.max_reconstructions);
        let reps: Vec<(u64, sim::SimReport)> = (0..cfg.adversary.runs)
            .into_par_iter()
            .map(|r| sim::run(&base.clone().with_seed(cfg.adversary.seed.wrapping_add(r))).map(|x| (r, x)))
            .collect::<qstate::Result<_>>()
            .map_err(e2s)?;
        for (r, x) in &reps {
            sim_t.push(vec![
                name.clone().into(),
                (*k).into(),
                (*r).into(),
                x.config.rng_seed.unwrap_or(0).into(),
                (x.epochs_without_liveness.len() as u64).into(),
                x.refreshes_completed.into(),
                x.refreshes_skipped.into(),
                x.secret_recovered.into(),
            ]);
        }
        let lost_mean = mean(reps.iter().map(|(_, x)| x.epochs_without_liveness.len() as f64));
        let skipped_mean = mean(reps.iter().map(|(_, x)| x.refreshes_skipped as f64));
        let rec = reps.iter().filter(|(_, x)| x.secret_recovered).count();
        ck.ev(format!(
            "Simulated {name}, k = {k} per epoch: mean {lost_mean:.1} of {} epochs without liveness, mean {skipped_mean:.1} refreshes skipped, custody secret recovered in {rec}/{} runs.",
            cfg.adversary.epochs,
            reps.len()
        ));
    }
    if boundary < t {
        ck.ev(format!(
            "Because n - t + 1 = {boundary} < t = {t}, crashing {boundary} nodes per epoch stalls every refresh, so the share epoch never ends: compare the crash + read and read-only rows (crash_sim_runs)."
        ));
    }
    ck.table(sim_t);
    ck.metric("max_crashed_with_liveness", n - t);
    ck.metric("liveness_boundary_crashed", boundary);
    ck.lim("Crashes are modeled as nodes being unavailable; no network partitions, Byzantine timing or message loss (latency settings are used by the networked node, gap G5).");
    ck.lim("Seed recovery reconstructs the seed transiently in this process (Layer B by design); it is compared through the derived public key only.");
    ck.lim("Recovering a node's custody share (as opposed to its seed) is done by re-dealing in the demo; HJKY share recovery is not implemented.");
    let status = if ok { Status::Boundary } else { Status::Fail };
    let summary = format!(
        "liveness boundary at {boundary} crashed nodes (n - t + 1): up to {} crashes tolerated for signing, seed recovery and refresh; everything resumed after the outage",
        n - t
    );
    Ok(ck.finish(status, summary))
}
