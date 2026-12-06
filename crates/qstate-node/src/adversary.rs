//! Simulated mobile adversary living in the coordinator.
//!
//! Every result here is a **simulated operational attack (classical simulation; no quantum
//! cryptanalysis performed)**: the adversary reads node memory (the simulated compromise) and
//! reports what that loot lets it do under the protocol's rules. Nothing here attacks ML-DSA or
//! SLH-DSA themselves.
//!
//! Two evidence modes:
//! * **lab proof** (lab mode): the adversary copies the secrets in-process (never over a wire or an
//!   API), actually reconstructs seeds from captured custody shares, derives keys and compares them
//!   with the real public keys, tries cross-epoch share mixes, and proves a signing capability by
//!   forging a transaction with the stolen keys and running it through `Ledger::validate`
//!   (never applied).
//! * **metadata inference** (distributed mode): nodes report only public metadata of what was read
//!   (key fingerprint and epoch, which shares at which custody epoch); capabilities are inferred
//!   from the protocol rules (`t` same-epoch shares reconstruct a seed; `t` current keys sign).
//!
//! Capability rules (DESIGN.md "Two layers"): the adversary can sign in key epoch `e` iff it holds
//! the current key of at least `t` members of the epoch-`e` key set, either read directly or
//! rebuilt from `t` custody shares of one custody epoch belonging to key epoch `e`. A signing
//! window opens when that first becomes true and closes at the next key-set rotation (nodes ratchet
//! with fresh entropy, so stolen keys do not follow). Custody refresh alone does not close it
//! (DESIGN.md Finding 1); it only stops cross-epoch share combinations.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use qstate::SignatureSuite;
use qstate::hash::to_hex;
use qstate::keys::{HybridSecretKey, MasterSeed};
use qstate::ratchet::NodeKeyState;
use qstate::shamir::{self, Share};
use rand::RngExt;
use rand::rngs::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::Serialize;

use crate::config::{AdversaryConfig, AdversaryStrategy, Capability};
use crate::events::EventKind;
use crate::node::MemoryCopy;
use crate::util;
use crate::wire::{CompromiseResp, MemoryInventory};

/// Label carried by every adversary result (EVAL_DESIGN.md honesty rule 1).
pub const SIMULATED_LABEL: &str =
    "simulated operational attack (classical simulation; no quantum cryptanalysis performed)";

/// Captures and loot kept (oldest dropped first).
const MAX_CAPTURES: usize = 10_000;
const MAX_LOOT: usize = 2_048;
/// Signing windows kept (oldest closed ones are dropped first).
const MAX_WINDOWS: usize = 1_000;
/// Entries per proof cache before it is cleared (results are recomputed on demand).
const MAX_CACHE: usize = 4_096;

/// Public record of one compromise.
#[derive(Clone, Debug, Serialize)]
pub struct CaptureRecord {
    /// Sequence number of the compromise.
    pub seq: u64,
    /// Unix time, ms.
    pub ts_ms: u64,
    /// Compromised node.
    pub node: u8,
    /// False if the node was crashed (nothing to read).
    pub alive: bool,
    /// What was read.
    pub capabilities: Vec<Capability>,
    /// Key epoch of the captured key.
    pub key_epoch: Option<u64>,
    /// Fingerprint of the captured key (public).
    pub key_fingerprint: Option<String>,
    /// Custody epoch of the captured shares.
    pub custody_epoch: Option<u64>,
    /// Owners whose shares were captured.
    pub share_owners: Vec<u8>,
    /// Memory inventory, with `memory-snapshot`.
    pub memory: Option<MemoryInventory>,
}

/// A seed the adversary can rebuild from `t` custody shares of one custody epoch.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct SeedExposure {
    /// Owner of the seed.
    pub owner: u8,
    /// Custody epoch of the shares.
    pub custody_epoch: u64,
    /// Key epoch the seed belongs to.
    pub key_epoch: u64,
    /// Holders whose shares were captured.
    pub holders: Vec<u8>,
    /// Lab proof: reconstruction + key derivation matched the owner's real public key
    /// (`None` in metadata-inference mode).
    pub proven: Option<bool>,
}

/// An attempt to combine custody shares from different refresh epochs (lab proof only).
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct CrossEpochAttempt {
    /// Owner of the targeted seed.
    pub owner: u8,
    /// Holders whose shares were mixed.
    pub holders: Vec<u8>,
    /// Custody epochs of those shares.
    pub custody_epochs: Vec<u64>,
    /// True if the interpolated value derived any real key of that owner (expected: false).
    pub matched_real_key: bool,
}

/// Lab proof of a signing capability.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct SigningProof {
    /// Node ids whose stolen keys signed the forged transaction.
    pub signers: Vec<u8>,
    /// Verdict of `Ledger::validate` on the forged transaction (never applied).
    pub ledger_validate_accepted: bool,
    /// Ledger's reason when rejected.
    pub detail: Option<String>,
}

/// What the adversary can do right now.
#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct AssessmentSummary {
    /// `lab-proof` or `metadata-inference`.
    pub evidence: String,
    /// Current key epoch.
    pub key_epoch: u64,
    /// Threshold.
    pub threshold: u8,
    /// Nodes whose CURRENT signing key the adversary read directly.
    pub keys_held_current: Vec<u8>,
    /// Nodes whose current key it can rebuild from custody shares.
    pub keys_via_custody: Vec<u8>,
    /// True iff it holds at least `t` current keys.
    pub can_sign: bool,
    /// Seeds rebuildable from same-epoch custody shares (any key epoch).
    pub seed_exposures: Vec<SeedExposure>,
    /// Cross-epoch combination attempts (lab proof).
    pub cross_epoch_attempts: Vec<CrossEpochAttempt>,
    /// Forged-transaction proof (lab proof, when `can_sign`).
    pub proof: Option<SigningProof>,
}

/// One signing window.
#[derive(Clone, Debug, Serialize)]
pub struct Window {
    /// Key epoch the window belongs to.
    pub key_epoch: u64,
    /// Unix ms when the adversary first held `t` current keys.
    pub opened_ts_ms: u64,
    /// Unix ms of the rotation that closed it (None while open).
    pub closed_ts_ms: Option<u64>,
    /// Length so far (open) or final length (closed), ms.
    pub duration_ms: f64,
    /// Custody refreshes that happened while it was open.
    pub refreshes_during: u64,
    /// Keys held when it opened.
    pub keys_held_at_open: Vec<u8>,
    #[serde(skip)]
    opened_at: Instant,
    #[serde(skip)]
    refreshes_at_open: u64,
}

/// What the coordinator knows that the assessment needs.
pub struct Context<'a> {
    /// Threshold.
    pub t: u8,
    /// Current key epoch.
    pub key_epoch: u64,
    /// Member fingerprints of every key set epoch seen.
    pub members_by_epoch: &'a BTreeMap<u64, Vec<[u8; 32]>>,
    /// Key epoch of every custody epoch.
    pub custody_to_key: &'a BTreeMap<u64, u64>,
    /// Suite of the node keys.
    pub suite: SignatureSuite,
    /// Lab mode (loot available).
    pub lab: bool,
}

struct Loot {
    node: u8,
    seed: Option<(MasterSeed, u64)>,
    custody_epoch: Option<u64>,
    shares: Vec<(u8, Share)>,
}

/// The adversary's state.
pub struct Adversary {
    captures: Vec<CaptureRecord>,
    loot: Vec<Loot>,
    windows: Vec<Window>,
    open: Option<usize>,
    seq: u64,
    rng: ChaCha20Rng,
    sliding_next: u8,
    proven_cache: BTreeMap<(u8, u64), bool>,
    cross_cache: BTreeMap<(u8, Vec<(u8, u64)>), bool>,
    last: Option<AssessmentSummary>,
}

impl Adversary {
    /// Fresh adversary whose automatic target choice is seeded by `seed`.
    pub fn new(seed: u64) -> Self {
        Adversary {
            captures: Vec::new(),
            loot: Vec::new(),
            windows: Vec::new(),
            open: None,
            seq: 0,
            rng: ChaCha20Rng::seed_from_u64(seed),
            sliding_next: 1,
            proven_cache: BTreeMap::new(),
            cross_cache: BTreeMap::new(),
            last: None,
        }
    }

    /// Number of compromises so far.
    pub fn compromises(&self) -> u64 {
        self.seq
    }

    /// Record a compromise: public metadata always, the in-process copy in lab mode.
    pub(crate) fn record(
        &mut self,
        meta: &CompromiseResp,
        caps: &[Capability],
        copy: Option<MemoryCopy>,
    ) -> CaptureRecord {
        self.seq += 1;
        let rec = CaptureRecord {
            seq: self.seq,
            ts_ms: util::now_ms(),
            node: meta.node,
            alive: meta.alive,
            capabilities: caps.to_vec(),
            key_epoch: meta.key_epoch,
            key_fingerprint: meta.key_fingerprint.clone(),
            custody_epoch: meta.custody_epoch,
            share_owners: meta.share_owners.clone(),
            memory: meta.memory.clone(),
        };
        if self.captures.len() == MAX_CAPTURES {
            self.captures.remove(0);
        }
        self.captures.push(rec.clone());
        if let Some(c) = copy {
            if self.loot.len() == MAX_LOOT {
                self.loot.remove(0);
            }
            self.loot.push(Loot {
                node: c.node,
                seed: c.seed.map(|(s, e, _)| (s, e)),
                custody_epoch: c.custody_epoch,
                shares: c.shares,
            });
        }
        rec
    }

    /// Evaluate what the captured material allows now.
    pub fn assess(&mut self, ctx: &Context<'_>) -> AssessmentSummary {
        let t = ctx.t as usize;
        let current_members = ctx.members_by_epoch.get(&ctx.key_epoch);
        // Direct key captures matching the current key set.
        let mut direct = BTreeSet::new();
        for c in &self.captures {
            if c.key_epoch != Some(ctx.key_epoch) {
                continue;
            }
            let (Some(fp), Some(members)) = (&c.key_fingerprint, current_members) else { continue };
            if members.get(c.node as usize - 1).map(|m| to_hex(m)) == Some(fp.clone()) {
                direct.insert(c.node);
            }
        }
        // Custody shares grouped by (owner, custody epoch) -> holders.
        let mut holders: BTreeMap<(u8, u64), BTreeSet<u8>> = BTreeMap::new();
        for c in &self.captures {
            if let Some(ce) = c.custody_epoch {
                for &o in &c.share_owners {
                    holders.entry((o, ce)).or_default().insert(c.node);
                }
            }
        }
        let mut exposures = Vec::new();
        let mut via_custody = BTreeSet::new();
        for (&(owner, ce), hs) in &holders {
            if hs.len() < t {
                continue;
            }
            let Some(&ke) = ctx.custody_to_key.get(&ce) else { continue };
            let proven = if ctx.lab { Some(self.prove_seed(ctx, owner, ce, ke)) } else { None };
            if ke == ctx.key_epoch && proven != Some(false) {
                via_custody.insert(owner);
            }
            exposures.push(SeedExposure {
                owner,
                custody_epoch: ce,
                key_epoch: ke,
                holders: hs.iter().copied().collect(),
                proven,
            });
        }
        let cross = if ctx.lab { self.cross_epoch(ctx, &holders) } else { Vec::new() };
        let held: BTreeSet<u8> = direct.union(&via_custody).copied().collect();
        let summary = AssessmentSummary {
            evidence: if ctx.lab { "lab-proof".into() } else { "metadata-inference".into() },
            key_epoch: ctx.key_epoch,
            threshold: ctx.t,
            keys_held_current: direct.into_iter().collect(),
            keys_via_custody: via_custody.into_iter().collect(),
            can_sign: held.len() >= t,
            seed_exposures: exposures,
            cross_epoch_attempts: cross,
            proof: None,
        };
        self.last = Some(summary.clone());
        summary
    }

    /// Attach a signing proof to the last assessment.
    pub fn set_proof(&mut self, proof: SigningProof) {
        if let Some(l) = self.last.as_mut() {
            l.proof = Some(proof);
        }
    }

    /// Reconstruct `owner`'s seed from the captured custody shares of epoch `ce` and check it
    /// derives the owner's real key of key epoch `ke`.
    fn prove_seed(&mut self, ctx: &Context<'_>, owner: u8, ce: u64, ke: u64) -> bool {
        if let Some(&v) = self.proven_cache.get(&(owner, ce)) {
            return v;
        }
        let mut by_holder: BTreeMap<u8, &Share> = BTreeMap::new();
        for l in &self.loot {
            if l.custody_epoch != Some(ce) {
                continue;
            }
            if let Some((_, s)) = l.shares.iter().find(|(o, _)| *o == owner) {
                by_holder.insert(l.node, s);
            }
        }
        let shares: Vec<&Share> = by_holder.values().copied().collect();
        let ok = (|| {
            let secret = shamir::reconstruct(&shares).ok()?;
            let seed = MasterSeed::from_slice(&secret).ok()?;
            let fp = HybridSecretKey::from_seed(&seed, ctx.suite).public_key().fingerprint();
            Some(ctx.members_by_epoch.get(&ke)?.get(owner as usize - 1)? == &fp)
        })()
        .unwrap_or(false);
        if self.proven_cache.len() >= MAX_CACHE {
            self.proven_cache.clear();
        }
        self.proven_cache.insert((owner, ce), ok);
        ok
    }

    /// For owners with captured shares from >= t distinct holders but no t of one epoch, mix one
    /// share per holder (latest epoch) and test the interpolated value against every real key of
    /// that owner.
    fn cross_epoch(
        &mut self,
        ctx: &Context<'_>,
        holders: &BTreeMap<(u8, u64), BTreeSet<u8>>,
    ) -> Vec<CrossEpochAttempt> {
        let t = ctx.t as usize;
        let mut owners: BTreeSet<u8> = BTreeSet::new();
        for &(o, _) in holders.keys() {
            owners.insert(o);
        }
        let mut out = Vec::new();
        for owner in owners {
            if holders.iter().any(|(&(o, _), hs)| o == owner && hs.len() >= t) {
                continue; // a same-epoch reconstruction exists; nothing to learn from mixing
            }
            // Latest captured share per holder.
            let mut latest: BTreeMap<u8, (u64, &Share)> = BTreeMap::new();
            for l in &self.loot {
                let Some(ce) = l.custody_epoch else { continue };
                if let Some((_, s)) = l.shares.iter().find(|(o, _)| *o == owner) {
                    let e = latest.entry(l.node).or_insert((ce, s));
                    if ce >= e.0 {
                        *e = (ce, s);
                    }
                }
            }
            if latest.len() < t {
                continue;
            }
            let picked: Vec<(u8, (u64, &Share))> = latest.into_iter().take(t).collect();
            let key: Vec<(u8, u64)> = picked.iter().map(|(h, (e, _))| (*h, *e)).collect();
            let matched = match self.cross_cache.get(&(owner, key.clone())) {
                Some(&m) => m,
                None => {
                    let shares: Vec<&Share> = picked.iter().map(|(_, (_, s))| *s).collect();
                    let m = (|| {
                        let raw = shamir::reconstruct_unchecked(&shares).ok()?;
                        let seed = MasterSeed::from_slice(&raw).ok()?;
                        let fp = HybridSecretKey::from_seed(&seed, ctx.suite).public_key().fingerprint();
                        Some(ctx.members_by_epoch.values().any(|m| m.get(owner as usize - 1) == Some(&fp)))
                    })()
                    .unwrap_or(false);
                    if self.cross_cache.len() >= MAX_CACHE {
                        self.cross_cache.clear();
                    }
                    self.cross_cache.insert((owner, key.clone()), m);
                    m
                }
            };
            out.push(CrossEpochAttempt {
                owner,
                holders: key.iter().map(|(h, _)| *h).collect(),
                custody_epochs: key.iter().map(|(_, e)| *e).collect(),
                matched_real_key: matched,
            });
        }
        out
    }

    /// Lab mode: signing keys for the forged-transaction proof, as (node id, key state), at most
    /// `t`, preferring directly read keys. Empty unless the last assessment says `can_sign`.
    pub fn signing_keys(&self, ctx: &Context<'_>) -> Vec<(u8, NodeKeyState)> {
        let Some(last) = &self.last else { return Vec::new() };
        if !last.can_sign || !ctx.lab {
            return Vec::new();
        }
        let mut out: Vec<(u8, NodeKeyState)> = Vec::new();
        for &node in &last.keys_held_current {
            if out.len() == ctx.t as usize {
                break;
            }
            let found = self.loot.iter().rev().find_map(|l| match &l.seed {
                Some((seed, e)) if l.node == node && *e == ctx.key_epoch => Some((seed, *e)),
                _ => None,
            });
            if let Some((seed, e)) = found
                && let Ok(copy) = MasterSeed::from_slice(seed.expose_secret())
            {
                out.push((node, NodeKeyState::new(copy, e, ctx.suite)));
            }
        }
        for exp in &last.seed_exposures {
            if out.len() == ctx.t as usize {
                break;
            }
            if exp.key_epoch != ctx.key_epoch || out.iter().any(|(n, _)| *n == exp.owner) {
                continue;
            }
            let shares: Vec<&Share> = self
                .loot
                .iter()
                .filter(|l| l.custody_epoch == Some(exp.custody_epoch))
                .filter_map(|l| l.shares.iter().find(|(o, _)| *o == exp.owner).map(|(_, s)| s))
                .collect();
            if let Ok(secret) = shamir::reconstruct(&shares)
                && let Ok(seed) = MasterSeed::from_slice(&secret)
            {
                out.push((exp.owner, NodeKeyState::new(seed, ctx.key_epoch, ctx.suite)));
            }
        }
        out
    }

    /// Open a window if the adversary can sign and none is open.
    pub fn update_window(
        &mut self,
        can_sign: bool,
        key_epoch: u64,
        refreshes: u64,
        keys: Vec<u8>,
    ) -> Option<EventKind> {
        if !can_sign || self.open.is_some() {
            return None;
        }
        if self.windows.len() >= MAX_WINDOWS {
            // No window is open here, so dropping the oldest closed one keeps `open` valid.
            self.windows.remove(0);
        }
        self.windows.push(Window {
            key_epoch,
            opened_ts_ms: util::now_ms(),
            closed_ts_ms: None,
            duration_ms: 0.0,
            refreshes_during: 0,
            keys_held_at_open: keys.clone(),
            opened_at: Instant::now(),
            refreshes_at_open: refreshes,
        });
        self.open = Some(self.windows.len() - 1);
        Some(EventKind::WindowOpened { label: SIMULATED_LABEL, key_epoch, keys_held: keys })
    }

    /// A rotation retired key epoch `old_epoch`: close its window.
    pub fn on_rotation(&mut self, old_epoch: u64, refreshes: u64) -> Option<EventKind> {
        let i = self.open?;
        let w = &mut self.windows[i];
        if w.key_epoch != old_epoch {
            return None;
        }
        w.closed_ts_ms = Some(util::now_ms());
        w.duration_ms = util::ms(w.opened_at.elapsed());
        w.refreshes_during = refreshes.saturating_sub(w.refreshes_at_open);
        self.open = None;
        Some(EventKind::WindowClosed {
            label: SIMULATED_LABEL,
            key_epoch: w.key_epoch,
            duration_ms: w.duration_ms,
            refreshes_during: w.refreshes_during,
        })
    }

    /// Oldest custody epoch and oldest key epoch any retained capture or loot refers to (the
    /// coordinator keeps its epoch maps from there on; older entries can never be used again).
    pub fn oldest_epochs(&self) -> (Option<u64>, Option<u64>) {
        let custody = self
            .captures
            .iter()
            .filter_map(|c| c.custody_epoch)
            .chain(self.loot.iter().filter_map(|l| l.custody_epoch))
            .min();
        let key = self
            .captures
            .iter()
            .filter_map(|c| c.key_epoch)
            .chain(self.loot.iter().filter_map(|l| l.seed.as_ref().map(|(_, e)| *e)))
            .min();
        (custody, key)
    }

    /// Windows with open ones measured up to now.
    pub fn windows(&self, refreshes: u64) -> Vec<Window> {
        let mut out = self.windows.clone();
        if let Some(i) = self.open {
            out[i].duration_ms = util::ms(out[i].opened_at.elapsed());
            out[i].refreshes_during = refreshes.saturating_sub(out[i].refreshes_at_open);
        }
        out
    }

    /// The most recent captures (newest last).
    pub fn captures(&self, limit: usize) -> Vec<CaptureRecord> {
        self.captures.iter().skip(self.captures.len().saturating_sub(limit)).cloned().collect()
    }

    /// The last assessment.
    pub fn last(&self) -> Option<&AssessmentSummary> {
        self.last.as_ref()
    }

    /// Choose automatic targets among `alive` node ids.
    pub fn pick_targets(&mut self, cfg: &AdversaryConfig, alive: &[u8], n: u8) -> Vec<u8> {
        let k = cfg.nodes_per_compromise as usize;
        match cfg.strategy {
            AdversaryStrategy::Fixed => cfg.fixed_nodes.iter().copied().filter(|id| alive.contains(id)).collect(),
            AdversaryStrategy::Random => {
                let mut pool = alive.to_vec();
                let mut out = Vec::new();
                while out.len() < k && !pool.is_empty() {
                    let i = self.rng.random_range(0..pool.len());
                    out.push(pool.swap_remove(i));
                }
                out.sort_unstable();
                out
            }
            AdversaryStrategy::SlidingWindow => {
                let mut out = Vec::new();
                let mut tries = 0;
                while out.len() < k && tries < n as usize {
                    let id = self.sliding_next;
                    self.sliding_next = if id >= n { 1 } else { id + 1 };
                    tries += 1;
                    if alive.contains(&id) {
                        out.push(id);
                    }
                }
                out
            }
        }
    }
}

/// Public view served at `GET /api/v1/adversary`.
#[derive(Clone, Debug, Serialize)]
pub struct AdversaryView {
    /// Honesty label.
    pub label: &'static str,
    /// What the evidence is.
    pub evidence: &'static str,
    /// Compromises so far.
    pub compromises: u64,
    /// Latest assessment.
    pub assessment: Option<AssessmentSummary>,
    /// Signing windows (open ones measured to now).
    pub windows: Vec<Window>,
    /// Most recent captures.
    pub captures: Vec<CaptureRecord>,
    /// The capability model in one paragraph.
    pub model: &'static str,
}

/// One-paragraph statement of the model (served with every adversary view).
pub const MODEL: &str = "The adversary reads node memory when told to (or on the configured schedule). It can \
sign in key epoch e iff it holds the current key of at least t members of the epoch-e key set, read directly \
or rebuilt from t custody shares of one custody epoch that belongs to key epoch e. A window opens when that \
first holds and closes at the next key-set rotation (keys are ratcheted with fresh entropy). Custody refresh \
does not close a signing window; it makes shares of different refresh epochs useless together.";
