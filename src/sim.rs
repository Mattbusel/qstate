//! Mobile-adversary simulator: how long can an attacker who keeps breaking into nodes actually use
//! what it steals?
//!
//! # What is simulated (real objects, not counters)
//!
//! * **Layer B, custody.** One real 32-byte [`MasterSeed`] is Shamir-shared `t`-of-`n` with
//!   [`Committee::deal`] and proactively refreshed with the real HJKY round
//!   ([`Committee::refresh_round_with`]) every `refresh_period` epochs.
//! * **Layer A, signing.** Every node owns an evolving key state. With [`KeyModel::FullHybrid`] it
//!   is a real [`NodeKeyState`] (ML-DSA-87 + SLH-DSA keys re-derived at every evolution). With
//!   [`KeyModel::SeedOnly`] the node keeps only its [`MasterSeed`] and evolves it with the identical
//!   ratchet function (`ratchet::ratchet_seed`, which `NodeKeyState` itself calls), skipping key
//!   generation. The hybrid key is a deterministic function of the seed, so both models give the
//!   same results; a test checks this.
//! * **The adversary** corrupts up to `k` nodes per epoch according to a [`Strategy`] and copies
//!   what each corrupted node holds at that moment: its current Shamir share (plus, when erasure is
//!   modeled as failing, the stale shares the node did not erase) and its current seed.
//!
//! The policy layer is modeled abstractly so this module does not depend on `policy`: the adversary
//! "can sign in epoch `e`" iff it holds the *current* key of at least `t` nodes.
//!
//! # Timeline of one epoch `e`
//!
//! 1. The adversary picks its targets for epoch `e` and copies their state.
//! 2. Signing capability is evaluated. A captured key counts only if the adversary can turn it into
//!    the node's current key: it was captured in the current key epoch, or the adversary runs the
//!    ratchet forward itself, guessing empty fresh entropy. That guess is right for
//!    [`RatchetMode::Deterministic`] and wrong for [`RatchetMode::FreshEntropy`] (the node mixed in
//!    entropy the adversary never saw). The guess is checked against the node's real state: the seed
//!    in `SeedOnly`, the hybrid public-key fingerprint in `FullHybrid` (which is exactly what a real
//!    attacker can check, public keys being public).
//! 3. If `(e + 1)` is a multiple of `refresh_period`, shares are refreshed and key states evolve
//!    (unless [`RatchetMode::Off`]). The adversary is not resident during this step.
//!
//! A node the adversary occupies *across* a refresh is modeled, as in Herzberg, Jarecki, Krawczyk
//! and Yung (CRYPTO 1995), by corrupting it in both adjacent epochs. Nothing is lost by this
//! convention: what a resident adversary would see during the refresh (the node's incoming
//! zero-share contributions, which sum to `share_{s+1}(i) - share_s(i)`) follows from the two shares
//! it then holds.
//!
//! After the last epoch the adversary attacks the custody secret with everything it captured: every
//! same-epoch `t`-subset through the checked [`shamir::reconstruct`], and cross-epoch mixes (`t`
//! shares with distinct indices from at least two share epochs) through
//! [`shamir::reconstruct_unchecked`], which ignores epoch tags. Every result is compared with the real
//! secret in constant time. A recovery is dated by the epoch in which the last share it needed was
//! captured.
//!
//! # What the results can and cannot show
//!
//! With honest dealers, every share epoch's polynomial has the secret as constant term and fresh,
//! uniformly random higher coefficients (each refresh adds a uniformly random zero-constant
//! polynomial). Given the secret, shares of different epochs are therefore independent, and the
//! adversary learns the secret iff some single share epoch contributed at least `t` distinct
//! captured indices; fewer than `t` points of each of several independent random polynomials say
//! nothing about their common constant term. The cross-epoch mixes are an empirical check of this
//! statement, not an attack that could work; [`SimReport::max_shares_one_share_epoch`] exposes the
//! quantity the statement is about, and a test checks `secret_recovered == (max >= t)` on random
//! configurations.
//!
//! Out of scope, stated so nobody reads more into the numbers:
//!
//! * The adversary is *passive*: it copies state but never deals malicious refresh polynomials. An
//!   active adversary can corrupt (not learn) the secret, because refresh dealings are not
//!   verifiable post-quantum (DESIGN.md research gap G2).
//! * Erasure is perfect unless `retained_stale_epochs > 0` (gap G3 is about why it may not be).
//!   One known imperfection needs no extra rule: `ml-dsa` leaves per-signature intermediates in
//!   memory that expose the ML-DSA half of keys a node has already erased (DESIGN.md G3). A corrupted
//!   node already yields its full current key here, and an earlier key epoch's ML-DSA half gives no
//!   signing capability (it is not the seed, so it cannot be ratcheted forward, and authorizations
//!   bind the key set epoch).
//! * Network timing, liveness and asynchrony are not modeled (gap G5).
//! * Signing capability in any key epoch also lets the adversary sign a key-set transition for that
//!   epoch. If a ledger accepted it, the takeover would be permanent, so a non-empty signing window
//!   is a lower bound on the damage, not an upper one.
//! * The custody secret itself is static: once recovered it stays recovered. Refresh only delays
//!   (or, with `k < t` per share epoch, prevents) the moment of recovery.
//! * The numbers are simulation outcomes for the configured model, not measurements of a deployed
//!   system and not a proof.
//!
//! # Randomness
//!
//! With `rng_seed: Some(s)` a run is fully reproducible. Every random choice (custody secret, node
//! seeds, refresh dealings, ratchet entropy, adversary choices) comes from its own ChaCha20 stream
//! keyed by `SHAKE256("sim-rng-stream", root, label, ids)` with `root = SHAKE256("sim-root-seed", s)`.
//! With `None` the root is 32 bytes from the OS CSPRNG. `ChaCha20Rng` is rand's *portable* generator,
//! so seeded results do not change across rand releases. This is research tooling and the generator
//! state is not zeroized; the library's production paths ([`Committee::refresh_round`],
//! [`NodeKeyState::evolve_with_os_entropy`], `hybrid::sign`) draw from the OS CSPRNG directly.

use core::fmt::Write as _;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use rand::rngs::{ChaCha20Rng, SysRng};
use rand_core::{Rng, SeedableRng, TryRng};
use rayon::prelude::*;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::hash::shake256_ds;
use crate::hybrid;
use crate::keys::{MasterSeed, SlhParams};
use crate::proactive::Committee;
use crate::ratchet::{NodeKeyState, ratchet_seed};
use crate::shamir::{self, Params, Share};
use crate::{Error, Result};

/// Default cap on reconstruction attempts per category (same-epoch subsets, cross-epoch mixes).
pub const DEFAULT_MAX_RECONSTRUCTIONS: u64 = 100_000;

/// Combinations evaluated per parallel batch.
const BATCH: usize = 4096;

/// Exhaustive cross-epoch enumeration is used when the mixes fit the budget and the enumeration
/// visits at most this many distinct-index subsets per unit of budget (each visit to a same-epoch
/// subset is an epoch comparison, not a reconstruction).
const DFS_LEAF_FACTOR: u128 = 256;

/// The cross-epoch sample gives up after this many random draws per distinct mix it wants.
pub const SAMPLE_ATTEMPTS_PER_MIX: u64 = 64;

/// Message the adversary signs to prove a claimed signing capability ([`KeyModel::FullHybrid`]).
const PROBE_TAG: &[u8] = b"qstate/v1/sim-forged-authorization";
/// FIPS 204/205 context string of the probe signature.
const PROBE_CTX: &[u8] = b"qstate-sim";

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

/// How the adversary chooses which nodes to corrupt in each epoch.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Strategy {
    /// `k` distinct nodes chosen uniformly at random every epoch.
    Random,
    /// The same nodes every epoch. An empty list means nodes `1..=k`; a non-empty list must hold
    /// exactly `k` distinct nodes (so tables labelled with `k` show what was actually corrupted).
    Fixed(Vec<u8>),
    /// A window of `k` cyclically consecutive nodes that advances `stride` positions per epoch.
    /// `stride == 1` keeps `k - 1` nodes across every boundary (a resident adversary); `stride == k`,
    /// also selected by `stride == 0`, sweeps disjoint blocks to cover all nodes as fast as possible.
    SlidingWindow {
        /// Positions the window advances per epoch (0 means `k`).
        stride: u8,
    },
    /// Targets nodes whose share of the current share epoch it does not have yet; among those, nodes
    /// never corrupted first, then the least recently corrupted; random tie-break.
    AdaptiveGreedy,
}

impl Strategy {
    /// Short human-readable label (for tables).
    pub fn label(&self) -> String {
        match self {
            Strategy::Random => "random".into(),
            Strategy::Fixed(set) if set.is_empty() => "fixed[1..k]".into(),
            Strategy::Fixed(set) => {
                let list: Vec<String> = set.iter().map(|i| i.to_string()).collect();
                format!("fixed[{}]", list.join(","))
            }
            Strategy::SlidingWindow { stride: 0 } => "sliding/k".into(),
            Strategy::SlidingWindow { stride } => format!("sliding/{stride}"),
            Strategy::AdaptiveGreedy => "greedy".into(),
        }
    }

    fn pick(&self, e: u64, n: u8, k: u8, rng: &mut ChaCha20Rng, view: &AdversaryView<'_>) -> Vec<u8> {
        let ku = k as usize;
        let mut out: Vec<u8> = match self {
            Strategy::Random => {
                let mut pool: Vec<u8> = (1..=n).collect();
                for j in 0..ku {
                    let r = j + below(rng, (pool.len() - j) as u64) as usize;
                    pool.swap(j, r);
                }
                pool.truncate(ku);
                pool
            }
            Strategy::Fixed(set) if set.is_empty() => (1..=k).collect(),
            Strategy::Fixed(set) => set.clone(),
            Strategy::SlidingWindow { stride } => {
                let n64 = n as u64;
                let s = if *stride == 0 { k as u64 } else { *stride as u64 };
                let start = ((e % n64) * (s % n64)) % n64;
                (0..k as u64).map(|j| ((start + j) % n64) as u8 + 1).collect()
            }
            Strategy::AdaptiveGreedy => {
                // (has current share, recency rank: 0 = never corrupted, else last epoch + 1, tie-break)
                let mut cand: Vec<(bool, u64, u64, u8)> = (1..=n)
                    .map(|i| {
                        let tie = rng.next_u64();
                        let last = view.last_corrupted[(i - 1) as usize].map_or(0, |x| x + 1);
                        (view.loot.has(i, view.share_epoch), last, tie, i)
                    })
                    .collect();
                cand.sort_unstable();
                cand.into_iter().take(ku).map(|c| c.3).collect()
            }
        };
        out.sort_unstable();
        out
    }
}

/// How node key states evolve at each refresh boundary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RatchetMode {
    /// Keys never change (static keys).
    Off,
    /// `evolve(&[])`: one-way (forward security) but no healing; a stolen seed can be followed
    /// forward forever.
    Deterministic,
    /// `evolve(32 fresh random bytes)`: post-compromise healing once the adversary leaves.
    #[default]
    FreshEntropy,
}

impl RatchetMode {
    /// Short label (for tables).
    pub fn label(self) -> &'static str {
        match self {
            RatchetMode::Off => "off",
            RatchetMode::Deterministic => "deterministic",
            RatchetMode::FreshEntropy => "fresh-entropy",
        }
    }
}

/// How much of the Layer A key machinery the simulator instantiates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum KeyModel {
    /// Seeds only, evolved with the real ratchet function; capability is checked by comparing seeds
    /// (constant time). Fast; use it for sweeps.
    #[default]
    SeedOnly,
    /// Real [`NodeKeyState`]s (ML-DSA-87 + SLH-DSA key generation at every evolution); capability is
    /// checked by comparing the adversary's derived public-key fingerprint with the node's. Costs a
    /// hybrid key generation per node per evolution.
    FullHybrid {
        /// SLH-DSA parameter set for the node keys.
        params: SlhParams,
        /// At the first epoch with signing capability, actually sign a probe message with `t` stolen
        /// keys and verify each signature under the node's real public key.
        prove_with_signatures: bool,
    },
}

/// One simulation run's parameters.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SimConfig {
    /// Number of nodes (`1..=255`).
    pub n: u8,
    /// Threshold for both the custody sharing and the signing policy (`1..=n`).
    pub t: u8,
    /// Nodes the adversary corrupts per epoch (`0..=n`).
    pub k: u8,
    /// Epochs to simulate (at least 1).
    pub epochs: u64,
    /// Refresh shares and evolve keys after every `refresh_period` epochs; 0 = never (static).
    pub refresh_period: u64,
    /// Key evolution mode at each refresh boundary.
    pub ratchet: RatchetMode,
    /// Adversary strategy.
    pub strategy: Strategy,
    /// Seed-only or full hybrid key states.
    pub key_model: KeyModel,
    /// Erasure-failure model: each node keeps copies of its shares from this many previous share
    /// epochs, and the adversary gets them when it corrupts the node. 0 = perfect erasure.
    pub retained_stale_epochs: u64,
    /// Cap on reconstruction attempts per category. At least one subset of every same-epoch group
    /// with `t` or more shares is always tried, so the recovery verdict never depends on this cap.
    pub max_reconstructions: u64,
    /// `Some(seed)`: reproducible run; `None`: rooted in the OS CSPRNG.
    pub rng_seed: Option<u64>,
}

impl SimConfig {
    /// `n` nodes, threshold `t`, `k` corruptions per epoch, `epochs` epochs; refresh and
    /// fresh-entropy evolution every epoch, random adversary, seed-only keys, perfect erasure,
    /// default reconstruction cap, OS randomness.
    pub fn new(n: u8, t: u8, k: u8, epochs: u64) -> Self {
        SimConfig {
            n,
            t,
            k,
            epochs,
            refresh_period: 1,
            ratchet: RatchetMode::FreshEntropy,
            strategy: Strategy::Random,
            key_model: KeyModel::SeedOnly,
            retained_stale_epochs: 0,
            max_reconstructions: DEFAULT_MAX_RECONSTRUCTIONS,
            rng_seed: None,
        }
    }

    /// Set the strategy.
    pub fn with_strategy(mut self, strategy: Strategy) -> Self {
        self.strategy = strategy;
        self
    }

    /// Set the refresh period (0 = never).
    pub fn with_refresh_period(mut self, period: u64) -> Self {
        self.refresh_period = period;
        self
    }

    /// Set the ratchet mode.
    pub fn with_ratchet(mut self, ratchet: RatchetMode) -> Self {
        self.ratchet = ratchet;
        self
    }

    /// Set the key model.
    pub fn with_key_model(mut self, model: KeyModel) -> Self {
        self.key_model = model;
        self
    }

    /// Set the erasure-failure depth.
    pub fn with_retained_stale_epochs(mut self, epochs: u64) -> Self {
        self.retained_stale_epochs = epochs;
        self
    }

    /// Set the reconstruction cap.
    pub fn with_max_reconstructions(mut self, cap: u64) -> Self {
        self.max_reconstructions = cap;
        self
    }

    /// Make the run reproducible from `seed`.
    pub fn with_seed(mut self, seed: u64) -> Self {
        self.rng_seed = Some(seed);
        self
    }

    /// The conventional comparison point: the same nodes, adversary and randomness, but no share
    /// refresh and static keys.
    pub fn static_baseline(&self) -> Self {
        SimConfig { refresh_period: 0, ratchet: RatchetMode::Off, ..self.clone() }
    }

    /// True if no state ever evolves (no refresh).
    pub fn is_static(&self) -> bool {
        self.refresh_period == 0
    }

    /// True if shares refresh (and keys evolve) at the end of epoch `e`.
    pub fn evolves_after(&self, e: u64) -> bool {
        self.refresh_period > 0 && (e + 1).is_multiple_of(self.refresh_period)
    }

    /// Check the parameters.
    pub fn validate(&self) -> Result<()> {
        Params::new(self.t, self.n)?;
        if self.k > self.n {
            return Err(Error::Simulation(format!("k = {} exceeds n = {}", self.k, self.n)));
        }
        if self.epochs == 0 {
            return Err(Error::Simulation("epochs must be at least 1".into()));
        }
        if let Strategy::Fixed(set) = &self.strategy {
            if !set.is_empty() && set.len() != self.k as usize {
                return Err(Error::Simulation(format!(
                    "fixed set has {} nodes but k = {} (a non-empty fixed set must have exactly k nodes)",
                    set.len(),
                    self.k
                )));
            }
            let mut seen = [false; 256];
            for &i in set {
                if i == 0 || i > self.n {
                    return Err(Error::Simulation(format!("fixed node {i} outside 1..={}", self.n)));
                }
                if core::mem::replace(&mut seen[i as usize], true) {
                    return Err(Error::Simulation(format!("fixed node {i} listed twice")));
                }
            }
        }
        Ok(())
    }

    /// Compact one-line description (for tables and logs).
    pub fn label(&self) -> String {
        format!(
            "n={} t={} k={} p={} {} {} E={}",
            self.n,
            self.t,
            self.k,
            self.refresh_period,
            self.strategy.label(),
            self.ratchet.label(),
            self.epochs
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------------------------

/// A set of epochs summarized as a count and its longest run of consecutive epochs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Window {
    /// Number of epochs.
    pub epochs: u64,
    /// Longest run of consecutive epochs.
    pub longest_run: u64,
}

impl Window {
    /// Summarize a strictly increasing list of epochs.
    pub fn from_epochs(epochs: &[u64]) -> Self {
        let mut longest = 0u64;
        let mut run = 0u64;
        let mut prev: Option<u64> = None;
        for &e in epochs {
            run = if prev.is_some_and(|p| p + 1 == e) { run + 1 } else { 1 };
            longest = longest.max(run);
            prev = Some(e);
        }
        Window { epochs: epochs.len() as u64, longest_run: longest }
    }
}

/// How the custody secret was first recovered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecoveryRoute {
    /// `t` shares of one share epoch.
    SameEpoch {
        /// The share epoch.
        share_epoch: u64,
    },
    /// A cross-epoch mix (never expected with honest dealers; reported if it ever happens).
    CrossEpochMix,
}

/// What the post-run reconstruction phase tried.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReconstructionStats {
    /// Same-epoch `t`-subsets available (saturating).
    pub same_epoch_total: u128,
    /// Same-epoch subsets tried.
    pub same_epoch_tried: u64,
    /// Same-epoch subsets that produced the real secret.
    pub same_epoch_hits: u64,
    /// Every available same-epoch subset was tried.
    pub same_epoch_exhaustive: bool,
    /// Cross-epoch mixes available: `t` captured shares with distinct indices from at least two
    /// share epochs (saturating).
    pub cross_epoch_total: u128,
    /// Distinct cross-epoch mixes tried (never more than `cross_epoch_total`).
    pub cross_epoch_tried: u64,
    /// Cross-epoch mixes that produced the real secret.
    pub cross_epoch_hits: u64,
    /// Every available mix was tried. Otherwise a random sample of distinct mixes was tried, aiming
    /// for `min(max_reconstructions, cross_epoch_total)` of them.
    pub cross_epoch_exhaustive: bool,
    /// The random sample stopped at its attempt cap (`SAMPLE_ATTEMPTS_PER_MIX` draws per wanted mix)
    /// before reaching its target, so `cross_epoch_tried` is below the target.
    pub cross_epoch_sample_aborted: bool,
}

/// Result of actually signing with stolen keys ([`KeyModel::FullHybrid`] with
/// `prove_with_signatures`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignatureProof {
    /// Epoch of the attempt (the first epoch with signing capability).
    pub epoch: u64,
    /// Stolen keys used.
    pub attempted: u8,
    /// Signatures that verified under the victim nodes' real current public keys.
    pub verified: u8,
}

/// Outcome of one run. Contains no secret material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimReport {
    /// The configuration that produced this report.
    pub config: SimConfig,
    /// The adversary reconstructed the real custody secret.
    pub secret_recovered: bool,
    /// Earliest epoch by which the adversary held a set of shares reconstructing the secret.
    pub recovered_at_epoch: Option<u64>,
    /// How that earliest recovery was achieved.
    pub recovery_route: Option<RecoveryRoute>,
    /// Epochs in which the adversary held at least `t` current node keys.
    pub epochs_with_signing_capability: Vec<u64>,
    /// [`Self::epochs_with_signing_capability`] summarized: the usable compromise window.
    pub usable_compromise_window: Window,
    /// First epoch with signing capability.
    pub first_signing_epoch: Option<u64>,
    /// Current-epoch node keys held by the adversary, per epoch.
    pub keys_held_per_epoch: Vec<u8>,
    /// Distinct shares of the current share epoch held by the adversary, per epoch.
    pub current_shares_held_per_epoch: Vec<u8>,
    /// Largest number of distinct captured shares belonging to any single share epoch. With
    /// honest dealers the secret is recoverable iff this is at least `t`.
    pub max_shares_one_share_epoch: u8,
    /// Nodes corrupted at least once.
    pub distinct_nodes_corrupted: u8,
    /// Distinct (index, share epoch) shares captured.
    pub shares_captured: u64,
    /// Nodes corrupted in each epoch (sorted).
    pub schedule: Vec<Vec<u8>>,
    /// Reconstruction attempts.
    pub reconstruction: ReconstructionStats,
    /// Signing proof, if requested and capability occurred.
    pub signature_proof: Option<SignatureProof>,
    /// Share epoch at the end of the run.
    pub final_share_epoch: u64,
    /// Key epoch at the end of the run.
    pub final_key_epoch: u64,
}

/// An evolving run and its static baseline under the same randomness root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comparison {
    /// The configured (evolving) system.
    pub evolving: SimReport,
    /// [`SimConfig::static_baseline`] of the same configuration.
    pub baseline: SimReport,
}

// ---------------------------------------------------------------------------------------------
// Randomness
// ---------------------------------------------------------------------------------------------

/// Root of all randomness in one run; every consumer gets an independent ChaCha20 stream.
struct RunRng {
    root: Zeroizing<[u8; 32]>,
}

impl RunRng {
    fn new(seed: Option<u64>) -> Result<Self> {
        let mut root = Zeroizing::new([0u8; 32]);
        match seed {
            Some(s) => shake256_ds("sim-root-seed", &[&s.to_le_bytes()], root.as_mut_slice()),
            None => SysRng.try_fill_bytes(root.as_mut_slice()).map_err(|_| Error::Rng)?,
        }
        Ok(RunRng { root })
    }

    fn stream(&self, label: &str, a: u64, b: u64) -> ChaCha20Rng {
        let mut key = Zeroizing::new([0u8; 32]);
        shake256_ds(
            "sim-rng-stream",
            &[self.root.as_slice(), label.as_bytes(), &a.to_le_bytes(), &b.to_le_bytes()],
            key.as_mut_slice(),
        );
        ChaCha20Rng::from_seed(*key)
    }
}

/// Uniform integer in `0..bound` (`bound > 0`) by rejection sampling: portable and unbiased.
fn below(rng: &mut ChaCha20Rng, bound: u64) -> u64 {
    debug_assert!(bound > 0);
    // Reject the lowest 2^64 mod bound values so the rest split evenly into `bound` classes.
    let reject = bound.wrapping_neg() % bound;
    loop {
        let x = rng.next_u64();
        if x >= reject {
            return x % bound;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Nodes and adversary
// ---------------------------------------------------------------------------------------------

/// One node's Layer A state.
enum NodeState {
    Seed { epoch: u64, seed: MasterSeed },
    Full(NodeKeyState),
}

impl NodeState {
    fn new(seed: MasterSeed, model: KeyModel) -> Self {
        match model {
            KeyModel::SeedOnly => NodeState::Seed { epoch: 0, seed },
            KeyModel::FullHybrid { params, .. } => NodeState::Full(NodeKeyState::new(seed, 0, params)),
        }
    }

    fn epoch(&self) -> u64 {
        match self {
            NodeState::Seed { epoch, .. } => *epoch,
            NodeState::Full(s) => s.epoch(),
        }
    }

    fn seed(&self) -> &MasterSeed {
        match self {
            NodeState::Seed { seed, .. } => seed,
            NodeState::Full(s) => s.seed(),
        }
    }

    /// Evolve; the old seed (and key) is dropped and zeroized.
    fn evolve(self, fresh: &[u8]) -> Result<Self> {
        match self {
            NodeState::Seed { epoch, seed } => {
                let next_epoch = epoch.checked_add(1).ok_or(Error::EpochOverflow)?;
                let next = ratchet_seed(&seed, fresh, epoch);
                Ok(NodeState::Seed { epoch: next_epoch, seed: next })
            }
            NodeState::Full(s) => Ok(NodeState::Full(s.evolve(fresh)?.0)),
        }
    }
}

/// The adversary's best key material for one node.
struct Holding {
    /// Key epoch `seed` is (believed to be) valid for.
    at: u64,
    /// Captured seed, possibly ratcheted forward by the adversary with empty entropy.
    seed: MasterSeed,
    /// Comparison with the node's real state at `at` (`None` until checked). `Some(false)` is
    /// permanent: a wrong seed never ratchets into the right one.
    matches: Option<bool>,
    /// `FullHybrid`: the adversary's own key state built from `seed`.
    state: Option<NodeKeyState>,
}

/// A captured share and the epoch in which the adversary got it.
struct LootItem {
    share: Share,
    captured_at: u64,
}

/// Every distinct (index, share epoch) share the adversary captured, earliest capture kept.
#[derive(Default)]
struct Loot {
    items: Vec<LootItem>,
    seen: HashSet<(u8, u64)>,
    per_epoch: HashMap<u64, u8>,
}

impl Loot {
    fn add(&mut self, share: Share, at: u64) {
        if self.seen.insert((share.index(), share.epoch())) {
            *self.per_epoch.entry(share.epoch()).or_default() += 1;
            self.items.push(LootItem { share, captured_at: at });
        }
    }

    fn has(&self, index: u8, epoch: u64) -> bool {
        self.seen.contains(&(index, epoch))
    }

    fn count(&self, epoch: u64) -> u8 {
        self.per_epoch.get(&epoch).copied().unwrap_or(0)
    }

    fn max_per_epoch(&self) -> u8 {
        self.per_epoch.values().copied().max().unwrap_or(0)
    }
}

/// What a strategy may look at.
struct AdversaryView<'a> {
    loot: &'a Loot,
    share_epoch: u64,
    last_corrupted: &'a [Option<u64>],
}

struct Adversary {
    loot: Loot,
    holdings: Vec<Option<Holding>>,
    last_corrupted: Vec<Option<u64>>,
}

impl Adversary {
    fn new(n: usize) -> Self {
        Adversary {
            loot: Loot::default(),
            holdings: (0..n).map(|_| None).collect(),
            last_corrupted: vec![None; n],
        }
    }

    /// Copy everything node `idx` holds in epoch `e`.
    fn capture(
        &mut self,
        idx: u8,
        e: u64,
        committee: &Committee,
        node: &NodeState,
        stale: &VecDeque<Share>,
    ) -> Result<()> {
        let i = (idx - 1) as usize;
        let share = committee.share(idx).ok_or(Error::UnknownShareIndex(idx))?;
        self.loot.add(share.clone(), e);
        for s in stale {
            self.loot.add(s.clone(), e);
        }
        let already_current =
            self.holdings[i].as_ref().is_some_and(|h| h.at == node.epoch() && h.matches == Some(true));
        if !already_current {
            self.holdings[i] = Some(Holding {
                at: node.epoch(),
                seed: MasterSeed::from_slice(node.seed().expose_secret())?,
                matches: None,
                state: None,
            });
        }
        self.last_corrupted[i] = Some(e);
        Ok(())
    }

    /// Does the adversary hold (or can it derive) node `i`'s key for `key_epoch`?
    fn holds_current_key(&mut self, i: usize, node: &NodeState, model: KeyModel) -> Result<bool> {
        let key_epoch = node.epoch();
        let Some(h) = self.holdings[i].as_mut() else { return Ok(false) };
        if h.matches == Some(false) {
            return Ok(false);
        }
        if h.at < key_epoch {
            // Follow the ratchet forward, guessing that no fresh entropy was mixed in.
            let mut s = ratchet_seed(&h.seed, &[], h.at);
            for e in h.at + 1..key_epoch {
                s = ratchet_seed(&s, &[], e);
            }
            h.seed = s;
            h.at = key_epoch;
            h.matches = None;
            h.state = None;
        }
        if h.matches.is_none() {
            let m = match (model, node) {
                (KeyModel::SeedOnly, _) => bool::from(h.seed.ct_eq(node.seed())),
                (KeyModel::FullHybrid { params, .. }, NodeState::Full(real)) => {
                    let mine = NodeKeyState::new(MasterSeed::from_slice(h.seed.expose_secret())?, key_epoch, params);
                    let m = mine.fingerprint() == real.fingerprint();
                    h.state = Some(mine);
                    m
                }
                (KeyModel::FullHybrid { .. }, NodeState::Seed { .. }) => {
                    return Err(Error::Simulation("node state does not match the key model".into()));
                }
            };
            h.matches = Some(m);
        }
        Ok(h.matches == Some(true))
    }
}

/// Sign a probe message with each stolen key in `held` and verify under the victim's real key.
fn prove_capability(adv: &Adversary, nodes: &[NodeState], held: &[usize], e: u64) -> Result<SignatureProof> {
    let mut msg = PROBE_TAG.to_vec();
    msg.extend_from_slice(&e.to_le_bytes());
    let results: Vec<bool> = held
        .par_iter()
        .map(|&i| -> Result<bool> {
            let mine = adv.holdings[i]
                .as_ref()
                .and_then(|h| h.state.as_ref())
                .ok_or_else(|| Error::Simulation("no derived key state to prove with".into()))?;
            let NodeState::Full(real) = &nodes[i] else {
                return Err(Error::Simulation("signature proof needs FullHybrid nodes".into()));
            };
            let sig = mine.sign(&msg, PROBE_CTX)?;
            Ok(hybrid::verify(real.public_key(), &msg, PROBE_CTX, &sig))
        })
        .collect::<Result<_>>()?;
    Ok(SignatureProof {
        epoch: e,
        attempted: held.len() as u8,
        verified: results.iter().filter(|&&ok| ok).count() as u8,
    })
}

// ---------------------------------------------------------------------------------------------
// Running
// ---------------------------------------------------------------------------------------------

/// Run one simulation.
pub fn run(cfg: &SimConfig) -> Result<SimReport> {
    cfg.validate()?;
    run_rooted(cfg, &RunRng::new(cfg.rng_seed)?)
}

/// Run `cfg` and its [`SimConfig::static_baseline`] from the same randomness root, so a
/// [`Strategy::Random`] adversary corrupts exactly the same nodes in both.
pub fn run_with_baseline(cfg: &SimConfig) -> Result<Comparison> {
    cfg.validate()?;
    let rr = RunRng::new(cfg.rng_seed)?;
    let base = cfg.static_baseline();
    let (evolving, baseline) = rayon::join(|| run_rooted(cfg, &rr), || run_rooted(&base, &rr));
    Ok(Comparison { evolving: evolving?, baseline: baseline? })
}

fn run_rooted(cfg: &SimConfig, rr: &RunRng) -> Result<SimReport> {
    let n = cfg.n as usize;
    let t = cfg.t as usize;
    let params = Params::new(cfg.t, cfg.n)?;

    let secret = MasterSeed::from_rng(&mut rr.stream("custody-secret", 0, 0))?;
    let mut committee = Committee::deal(secret.expose_secret(), params, &mut rr.stream("deal", 0, 0))?;
    let mut nodes: Vec<NodeState> = (1..=cfg.n)
        .into_par_iter()
        .map(|i| {
            let seed = MasterSeed::from_rng(&mut rr.stream("node-seed", i as u64, 0))?;
            Ok(NodeState::new(seed, cfg.key_model))
        })
        .collect::<Result<_>>()?;
    let mut adv_rng = rr.stream("adversary", 0, 0);
    let mut adv = Adversary::new(n);
    // Copies of old shares a node failed to erase (erasure-failure model only).
    let mut stale: Vec<VecDeque<Share>> = (0..n).map(|_| VecDeque::new()).collect();
    let prove = matches!(cfg.key_model, KeyModel::FullHybrid { prove_with_signatures: true, .. });

    let cap = cfg.epochs.min(1 << 20) as usize;
    let mut schedule = Vec::with_capacity(cap);
    let mut keys_held = Vec::with_capacity(cap);
    let mut shares_held = Vec::with_capacity(cap);
    let mut capability = Vec::new();
    let mut proof = None;

    for e in 0..cfg.epochs {
        let share_epoch = committee.epoch();
        let view = AdversaryView { loot: &adv.loot, share_epoch, last_corrupted: &adv.last_corrupted };
        let targets = cfg.strategy.pick(e, cfg.n, cfg.k, &mut adv_rng, &view);
        for &idx in &targets {
            let i = (idx - 1) as usize;
            adv.capture(idx, e, &committee, &nodes[i], &stale[i])?;
        }

        let mut held = Vec::new();
        for (i, node) in nodes.iter().enumerate() {
            if adv.holds_current_key(i, node, cfg.key_model)? {
                held.push(i);
            }
        }
        keys_held.push(held.len() as u8);
        shares_held.push(adv.loot.count(share_epoch));
        if held.len() >= t {
            capability.push(e);
            if prove && proof.is_none() {
                proof = Some(prove_capability(&adv, &nodes, &held[..t], e)?);
            }
        }
        schedule.push(targets);

        if cfg.evolves_after(e) && e + 1 < cfg.epochs {
            if cfg.retained_stale_epochs > 0 {
                for (q, s) in stale.iter_mut().zip(committee.shares()) {
                    q.push_back(s.clone());
                    while q.len() as u64 > cfg.retained_stale_epochs {
                        q.pop_front();
                    }
                }
            }
            committee.refresh_round_with(|dealer, ep| rr.stream("refresh", dealer as u64, ep))?;
            if cfg.ratchet != RatchetMode::Off {
                let key_epoch = nodes[0].epoch();
                let fresh_mode = cfg.ratchet == RatchetMode::FreshEntropy;
                nodes = core::mem::take(&mut nodes)
                    .into_par_iter()
                    .enumerate()
                    .map(|(j, node)| {
                        let mut fresh = Zeroizing::new([0u8; 32]);
                        let input: &[u8] = if fresh_mode {
                            rr.stream("ratchet-fresh", j as u64 + 1, key_epoch).fill_bytes(fresh.as_mut_slice());
                            fresh.as_slice()
                        } else {
                            &[]
                        };
                        node.evolve(input)
                    })
                    .collect::<Result<_>>()?;
            }
        }
    }

    let outcome = attack(&adv.loot, secret.expose_secret(), t, cfg.max_reconstructions, &mut adv_rng)?;
    let first_signing_epoch = capability.first().copied();
    Ok(SimReport {
        config: cfg.clone(),
        secret_recovered: outcome.earliest.is_some(),
        recovered_at_epoch: outcome.earliest.map(|(e, _)| e),
        recovery_route: outcome.earliest.map(|(_, r)| r),
        usable_compromise_window: Window::from_epochs(&capability),
        epochs_with_signing_capability: capability,
        first_signing_epoch,
        keys_held_per_epoch: keys_held,
        current_shares_held_per_epoch: shares_held,
        max_shares_one_share_epoch: adv.loot.max_per_epoch(),
        distinct_nodes_corrupted: adv.last_corrupted.iter().filter(|c| c.is_some()).count() as u8,
        shares_captured: adv.loot.items.len() as u64,
        schedule,
        reconstruction: outcome.stats,
        signature_proof: proof,
        final_share_epoch: committee.epoch(),
        final_key_epoch: nodes[0].epoch(),
    })
}

// ---------------------------------------------------------------------------------------------
// Post-run reconstruction attack
// ---------------------------------------------------------------------------------------------

struct AttackOutcome {
    stats: ReconstructionStats,
    /// Earliest availability epoch of a successful reconstruction, and its route.
    earliest: Option<(u64, RecoveryRoute)>,
}

/// Collects combinations (as loot item ids) and evaluates them in parallel batches.
struct Sink<'a> {
    items: &'a [LootItem],
    secret: &'a [u8],
    t: usize,
    checked: bool,
    flat: Vec<u32>,
    tried: u64,
    hits: u64,
    earliest: Option<u64>,
    err: Option<Error>,
}

impl<'a> Sink<'a> {
    fn new(items: &'a [LootItem], secret: &'a [u8], t: usize, checked: bool) -> Self {
        Sink {
            items,
            secret,
            t,
            checked,
            flat: Vec::with_capacity(BATCH * t),
            tried: 0,
            hits: 0,
            earliest: None,
            err: None,
        }
    }

    /// Queue one combination; returns false once an error occurred.
    fn push(&mut self, combo: &[u32]) -> bool {
        self.flat.extend_from_slice(combo);
        if self.flat.len() >= BATCH * self.t { self.flush() } else { self.err.is_none() }
    }

    fn flush(&mut self) -> bool {
        if self.flat.is_empty() || self.err.is_some() {
            return self.err.is_none();
        }
        let (items, secret, checked) = (self.items, self.secret, self.checked);
        let results = self
            .flat
            .par_chunks(self.t)
            .map(|c| -> Result<(bool, u64)> {
                let shares: Vec<&Share> = c.iter().map(|&j| &items[j as usize].share).collect();
                let rec = if checked { shamir::reconstruct(&shares)? } else { shamir::reconstruct_unchecked(&shares)? };
                let hit = bool::from(rec.as_slice().ct_eq(secret));
                let avail = c.iter().map(|&j| items[j as usize].captured_at).max().unwrap_or(0);
                Ok((hit, avail))
            })
            .collect::<Result<Vec<_>>>();
        match results {
            Ok(rs) => {
                self.tried += rs.len() as u64;
                for (hit, avail) in rs {
                    if hit {
                        self.hits += 1;
                        self.earliest = Some(self.earliest.map_or(avail, |x| x.min(avail)));
                    }
                }
                self.flat.clear();
                true
            }
            Err(e) => {
                self.err = Some(e);
                false
            }
        }
    }

    fn finish(mut self) -> Result<(u64, u64, Option<u64>)> {
        self.flush();
        match self.err {
            Some(e) => Err(e),
            None => Ok((self.tried, self.hits, self.earliest)),
        }
    }
}

/// `C(m, t)`, saturating at `u128::MAX`.
fn binom(m: usize, t: usize) -> u128 {
    if t > m {
        return 0;
    }
    let t = t.min(m - t);
    let mut c: u128 = 1;
    for i in 0..t {
        // C(m, i + 1) = C(m, i) * (m - i) / (i + 1), exact at every step.
        c = match c.checked_mul((m - i) as u128) {
            Some(x) => x / (i as u128 + 1),
            None => return u128::MAX,
        };
    }
    c
}

/// Number of `t`-subsets with distinct indices, given how many items each index has: the
/// elementary symmetric polynomial `e_t(counts)`, saturating.
fn distinct_index_subsets(counts: &[u64], t: usize) -> u128 {
    let mut e = vec![0u128; t + 1];
    e[0] = 1;
    for &m in counts.iter().filter(|&&m| m > 0) {
        for j in (1..=t).rev() {
            e[j] = e[j].saturating_add(e[j - 1].saturating_mul(m as u128));
        }
    }
    e[t]
}

/// Visit every `t`-combination of `0..m` in lexicographic order until `f` returns false.
fn for_each_combination(m: usize, t: usize, mut f: impl FnMut(&[usize]) -> bool) {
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

/// Depth-first enumeration of `t`-subsets of loot items with distinct share indices; only subsets
/// spanning at least two share epochs are handed to the sink.
fn dfs_mixes(
    items: &[LootItem],
    t: usize,
    start: usize,
    used: &mut [bool; 256],
    cur: &mut Vec<u32>,
    sink: &mut Sink<'_>,
) -> bool {
    if cur.len() == t {
        let e0 = items[cur[0] as usize].share.epoch();
        if cur.iter().any(|&j| items[j as usize].share.epoch() != e0) {
            return sink.push(cur);
        }
        return true;
    }
    let need = t - cur.len();
    for j in start..items.len() {
        if items.len() - j < need {
            break;
        }
        let ix = items[j].share.index() as usize;
        if used[ix] {
            continue;
        }
        used[ix] = true;
        cur.push(j as u32);
        let go = dfs_mixes(items, t, j + 1, used, cur, sink);
        cur.pop();
        used[ix] = false;
        if !go {
            return false;
        }
    }
    true
}

fn attack(loot: &Loot, secret: &[u8], t: usize, budget: u64, rng: &mut ChaCha20Rng) -> Result<AttackOutcome> {
    let items = loot.items.as_slice();
    let mut stats = ReconstructionStats { same_epoch_exhaustive: true, cross_epoch_exhaustive: true, ..Default::default() };
    let mut earliest: Option<(u64, RecoveryRoute)> = None;
    let mut consider = |avail: Option<u64>, route: RecoveryRoute| {
        if let Some(a) = avail
            && earliest.is_none_or(|(b, _)| a < b)
        {
            earliest = Some((a, route));
        }
    };

    // Items are stored in capture order, so ids within each group ascend by `captured_at` and the
    // first lexicographic subset of a group is the earliest one available.
    let mut groups: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
    for (j, it) in items.iter().enumerate() {
        groups.entry(it.share.epoch()).or_default().push(j as u32);
    }

    // (1) Every same-epoch t-subset, checked reconstruction.
    let mut same_total_all: u128 = 0;
    for (&share_epoch, ids) in &groups {
        let total = binom(ids.len(), t);
        same_total_all = same_total_all.saturating_add(total);
        if total == 0 {
            continue;
        }
        let allowance = budget.saturating_sub(stats.same_epoch_tried).max(1);
        let mut sink = Sink::new(items, secret, t, true);
        let mut taken = 0u64;
        let mut combo = vec![0u32; t];
        for_each_combination(ids.len(), t, |c| {
            if taken == allowance {
                return false;
            }
            for (slot, &p) in combo.iter_mut().zip(c) {
                *slot = ids[p];
            }
            taken += 1;
            sink.push(&combo)
        });
        let (tried, hits, first) = sink.finish()?;
        if (tried as u128) < total {
            stats.same_epoch_exhaustive = false;
        }
        stats.same_epoch_tried += tried;
        stats.same_epoch_hits += hits;
        consider(first, RecoveryRoute::SameEpoch { share_epoch });
    }
    stats.same_epoch_total = same_total_all;

    // (2) Cross-epoch mixes, unchecked reconstruction (the adversary ignores epoch tags).
    if t >= 2 && groups.len() >= 2 {
        let mut counts = [0u64; 256];
        for it in items {
            counts[it.share.index() as usize] += 1;
        }
        let distinct = distinct_index_subsets(&counts, t);
        let cross_total = if distinct == u128::MAX { u128::MAX } else { distinct.saturating_sub(same_total_all) };
        stats.cross_epoch_total = cross_total;
        if cross_total > 0 && budget > 0 {
            // The enumeration visits every distinct-index subset (same-epoch ones cost an epoch
            // comparison each and are skipped), so its cost is bounded by `distinct`, not by the
            // number of mixes; the leaf factor only guards against pathological capture patterns.
            let exhaustive =
                cross_total <= budget as u128 && distinct <= (budget as u128).saturating_mul(DFS_LEAF_FACTOR);
            let mut sink = Sink::new(items, secret, t, false);
            if exhaustive {
                let mut used = [false; 256];
                let mut cur = Vec::with_capacity(t);
                dfs_mixes(items, t, 0, &mut used, &mut cur, &mut sink);
            } else {
                stats.cross_epoch_exhaustive = false;
                let target = u64::try_from(cross_total.min(budget as u128)).unwrap_or(budget);
                stats.cross_epoch_sample_aborted = !sample_mixes(items, t, target, rng, &mut sink);
            }
            let (tried, hits, first) = sink.finish()?;
            stats.cross_epoch_tried = tried;
            stats.cross_epoch_hits = hits;
            if exhaustive && (tried as u128) != cross_total {
                return Err(Error::Simulation(format!(
                    "internal: enumerated {tried} cross-epoch mixes, expected {cross_total}"
                )));
            }
            consider(first, RecoveryRoute::CrossEpochMix);
        }
    }

    Ok(AttackOutcome { stats, earliest })
}

/// Random cross-epoch mixes: `t` distinct indices uniformly, then a uniformly random captured share
/// of each, rejected if all from one share epoch or already tried. Not uniform over mixes; it is a
/// spot check used only when exhaustive enumeration exceeds the budget.
///
/// Hands `target` distinct mixes to the sink, or stops after `SAMPLE_ATTEMPTS_PER_MIX * target`
/// draws in total. Returns false if it stopped short of `target` (attempt cap, sink error, or fewer
/// than `t` captured indices).
fn sample_mixes(items: &[LootItem], t: usize, target: u64, rng: &mut ChaCha20Rng, sink: &mut Sink<'_>) -> bool {
    let mut by_index: BTreeMap<u8, Vec<u32>> = BTreeMap::new();
    for (j, it) in items.iter().enumerate() {
        by_index.entry(it.share.index()).or_default().push(j as u32);
    }
    let lists: Vec<&Vec<u32>> = by_index.values().collect();
    if lists.len() < t {
        return target == 0;
    }
    let mut order: Vec<usize> = (0..lists.len()).collect();
    let mut combo = vec![0u32; t];
    let mut seen: HashSet<Box<[u32]>> = HashSet::new();
    let max_attempts = target.saturating_mul(SAMPLE_ATTEMPTS_PER_MIX);
    let mut attempts = 0u64;
    while (seen.len() as u64) < target && attempts < max_attempts {
        attempts += 1;
        for j in 0..t {
            let r = j + below(rng, (order.len() - j) as u64) as usize;
            order.swap(j, r);
        }
        for (slot, &li) in combo.iter_mut().zip(&order[..t]) {
            let list = lists[li];
            *slot = list[below(rng, list.len() as u64) as usize];
        }
        let e0 = items[combo[0] as usize].share.epoch();
        if combo.iter().all(|&j| items[j as usize].share.epoch() == e0) {
            continue;
        }
        let mut key: Box<[u32]> = combo.as_slice().into();
        key.sort_unstable();
        if seen.insert(key) && !sink.push(&combo) {
            return false;
        }
    }
    seen.len() as u64 == target
}

// ---------------------------------------------------------------------------------------------
// Sweeps
// ---------------------------------------------------------------------------------------------

/// A grid of configurations, each run `runs_per_cell` times together with its static baseline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepSpec {
    /// Node counts.
    pub ns: Vec<u8>,
    /// Thresholds (cells with `t > n` are skipped).
    pub ts: Vec<u8>,
    /// Corruptions per epoch (cells with `k > n` are skipped).
    pub ks: Vec<u8>,
    /// Refresh periods (0 = static).
    pub refresh_periods: Vec<u64>,
    /// Strategies (cells where a `Fixed` set is invalid are skipped).
    pub strategies: Vec<Strategy>,
    /// Ratchet mode of the evolving runs (baselines are always `Off`).
    pub ratchet: RatchetMode,
    /// Epochs per run.
    pub epochs: u64,
    /// Runs per cell.
    pub runs_per_cell: u64,
    /// `Some(b)`: run `r` of every cell uses seed `b + r` (common random numbers across cells);
    /// `None`: OS randomness.
    pub base_seed: Option<u64>,
    /// Reconstruction cap per run and category.
    pub max_reconstructions: u64,
    /// Erasure-failure depth for every run.
    pub retained_stale_epochs: u64,
}

impl SweepSpec {
    /// The valid cells of the grid, in nesting order n, t, k, refresh period, strategy. Each cell's
    /// `rng_seed` is the sweep's `base_seed`.
    pub fn cells(&self) -> Vec<SimConfig> {
        let mut out = Vec::new();
        for &n in &self.ns {
            for &t in &self.ts {
                for &k in &self.ks {
                    for &p in &self.refresh_periods {
                        for s in &self.strategies {
                            let cfg = SimConfig {
                                n,
                                t,
                                k,
                                epochs: self.epochs,
                                refresh_period: p,
                                ratchet: self.ratchet,
                                strategy: s.clone(),
                                key_model: KeyModel::SeedOnly,
                                retained_stale_epochs: self.retained_stale_epochs,
                                max_reconstructions: self.max_reconstructions,
                                rng_seed: self.base_seed,
                            };
                            if cfg.validate().is_ok() {
                                out.push(cfg);
                            }
                        }
                    }
                }
            }
        }
        out
    }
}

/// Aggregate over the runs of one sweep cell.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Aggregate {
    /// Runs aggregated.
    pub runs: u64,
    /// Runs in which the custody secret was recovered.
    pub secret_recovered: u64,
    /// Mean recovery epoch over the runs that recovered.
    pub mean_recovered_at: Option<f64>,
    /// Runs with at least one signing-capable epoch.
    pub runs_with_signing: u64,
    /// Mean number of signing-capable epochs per run.
    pub mean_window: f64,
    /// Mean longest consecutive signing-capable run.
    pub mean_longest_run: f64,
    /// Longest consecutive signing-capable run in any run.
    pub max_longest_run: u64,
    /// Mean of [`SimReport::max_shares_one_share_epoch`].
    pub mean_max_shares_one_share_epoch: f64,
    /// Cross-epoch mixes tried, summed.
    pub cross_epoch_tried: u64,
    /// Cross-epoch mixes that hit the secret, summed (expected 0).
    pub cross_epoch_hits: u64,
    /// Runs whose cross-epoch phase enumerated every mix (the others tried a random sample).
    pub cross_epoch_exhaustive_runs: u64,
    /// Runs whose cross-epoch sample stopped at its attempt cap before reaching its target.
    pub cross_epoch_aborted_runs: u64,
}

impl Aggregate {
    /// Aggregate a set of reports.
    pub fn from_reports<'a>(reports: impl IntoIterator<Item = &'a SimReport>) -> Self {
        let mut a = Aggregate::default();
        let (mut rec_sum, mut win_sum, mut longest_sum, mut shares_sum) = (0u64, 0u64, 0u64, 0u64);
        for r in reports {
            a.runs += 1;
            if let Some(e) = r.recovered_at_epoch {
                a.secret_recovered += 1;
                rec_sum += e;
            }
            let w = r.usable_compromise_window;
            if w.epochs > 0 {
                a.runs_with_signing += 1;
            }
            win_sum += w.epochs;
            longest_sum += w.longest_run;
            a.max_longest_run = a.max_longest_run.max(w.longest_run);
            shares_sum += r.max_shares_one_share_epoch as u64;
            a.cross_epoch_tried += r.reconstruction.cross_epoch_tried;
            a.cross_epoch_hits += r.reconstruction.cross_epoch_hits;
            a.cross_epoch_exhaustive_runs += r.reconstruction.cross_epoch_exhaustive as u64;
            a.cross_epoch_aborted_runs += r.reconstruction.cross_epoch_sample_aborted as u64;
        }
        if a.runs > 0 {
            let runs = a.runs as f64;
            a.mean_window = win_sum as f64 / runs;
            a.mean_longest_run = longest_sum as f64 / runs;
            a.mean_max_shares_one_share_epoch = shares_sum as f64 / runs;
        }
        if a.secret_recovered > 0 {
            a.mean_recovered_at = Some(rec_sum as f64 / a.secret_recovered as f64);
        }
        a
    }
}

/// One cell of a sweep.
#[derive(Clone, Debug, PartialEq)]
pub struct SweepRow {
    /// The cell's configuration (`rng_seed` is the sweep's base seed).
    pub config: SimConfig,
    /// Aggregate of the evolving runs.
    pub evolving: Aggregate,
    /// Aggregate of the static baselines.
    pub baseline: Aggregate,
}

/// Run every cell of `spec`. Runs within a cell execute in parallel on the current rayon pool; to
/// bound CPU use, call this inside `rayon::ThreadPoolBuilder::new().num_threads(x).build()?.install`.
pub fn sweep(spec: &SweepSpec) -> Result<Vec<SweepRow>> {
    if spec.runs_per_cell == 0 {
        return Err(Error::Simulation("runs_per_cell must be at least 1".into()));
    }
    if spec.epochs == 0 {
        return Err(Error::Simulation("epochs must be at least 1".into()));
    }
    let mut rows = Vec::new();
    for cell in spec.cells() {
        let comps: Vec<Comparison> = (0..spec.runs_per_cell)
            .into_par_iter()
            .map(|r| {
                let mut c = cell.clone();
                c.rng_seed = spec.base_seed.map(|b| b.wrapping_add(r));
                run_with_baseline(&c)
            })
            .collect::<Result<_>>()?;
        rows.push(SweepRow {
            evolving: Aggregate::from_reports(comps.iter().map(|c| &c.evolving)),
            baseline: Aggregate::from_reports(comps.iter().map(|c| &c.baseline)),
            config: cell,
        });
    }
    Ok(rows)
}

/// Render sweep rows as a fixed-width text table.
///
/// Columns per side: `rec` = runs that recovered the custody secret / runs, `rec@` = mean recovery
/// epoch, `sign` = runs with any signing-capable epoch, `win` = mean signing-capable epochs per run,
/// `run` = longest consecutive signing-capable stretch in any run. `mixes`/`hits` = distinct
/// cross-epoch mixes tried and how many hit the secret, `exh` = runs that enumerated every mix (the
/// others tried a random sample of distinct mixes; a trailing `!` means at least one sample stopped at
/// its attempt cap). Evolving runs only; baselines have a single share epoch.
pub fn format_table(rows: &[SweepRow]) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "{:>3} {:>3} {:>3} {:>3} {:<12} | {:>7} {:>6} {:>5} {:>6} {:>4} | {:>7} {:>6} {:>5} {:>6} {:>4} | {:>10} {:>4} {:>7}",
        "n", "t", "k", "p", "strategy", "rec", "rec@", "sign", "win", "run", "rec", "rec@", "sign", "win", "run", "mixes", "hits", "exh"
    );
    let _ = writeln!(
        s,
        "{:<29}| {:<33}| {:<33}| cross-epoch",
        "", "EVOLVING (refresh + ratchet)", "STATIC BASELINE"
    );
    let side = |a: &Aggregate| {
        format!(
            "{:>7} {:>6} {:>5} {:>6.1} {:>4}",
            format!("{}/{}", a.secret_recovered, a.runs),
            a.mean_recovered_at.map_or("-".to_string(), |x| format!("{x:.1}")),
            a.runs_with_signing,
            a.mean_window,
            a.max_longest_run
        )
    };
    for r in rows {
        let c = &r.config;
        let _ = writeln!(
            s,
            "{:>3} {:>3} {:>3} {:>3} {:<12} | {} | {} | {:>10} {:>4} {:>7}",
            c.n,
            c.t,
            c.k,
            c.refresh_period,
            c.strategy.label(),
            side(&r.evolving),
            side(&r.baseline),
            r.evolving.cross_epoch_tried,
            r.evolving.cross_epoch_hits,
            format!(
                "{}/{}{}",
                r.evolving.cross_epoch_exhaustive_runs,
                r.evolving.runs,
                if r.evolving.cross_epoch_aborted_runs > 0 { "!" } else { "" }
            )
        );
    }
    s
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    // Explicit import: proptest's prelude also exports a `Strategy` (trait).
    use super::Strategy;
    use proptest::prelude::*;

    const ALL_STRATEGIES: [Strategy; 5] = [
        Strategy::Random,
        Strategy::Fixed(Vec::new()),
        Strategy::SlidingWindow { stride: 1 },
        Strategy::SlidingWindow { stride: 0 },
        Strategy::AdaptiveGreedy,
    ];

    /// First epoch at which the schedule has touched at least `t` distinct nodes.
    fn first_cumulative(schedule: &[Vec<u8>], t: u8) -> Option<u64> {
        let mut seen = [false; 256];
        let mut c = 0usize;
        for (e, s) in schedule.iter().enumerate() {
            for &i in s {
                if !core::mem::replace(&mut seen[i as usize], true) {
                    c += 1;
                }
            }
            if c >= t as usize {
                return Some(e as u64);
            }
        }
        None
    }

    fn par_runs(cfgs: Vec<SimConfig>) -> Vec<SimReport> {
        cfgs.into_par_iter().map(|c| run(&c).unwrap()).collect()
    }

    #[test]
    fn window_summary() {
        assert_eq!(Window::from_epochs(&[]), Window { epochs: 0, longest_run: 0 });
        assert_eq!(Window::from_epochs(&[4]), Window { epochs: 1, longest_run: 1 });
        assert_eq!(Window::from_epochs(&[0, 1, 2, 5, 6, 9]), Window { epochs: 6, longest_run: 3 });
        assert_eq!(Window::from_epochs(&[1, 3, 5]), Window { epochs: 3, longest_run: 1 });
    }

    #[test]
    fn combinatorics_helpers() {
        assert_eq!(binom(5, 3), 10);
        assert_eq!(binom(3, 5), 0);
        assert_eq!(binom(52, 5), 2_598_960);
        assert_eq!(binom(10_000, 200), u128::MAX);
        let mut seen = Vec::new();
        for_each_combination(5, 3, |c| {
            seen.push(c.to_vec());
            true
        });
        assert_eq!(seen.len(), 10);
        assert_eq!(seen[0], vec![0, 1, 2]);
        assert_eq!(seen[9], vec![2, 3, 4]);
        // e_2(2, 1, 3) = 2*1 + 2*3 + 1*3 = 11.
        let mut counts = [0u64; 256];
        counts[1] = 2;
        counts[2] = 1;
        counts[3] = 3;
        assert_eq!(distinct_index_subsets(&counts, 2), 11);
    }

    #[test]
    fn below_is_in_range_and_covers() {
        let mut rng = ChaCha20Rng::from_seed([7; 32]);
        let mut hit = [false; 7];
        for _ in 0..1000 {
            let x = below(&mut rng, 7) as usize;
            hit[x] = true;
        }
        assert!(hit.iter().all(|&h| h));
    }

    #[test]
    fn config_validation() {
        assert!(SimConfig::new(5, 3, 2, 10).validate().is_ok());
        assert!(SimConfig::new(5, 6, 2, 10).validate().is_err());
        assert!(SimConfig::new(5, 0, 2, 10).validate().is_err());
        assert!(SimConfig::new(5, 3, 6, 10).validate().is_err());
        assert!(SimConfig::new(5, 3, 2, 0).validate().is_err());
        let fixed = |v: Vec<u8>| SimConfig::new(5, 3, 2, 10).with_strategy(Strategy::Fixed(v)).validate();
        assert!(fixed(vec![1, 5]).is_ok());
        assert!(fixed(vec![1, 2, 3]).is_err()); // more than k
        assert!(fixed(vec![4]).is_err()); // fewer than k: the table would mislabel the attacker budget
        assert!(fixed(Vec::new()).is_ok()); // nodes 1..=k
        assert!(fixed(vec![0]).is_err());
        assert!(fixed(vec![6]).is_err());
        assert!(fixed(vec![2, 2]).is_err());
        assert!(matches!(run(&SimConfig::new(5, 3, 6, 10)), Err(Error::Simulation(_))));
    }

    #[test]
    fn strategies_pick_what_they_promise() {
        let cfg = |s: Strategy| SimConfig::new(6, 3, 2, 12).with_strategy(s).with_seed(3);
        let r = run(&cfg(Strategy::SlidingWindow { stride: 1 })).unwrap();
        assert_eq!(r.schedule[0], vec![1, 2]);
        assert_eq!(r.schedule[1], vec![2, 3]);
        assert_eq!(r.schedule[5], vec![1, 6]);
        let r = run(&cfg(Strategy::SlidingWindow { stride: 0 })).unwrap();
        assert_eq!(&r.schedule[..4], &[vec![1, 2], vec![3, 4], vec![5, 6], vec![1, 2]]);
        let r = run(&cfg(Strategy::Fixed(vec![4, 6]))).unwrap();
        assert!(r.schedule.iter().all(|s| s == &vec![4, 6]));
        let r = run(&cfg(Strategy::Fixed(Vec::new()))).unwrap();
        assert!(r.schedule.iter().all(|s| s == &vec![1, 2]));
        let r = run(&cfg(Strategy::Random)).unwrap();
        assert!(r.schedule.iter().all(|s| s.len() == 2 && s[0] < s[1] && s[1] <= 6));
        // Greedy against a static system never repeats a node until all have been taken.
        let r = run(&cfg(Strategy::AdaptiveGreedy).static_baseline()).unwrap();
        let first3: Vec<u8> = r.schedule[..3].concat();
        let mut sorted = first3.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 6);
    }

    /// Core claim 1: fewer than t corruptions per epoch with refresh (and fresh-entropy evolution)
    /// every epoch never yields the secret or a signing-capable epoch, for every strategy, over 50
    /// epochs and many seeds, while every cross-epoch mix tried interpolates to garbage.
    #[test]
    fn k_below_t_with_refresh_every_epoch_never_recovers() {
        let shapes = [(5u8, 3u8, 2u8), (7, 4, 3), (4, 2, 1), (9, 5, 4), (3, 3, 2), (10, 7, 6)];
        let mut cfgs = Vec::new();
        for &(n, t, k) in &shapes {
            for s in ALL_STRATEGIES.iter() {
                for seed in 0..24u64 {
                    cfgs.push(
                        SimConfig::new(n, t, k, 50)
                            .with_strategy(s.clone())
                            .with_seed(seed)
                            .with_max_reconstructions(3_000),
                    );
                }
            }
        }
        let reports = par_runs(cfgs);
        assert_eq!(reports.len(), 6 * 5 * 24);
        let mut mixes = 0u64;
        for r in &reports {
            let c = &r.config;
            assert!(!r.secret_recovered, "{} recovered: {r:?}", c.label());
            assert!(r.epochs_with_signing_capability.is_empty(), "{} could sign", c.label());
            assert_eq!(r.usable_compromise_window, Window::default());
            assert!(r.max_shares_one_share_epoch < c.t);
            assert!(r.keys_held_per_epoch.iter().all(|&h| h <= c.k));
            assert_eq!(r.reconstruction.cross_epoch_hits, 0);
            assert_eq!(r.reconstruction.same_epoch_tried, 0);
            if r.distinct_nodes_corrupted >= c.t {
                assert!(r.reconstruction.cross_epoch_tried > 0, "{}: no mixes tried", c.label());
            } else {
                // e.g. a fixed set of k < t nodes: no t distinct indices exist to mix.
                assert_eq!(r.reconstruction.cross_epoch_total, 0);
            }
            assert_eq!(r.final_share_epoch, 49);
            assert_eq!(r.final_key_epoch, 49);
            mixes += r.reconstruction.cross_epoch_tried;
        }
        assert!(mixes > 1_000_000, "only {mixes} cross-epoch mixes tried");
    }

    /// Core claim 1, exhaustive variant: every cross-epoch mix available is tried.
    #[test]
    fn exhaustive_cross_epoch_mixes_never_hit() {
        for s in [Strategy::AdaptiveGreedy, Strategy::Random, Strategy::SlidingWindow { stride: 1 }] {
            for seed in 0..4 {
                let cfg = SimConfig::new(5, 3, 2, 16).with_strategy(s.clone()).with_seed(seed).with_max_reconstructions(1_000_000);
                let r = run(&cfg).unwrap();
                let st = r.reconstruction;
                assert!(st.cross_epoch_exhaustive);
                assert!(st.cross_epoch_total > 1_000);
                assert_eq!(st.cross_epoch_tried as u128, st.cross_epoch_total);
                assert_eq!(st.cross_epoch_hits, 0);
                assert!(!r.secret_recovered);
            }
        }
    }

    /// Core claim 2: with no refresh and static keys, an adversary taking k < t nodes per epoch
    /// recovers the secret, and can sign, exactly when its distinct corrupted nodes reach t.
    #[test]
    fn static_baseline_recovers_once_t_distinct_nodes_seen() {
        let mut cfgs = Vec::new();
        for &(n, t, k) in &[(5u8, 3u8, 2u8), (7, 4, 3), (4, 2, 1), (9, 5, 2), (10, 7, 1)] {
            for s in [Strategy::Random, Strategy::SlidingWindow { stride: 1 }, Strategy::SlidingWindow { stride: 0 }, Strategy::AdaptiveGreedy] {
                for seed in 0..16u64 {
                    cfgs.push(SimConfig::new(n, t, k, 30).with_strategy(s.clone()).with_seed(seed).static_baseline());
                }
            }
        }
        for r in par_runs(cfgs) {
            let c = &r.config;
            let expected = first_cumulative(&r.schedule, c.t);
            assert_eq!(r.recovered_at_epoch, expected, "{}", c.label());
            assert_eq!(r.first_signing_epoch, expected, "{}", c.label());
            if let Some(e0) = expected {
                assert_eq!(r.recovery_route, Some(RecoveryRoute::SameEpoch { share_epoch: 0 }));
                // Static keys: capability, once there, never goes away.
                assert_eq!(r.usable_compromise_window, Window { epochs: c.epochs - e0, longest_run: c.epochs - e0 });
            }
            if c.strategy == Strategy::AdaptiveGreedy || c.strategy == (Strategy::SlidingWindow { stride: 0 }) {
                // Never wastes a corruption on a node it already has: ceil(t / k) epochs.
                let need = (c.t as u64).div_ceil(c.k as u64);
                assert_eq!(expected, Some(need - 1), "{}", c.label());
            }
            assert_eq!(r.reconstruction.cross_epoch_total, 0);
            assert_eq!(r.final_share_epoch, 0);
            assert_eq!(r.final_key_epoch, 0);
        }
    }

    /// A fixed set smaller than t never gets anywhere, even against a static system.
    #[test]
    fn fixed_set_below_t_is_harmless_even_when_static() {
        let cfg = SimConfig::new(6, 3, 2, 40).with_strategy(Strategy::Fixed(vec![2, 5])).with_seed(9);
        let cmp = run_with_baseline(&cfg).unwrap();
        for r in [&cmp.evolving, &cmp.baseline] {
            assert!(!r.secret_recovered);
            assert!(r.epochs_with_signing_capability.is_empty());
            assert_eq!(r.distinct_nodes_corrupted, 2);
        }
    }

    /// Core claim 3: k >= t corruptions per epoch recover the secret and sign immediately, refresh
    /// or not, and every epoch is signing-capable.
    #[test]
    fn k_at_least_t_recovers_immediately() {
        let mut cfgs = Vec::new();
        for &(n, t, k) in &[(5u8, 3u8, 3u8), (5, 3, 5), (4, 1, 1), (7, 4, 6), (3, 3, 3)] {
            for s in ALL_STRATEGIES.iter() {
                for seed in 0..6u64 {
                    let c = SimConfig::new(n, t, k, 20).with_strategy(s.clone()).with_seed(seed);
                    cfgs.push(c.clone());
                    cfgs.push(c.clone().with_refresh_period(3));
                    cfgs.push(c.static_baseline());
                }
            }
        }
        for r in par_runs(cfgs) {
            let c = &r.config;
            assert_eq!(r.recovered_at_epoch, Some(0), "{}", c.label());
            assert_eq!(r.first_signing_epoch, Some(0), "{}", c.label());
            assert_eq!(r.usable_compromise_window, Window { epochs: 20, longest_run: 20 }, "{}", c.label());
            assert_eq!(r.reconstruction.cross_epoch_hits, 0);
        }
    }

    /// The refresh period decides the outcome: a greedy adversary collects min(j*k, n) shares and
    /// keys in the j-th epoch of a period, so it wins iff ceil(t/k) <= p, and its signing window is
    /// exactly the epochs where (pos + 1) * k >= t.
    #[test]
    fn refresh_period_bounds_the_greedy_adversary() {
        let mut cfgs = Vec::new();
        for &(n, t, k) in &[(5u8, 3u8, 2u8), (7, 4, 1), (9, 5, 2), (6, 6, 2)] {
            for p in 1..=6u64 {
                for seed in 0..4u64 {
                    cfgs.push(SimConfig::new(n, t, k, 36).with_strategy(Strategy::AdaptiveGreedy).with_refresh_period(p).with_seed(seed));
                }
            }
        }
        for r in par_runs(cfgs) {
            let c = &r.config;
            let (t, k, n, p) = (c.t as u64, c.k as u64, c.n as u64, c.refresh_period);
            let need = t.div_ceil(k);
            let expected_rec = (need <= p).then(|| need - 1);
            assert_eq!(r.recovered_at_epoch, expected_rec, "{}", c.label());
            let expected_sign: Vec<u64> = (0..c.epochs).filter(|e| ((e % p) + 1) * k >= t && n >= t).collect();
            assert_eq!(r.epochs_with_signing_capability, expected_sign, "{}", c.label());
            let held: Vec<u8> = (0..c.epochs).map(|e| (((e % p) + 1) * k).min(n) as u8).collect();
            assert_eq!(r.keys_held_per_epoch, held, "{}", c.label());
            assert_eq!(r.current_shares_held_per_epoch, held, "{}", c.label());
        }
    }

    /// Without fresh entropy the ratchet only gives forward security: a stolen seed is followed
    /// forward, so signing capability accumulates exactly as for static keys, even though the
    /// refreshed custody shares stay safe.
    #[test]
    fn deterministic_ratchet_does_not_heal() {
        let mut cfgs = Vec::new();
        for &(n, t, k) in &[(5u8, 3u8, 2u8), (7, 4, 1), (6, 3, 1)] {
            for s in [Strategy::Random, Strategy::AdaptiveGreedy, Strategy::SlidingWindow { stride: 0 }] {
                for seed in 0..8u64 {
                    cfgs.push(SimConfig::new(n, t, k, 25).with_strategy(s.clone()).with_ratchet(RatchetMode::Deterministic).with_seed(seed));
                }
            }
        }
        for r in par_runs(cfgs) {
            let c = &r.config;
            let expected = first_cumulative(&r.schedule, c.t);
            assert!(expected.is_some());
            assert_eq!(r.first_signing_epoch, expected, "{}", c.label());
            let e0 = expected.unwrap();
            assert_eq!(r.usable_compromise_window.epochs, c.epochs - e0, "{}", c.label());
            assert!(!r.secret_recovered, "{}", c.label());
            assert_eq!(r.final_key_epoch, c.epochs - 1);
        }
    }

    /// Switching the ratchet off while still refreshing shares: Layer B stays safe, Layer A keys are
    /// static and fall like the baseline.
    #[test]
    fn refresh_without_key_evolution_protects_only_custody() {
        let cfg = SimConfig::new(5, 3, 2, 20).with_strategy(Strategy::AdaptiveGreedy).with_ratchet(RatchetMode::Off).with_seed(4);
        let r = run(&cfg).unwrap();
        assert!(!r.secret_recovered);
        assert_eq!(r.first_signing_epoch, Some(1));
        assert_eq!(r.final_key_epoch, 0);
        assert_eq!(r.final_share_epoch, 19);
    }

    /// Erasure is load-bearing: if nodes keep one stale share, two disjoint corruptions in
    /// consecutive epochs give t shares of one epoch, and the secret falls.
    #[test]
    fn failed_erasure_lets_stale_shares_combine() {
        for seed in 0..8u64 {
            let cfg = SimConfig::new(5, 3, 2, 30).with_strategy(Strategy::SlidingWindow { stride: 0 }).with_seed(seed);
            let clean = run(&cfg).unwrap();
            assert!(!clean.secret_recovered);
            let leaky = run(&cfg.clone().with_retained_stale_epochs(1)).unwrap();
            assert_eq!(leaky.recovered_at_epoch, Some(1));
            assert_eq!(leaky.recovery_route, Some(RecoveryRoute::SameEpoch { share_epoch: 0 }));
            assert_eq!(leaky.reconstruction.cross_epoch_hits, 0);
            // Keys still evolve with fresh entropy, so the signing layer is unaffected by share leaks.
            assert!(leaky.epochs_with_signing_capability.is_empty());
        }
    }

    #[test]
    fn seeded_runs_are_reproducible() {
        let cfg = SimConfig::new(7, 4, 3, 25).with_strategy(Strategy::Random).with_refresh_period(2).with_seed(77);
        assert_eq!(run(&cfg).unwrap(), run(&cfg).unwrap());
        let other = run(&cfg.clone().with_seed(78)).unwrap();
        assert_ne!(run(&cfg).unwrap().schedule, other.schedule);
        assert_eq!(run_with_baseline(&cfg).unwrap(), run_with_baseline(&cfg).unwrap());
    }

    #[test]
    fn baseline_shares_the_random_schedule() {
        for seed in [None, Some(5)] {
            let mut cfg = SimConfig::new(6, 3, 2, 20);
            cfg.rng_seed = seed;
            let cmp = run_with_baseline(&cfg).unwrap();
            assert_eq!(cmp.evolving.schedule, cmp.baseline.schedule);
            assert!(!cmp.evolving.secret_recovered);
            assert_eq!(cmp.baseline.recovered_at_epoch, first_cumulative(&cmp.baseline.schedule, 3));
        }
    }

    #[test]
    fn os_rng_mode_runs() {
        let r = run(&SimConfig::new(5, 3, 2, 10)).unwrap();
        assert_eq!(r.config.rng_seed, None);
        assert!(!r.secret_recovered);
        assert_eq!(r.schedule.len(), 10);
    }

    /// The fast seed-only model and real hybrid key states produce identical results.
    #[test]
    fn full_hybrid_matches_seed_only_model() {
        for ratchet in [RatchetMode::Deterministic, RatchetMode::FreshEntropy, RatchetMode::Off] {
            let seed_cfg = SimConfig::new(4, 2, 1, 5).with_ratchet(ratchet).with_seed(11);
            let full_cfg = seed_cfg
                .clone()
                .with_key_model(KeyModel::FullHybrid { params: SlhParams::Shake256f, prove_with_signatures: false });
            let a = run(&seed_cfg).unwrap();
            let b = run(&full_cfg).unwrap();
            assert_eq!(a.schedule, b.schedule);
            assert_eq!(a.keys_held_per_epoch, b.keys_held_per_epoch, "{ratchet:?}");
            assert_eq!(a.epochs_with_signing_capability, b.epochs_with_signing_capability);
            assert_eq!(a.recovered_at_epoch, b.recovered_at_epoch);
            assert_eq!(a.reconstruction, b.reconstruction);
        }
    }

    /// A claimed signing capability is real: the adversary signs with t stolen keys and every
    /// signature verifies under the victim nodes' real public keys.
    #[test]
    fn stolen_keys_produce_valid_signatures() {
        let cfg = SimConfig::new(3, 2, 2, 1)
            .with_key_model(KeyModel::FullHybrid { params: SlhParams::Shake256f, prove_with_signatures: true })
            .with_seed(1);
        let r = run(&cfg).unwrap();
        assert_eq!(r.first_signing_epoch, Some(0));
        assert_eq!(r.signature_proof, Some(SignatureProof { epoch: 0, attempted: 2, verified: 2 }));
    }

    /// The adversary's forward derivation (empty entropy) yields a working key after a deterministic
    /// step and a useless one after a fresh-entropy step.
    #[test]
    fn forward_derivation_matches_real_ratchet() {
        let p = SlhParams::Shake256f;
        let msg = b"transfer 1 coin";
        let mut rng = ChaCha20Rng::from_seed([3; 32]);

        let node = NodeKeyState::new(MasterSeed::from_rng(&mut rng).unwrap(), 0, p);
        let stolen = MasterSeed::from_slice(node.seed().expose_secret()).unwrap();
        let (node, _) = node.evolve(&[]).unwrap();
        let guess = NodeKeyState::new(ratchet_seed(&stolen, &[], 0), 1, p);
        assert_eq!(guess.fingerprint(), node.fingerprint());
        let sig = guess.sign(msg, PROBE_CTX).unwrap();
        assert!(hybrid::verify(node.public_key(), msg, PROBE_CTX, &sig));

        let node = NodeKeyState::new(MasterSeed::from_rng(&mut rng).unwrap(), 0, p);
        let stolen = MasterSeed::from_slice(node.seed().expose_secret()).unwrap();
        let (node, _) = node.evolve(&[0x5a; 32]).unwrap();
        let guess = NodeKeyState::new(ratchet_seed(&stolen, &[], 0), 1, p);
        assert_ne!(guess.fingerprint(), node.fingerprint());
        let sig = guess.sign(msg, PROBE_CTX).unwrap();
        assert!(!hybrid::verify(node.public_key(), msg, PROBE_CTX, &sig));
    }

    /// Negative control for the attack itself: if "refresh" only bumped epoch tags (same polynomial),
    /// the cross-epoch mixer must find the secret. Zero hits elsewhere therefore means something.
    #[test]
    fn attack_catches_a_relabel_only_refresh() {
        let mut rng = ChaCha20Rng::from_seed([9; 32]);
        let secret = [0x42u8; 32];
        let shares = shamir::split(&secret, &Params::new(3, 5).unwrap(), &mut rng).unwrap();
        let mut loot = Loot::default();
        for (e, s) in shares.iter().take(3).enumerate() {
            // Share i "captured" in epoch i, tagged with epoch i, but never actually refreshed.
            let relabelled = Share::new(s.index(), 3, e as u64, s.expose_data().to_vec()).unwrap();
            loot.add(relabelled, e as u64);
        }
        let out = attack(&loot, &secret, 3, 1_000, &mut rng).unwrap();
        assert_eq!(out.stats.same_epoch_tried, 0);
        assert_eq!(out.stats.cross_epoch_total, 1);
        assert_eq!(out.stats.cross_epoch_hits, 1);
        assert_eq!(out.earliest, Some((2, RecoveryRoute::CrossEpochMix)));
    }

    #[test]
    fn sampled_mixes_when_over_budget() {
        let cfg = SimConfig::new(8, 4, 3, 40).with_strategy(Strategy::Random).with_seed(2).with_max_reconstructions(500);
        let r = run(&cfg).unwrap();
        let st = r.reconstruction;
        assert!(!st.cross_epoch_exhaustive);
        assert!(!st.cross_epoch_sample_aborted);
        assert!(st.cross_epoch_total > 500);
        assert_eq!(st.cross_epoch_tried, 500);
        assert_eq!(st.cross_epoch_hits, 0);
        assert!(!r.secret_recovered);
    }

    /// Regression for the review finding "cross-epoch attack miscounts and under-runs": in this
    /// configuration every mix fits the cap but same-epoch subsets outnumber it more than 4 to 1,
    /// which used to force sampling (with repeats counted, or an early stop).
    #[test]
    fn mixes_that_fit_the_cap_are_enumerated() {
        for seed in 0..8 {
            let cfg = SimConfig::new(40, 4, 3, 15)
                .with_strategy(Strategy::AdaptiveGreedy)
                .with_refresh_period(14)
                .with_max_reconstructions(30_000)
                .with_seed(seed);
            let st = run(&cfg).unwrap().reconstruction;
            assert!(st.cross_epoch_total > 0 && st.cross_epoch_total <= 30_000, "seed {seed}: {st:?}");
            assert!(
                st.same_epoch_total + st.cross_epoch_total > 4 * 30_000,
                "seed {seed}: the old 4x rule must have forced sampling here"
            );
            assert!(st.cross_epoch_exhaustive, "seed {seed}");
            assert_eq!(st.cross_epoch_tried as u128, st.cross_epoch_total, "seed {seed}");
            assert_eq!(st.cross_epoch_hits, 0);
        }
    }

    /// The sample counts distinct mixes only, never exceeds the number available, and does not give
    /// up while mixes are still being found.
    #[test]
    fn sample_counts_distinct_mixes_only() {
        // Epoch 0: all 40 shares; epoch 1: shares 1..=6. t = 3 gives 5,016 cross-epoch mixes, about
        // one random draw in five is a mix.
        let mut rng = ChaCha20Rng::from_seed([11; 32]);
        let secret = [0x5Au8; 16];
        let p = Params::new(3, 40).unwrap();
        let mut c = Committee::deal(&secret, p, &mut rng).unwrap();
        let mut loot = Loot::default();
        for s in c.shares() {
            loot.add(s.clone(), 0);
        }
        c.refresh_round_with(|d, e| ChaCha20Rng::from_seed([d ^ e as u8; 32])).unwrap();
        for s in &c.shares()[..6] {
            loot.add(s.clone(), 1);
        }
        let items = loot.items.as_slice();
        for target in [1u64, 1_000, 4_000] {
            let mut sink = Sink::new(items, &secret, 3, false);
            assert!(sample_mixes(items, 3, target, &mut rng, &mut sink));
            let (tried, hits, _) = sink.finish().unwrap();
            assert_eq!((tried, hits), (target, 0));
        }
        let out = attack(&loot, &secret, 3, 4_000, &mut rng).unwrap();
        assert_eq!(out.stats.cross_epoch_total, 5_016);
        assert!(!out.stats.cross_epoch_exhaustive && !out.stats.cross_epoch_sample_aborted);
        assert_eq!(out.stats.cross_epoch_tried, 4_000);
        // Asking for every mix by sampling is a coupon-collector problem: the attempt cap stops it
        // and says so instead of reporting a full count.
        let mut sink = Sink::new(items, &secret, 3, false);
        let complete = sample_mixes(items, 3, 5_016, &mut rng, &mut sink);
        let (tried, _, _) = sink.finish().unwrap();
        assert!(tried <= 5_016);
        assert_eq!(complete, tried == 5_016);
    }

    #[test]
    fn sweep_rows_and_table() {
        let spec = SweepSpec {
            ns: vec![5],
            ts: vec![3, 6],
            ks: vec![2, 3],
            refresh_periods: vec![1, 2],
            strategies: vec![Strategy::AdaptiveGreedy, Strategy::Fixed(vec![1, 2, 3])],
            ratchet: RatchetMode::FreshEntropy,
            epochs: 12,
            runs_per_cell: 4,
            base_seed: Some(100),
            max_reconstructions: 2_000,
            retained_stale_epochs: 0,
        };
        let rows = sweep(&spec).unwrap();
        // t = 6 > n is skipped; Fixed([1,2,3]) is invalid for k = 2.
        assert_eq!(rows.len(), 2 * 2 + 2);
        for row in &rows {
            let c = &row.config;
            assert_eq!(row.evolving.runs, 4);
            assert_eq!(row.evolving.cross_epoch_hits, 0);
            // Baseline (static) greedy with k < t always falls within 12 epochs.
            assert_eq!(row.baseline.secret_recovered, 4, "{}", c.label());
            if c.k >= c.t {
                assert_eq!(row.evolving.secret_recovered, 4);
                assert_eq!(row.evolving.mean_recovered_at, Some(0.0));
            }
            if c.k == 2 && c.refresh_period == 1 {
                assert_eq!(row.evolving.secret_recovered, 0);
                assert_eq!(row.evolving.runs_with_signing, 0);
            }
            if c.k == 2 && c.refresh_period == 2 {
                // ceil(3/2) = 2 <= p: greedy wins at epoch 1.
                assert_eq!(row.evolving.mean_recovered_at, Some(1.0));
            }
        }
        let table = format_table(&rows);
        assert_eq!(table.lines().count(), 2 + rows.len());
        assert!(table.contains("greedy"));
        assert!(sweep(&SweepSpec { runs_per_cell: 0, ..spec }).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(96))]

        /// With honest dealers the secret falls iff some share epoch contributed t distinct captured
        /// shares; no cross-epoch mix ever hits; capability means at least t keys held.
        #[test]
        fn prop_recovered_iff_t_shares_in_one_epoch(
            n in 2u8..=8,
            t_frac in 0.0f64..1.0,
            k_frac in 0.0f64..1.0,
            p in 0u64..=4,
            strat in 0usize..5,
            ratchet in 0usize..3,
            retained in 0u64..=2,
            epochs in 1u64..=16,
            seed in any::<u64>(),
        ) {
            let t = 1 + (n as f64 * t_frac) as u8; // 1..=n
            let k = ((n + 1) as f64 * k_frac) as u8; // 0..=n
            let strategy = ALL_STRATEGIES[strat].clone();
            let ratchet = [RatchetMode::Off, RatchetMode::Deterministic, RatchetMode::FreshEntropy][ratchet];
            let cfg = SimConfig::new(n, t, k, epochs)
                .with_strategy(strategy)
                .with_refresh_period(p)
                .with_ratchet(ratchet)
                .with_retained_stale_epochs(retained)
                .with_max_reconstructions(5_000)
                .with_seed(seed);
            let r = run(&cfg).unwrap();
            prop_assert_eq!(r.secret_recovered, r.max_shares_one_share_epoch >= t);
            prop_assert_eq!(r.reconstruction.cross_epoch_hits, 0);
            prop_assert_eq!(r.schedule.len() as u64, epochs);
            for (e, &h) in r.keys_held_per_epoch.iter().enumerate() {
                prop_assert_eq!(h >= t, r.epochs_with_signing_capability.contains(&(e as u64)));
            }
            if p == 0 {
                prop_assert_eq!(r.recovered_at_epoch, first_cumulative(&r.schedule, t));
                prop_assert_eq!(r.first_signing_epoch, first_cumulative(&r.schedule, t));
            }
            if let Some(e) = r.recovered_at_epoch {
                prop_assert!(e < epochs);
            }
        }
    }
}
