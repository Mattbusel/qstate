//! Per-node evolving key state (Layer A).
//!
//! Each epoch a node replaces its master seed with
//!
//! ```text
//! seed_{e+1} = SHAKE256( "qstate/v1/ratchet" ‖ 0x00 ‖ len‖seed_e ‖ len‖fresh ‖ len‖LE64(e) )
//! ```
//!
//! re-derives its hybrid key from `seed_{e+1}`, and erases `seed_e` and the old key.
//!
//! * **Forward security** (one-way ratchet): an attacker who steals the state at epoch `e` cannot
//!   compute earlier seeds without inverting SHAKE256.
//! * **Post-compromise healing**: if `fresh` contains entropy the attacker did not observe (and the
//!   attacker is no longer resident when the evolution runs), `seed_{e+1}` is unpredictable to
//!   them. With empty `fresh` the ratchet is purely deterministic and does not heal.
//! * Both properties assume erasure works; erasure on general-purpose hardware is best effort
//!   (DESIGN.md gap G3).
//!
//! Each evolution yields a [`RotationStatement`] (old/new key fingerprints and epochs) for the
//! policy layer to authorize. Because the *old* keys must still sign that authorization, evolution
//! is split into [`NodeKeyState::prepare_evolve`] (old state stays usable) and
//! [`NodeKeyState::commit`] (old state erased); [`NodeKeyState::evolve`] does both at once.

use core::fmt;

use rand::rngs::SysRng;
use rand_core::TryRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::hash::{TAG_PREFIX, shake256_ds_secret32, to_hex};
use crate::hybrid::{self, HybridSignature};
use crate::keys::{HybridPublicKey, HybridSecretKey, MasterSeed};
use crate::suite::SignatureSuite;
use crate::{Error, Result};

/// Version byte of the [`RotationStatement`] encoding.
pub const ROTATION_VERSION: u8 = 1;
/// Length of [`RotationStatement::to_bytes`].
pub const ROTATION_STATEMENT_LEN: usize = 1 + 1 + 8 + 8 + 32 + 32;

/// The seed half of one ratchet step, `seed_{e+1} = SHAKE256("ratchet", seed_e, fresh, LE64(e))`,
/// exactly as [`NodeKeyState::evolve`] computes it but without deriving the hybrid key.
///
/// [`NodeKeyState`] uses this for every evolution, so the two can never disagree. The adversary
/// simulator (`sim`) uses it directly to follow seeds forward without paying for key generation.
pub(crate) fn ratchet_seed(seed: &MasterSeed, fresh_entropy: &[u8], epoch: u64) -> MasterSeed {
    let mut next: Zeroizing<[u8; 32]> =
        shake256_ds_secret32("ratchet", &[seed.expose_secret(), fresh_entropy, &epoch.to_le_bytes()]);
    MasterSeed::from_bytes(&mut next)
}

/// A node's signing state for one epoch: the master seed and the key derived from it (any
/// [`SignatureSuite`]; the suite never changes across evolutions).
///
/// No `Clone`; `Debug` shows only public data; seed and key zeroize on drop.
pub struct NodeKeyState {
    epoch: u64,
    seed: MasterSeed,
    sk: HybridSecretKey,
}

impl NodeKeyState {
    /// State for `epoch` derived from `seed` (takes ownership of the seed). `suite` accepts a
    /// [`SignatureSuite`] or a legacy [`crate::keys::SlhParams`].
    pub fn new(seed: MasterSeed, epoch: u64, suite: impl Into<SignatureSuite>) -> Self {
        let sk = HybridSecretKey::from_seed(&seed, suite);
        NodeKeyState { epoch, seed, sk }
    }

    /// Fresh state at epoch 0 from the OS CSPRNG.
    pub fn generate(suite: impl Into<SignatureSuite>) -> Result<Self> {
        Ok(Self::new(MasterSeed::generate()?, 0, suite))
    }

    /// Current epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Signature suite of the key.
    pub fn suite(&self) -> SignatureSuite {
        self.sk.suite()
    }

    /// Public key for the current epoch.
    pub fn public_key(&self) -> &HybridPublicKey {
        self.sk.public_key()
    }

    /// Fingerprint of the current public key.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.sk.public_key().fingerprint()
    }

    /// The current hybrid secret key.
    pub fn secret_key(&self) -> &HybridSecretKey {
        &self.sk
    }

    /// The current master seed (Layer B custody Shamir-shares this). Key material.
    pub fn seed(&self) -> &MasterSeed {
        &self.seed
    }

    /// Hybrid-sign with the current key (hedged, OS randomness).
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<HybridSignature> {
        hybrid::sign(&self.sk, msg, ctx)
    }

    fn next_seed(&self, fresh_entropy: &[u8]) -> MasterSeed {
        ratchet_seed(&self.seed, fresh_entropy, self.epoch)
    }

    /// Derive the next epoch's state without erasing the current one.
    ///
    /// Use this when the old key must still sign something (e.g. the key-set transition) before it
    /// is retired; then call [`NodeKeyState::commit`]. Dropping the returned value aborts the
    /// evolution (its secrets are zeroized).
    pub fn prepare_evolve(&self, fresh_entropy: &[u8]) -> Result<PendingEvolution> {
        let to_epoch = self.epoch.checked_add(1).ok_or(Error::EpochOverflow)?;
        let next = NodeKeyState::new(self.next_seed(fresh_entropy), to_epoch, self.suite());
        let statement = RotationStatement {
            suite: self.suite(),
            from_epoch: self.epoch,
            to_epoch,
            old_fingerprint: self.fingerprint(),
            new_fingerprint: next.fingerprint(),
        };
        Ok(PendingEvolution { next, statement })
    }

    /// Retire this state in favour of `pending`. Consumes (and so zeroizes) the current seed and key.
    ///
    /// Fails closed: if `pending` was not prepared from this state, both are dropped and erased and
    /// [`Error::EvolutionMismatch`] is returned.
    pub fn commit(self, pending: PendingEvolution) -> Result<NodeKeyState> {
        let st = &pending.statement;
        if st.from_epoch != self.epoch || st.old_fingerprint != self.fingerprint() {
            return Err(Error::EvolutionMismatch("pending evolution was not prepared from this state"));
        }
        drop(self);
        Ok(pending.next)
    }

    /// One-shot evolution: derive the next state, erase this one, return the new state and its
    /// rotation statement.
    pub fn evolve(self, fresh_entropy: &[u8]) -> Result<(NodeKeyState, RotationStatement)> {
        let pending = self.prepare_evolve(fresh_entropy)?;
        let statement = pending.statement;
        let next = self.commit(pending)?;
        Ok((next, statement))
    }

    /// [`NodeKeyState::evolve`] with 32 bytes of fresh OS entropy (post-compromise healing).
    pub fn evolve_with_os_entropy(self) -> Result<(NodeKeyState, RotationStatement)> {
        let mut fresh = Zeroizing::new([0u8; 32]);
        SysRng.try_fill_bytes(fresh.as_mut_slice()).map_err(|_| Error::Rng)?;
        self.evolve(fresh.as_slice())
    }
}

impl Zeroize for NodeKeyState {
    fn zeroize(&mut self) {
        self.seed.zeroize();
        self.sk.zeroize();
    }
}

// Both secret fields zeroize themselves on drop (MasterSeed: Drop impl; HybridSecretKey: its
// components' zeroizing Drop impls).
impl ZeroizeOnDrop for NodeKeyState {}

impl fmt::Debug for NodeKeyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeKeyState")
            .field("epoch", &self.epoch)
            .field("suite", &format_args!("{}", self.suite()))
            .field("fingerprint", &to_hex(&self.fingerprint()))
            .field("secrets", &format_args!("<redacted>"))
            .finish()
    }
}

/// The next epoch's state, prepared but not yet committed.
pub struct PendingEvolution {
    next: NodeKeyState,
    statement: RotationStatement,
}

impl PendingEvolution {
    /// The rotation statement to be authorized.
    pub fn statement(&self) -> &RotationStatement {
        &self.statement
    }

    /// The public key the node will use after commit.
    pub fn next_public_key(&self) -> &HybridPublicKey {
        self.next.public_key()
    }
}

impl fmt::Debug for PendingEvolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingEvolution").field("statement", &self.statement).field("next", &self.next).finish()
    }
}

/// Public record of one key evolution: "the key with `old_fingerprint` at `from_epoch` is replaced
/// by the key with `new_fingerprint` at `to_epoch`". Signed by the policy layer, not here.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RotationStatement {
    /// Signature suite of both keys.
    pub suite: SignatureSuite,
    /// Epoch being retired.
    pub from_epoch: u64,
    /// Epoch being entered (`from_epoch + 1`).
    pub to_epoch: u64,
    /// Fingerprint of the retired public key.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_hex::array32"))]
    pub old_fingerprint: [u8; 32],
    /// Fingerprint of the new public key.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_hex::array32"))]
    pub new_fingerprint: [u8; 32],
}

impl RotationStatement {
    /// Canonical encoding: version ‖ suite code ‖ from (LE64) ‖ to (LE64) ‖ old fp ‖ new fp.
    pub fn to_bytes(&self) -> [u8; ROTATION_STATEMENT_LEN] {
        let mut out = [0u8; ROTATION_STATEMENT_LEN];
        out[0] = ROTATION_VERSION;
        out[1] = self.suite.code();
        out[2..10].copy_from_slice(&self.from_epoch.to_le_bytes());
        out[10..18].copy_from_slice(&self.to_epoch.to_le_bytes());
        out[18..50].copy_from_slice(&self.old_fingerprint);
        out[50..82].copy_from_slice(&self.new_fingerprint);
        out
    }

    /// Strict decoding of [`RotationStatement::to_bytes`] (also checks `to = from + 1`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ROTATION_STATEMENT_LEN {
            return Err(Error::LengthMismatch { expected: ROTATION_STATEMENT_LEN, found: bytes.len() });
        }
        if bytes[0] != ROTATION_VERSION {
            return Err(Error::Encoding("unsupported rotation statement version"));
        }
        let suite = SignatureSuite::from_code(bytes[1])?;
        let from_epoch = u64::from_le_bytes(bytes[2..10].try_into().expect("8 bytes"));
        let to_epoch = u64::from_le_bytes(bytes[10..18].try_into().expect("8 bytes"));
        if from_epoch.checked_add(1) != Some(to_epoch) {
            return Err(Error::Encoding("rotation must advance exactly one epoch"));
        }
        Ok(RotationStatement {
            suite,
            from_epoch,
            to_epoch,
            old_fingerprint: bytes[18..50].try_into().expect("32 bytes"),
            new_fingerprint: bytes[50..82].try_into().expect("32 bytes"),
        })
    }

    /// Domain-separated message to sign: `qstate/v1/rotation-statement ‖ 0x00 ‖ to_bytes()`.
    pub fn signing_message(&self) -> Vec<u8> {
        const PURPOSE: &[u8] = b"rotation-statement";
        let mut m = Vec::with_capacity(TAG_PREFIX.len() + PURPOSE.len() + 1 + ROTATION_STATEMENT_LEN);
        m.extend_from_slice(TAG_PREFIX);
        m.extend_from_slice(PURPOSE);
        m.push(0);
        m.extend_from_slice(&self.to_bytes());
        m
    }
}

impl fmt::Debug for RotationStatement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotationStatement")
            .field("suite", &format_args!("{}", self.suite))
            .field("from_epoch", &self.from_epoch)
            .field("to_epoch", &self.to_epoch)
            .field("old_fingerprint", &to_hex(&self.old_fingerprint))
            .field("new_fingerprint", &to_hex(&self.new_fingerprint))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{SlhParams, test_hooks};
    use crate::suite::{MlDsaLevel, SlhDsaParams};
    use subtle::ConstantTimeEq;

    const P: SlhParams = SlhParams::Shake256f;

    fn state(b: u8, epoch: u64) -> NodeKeyState {
        NodeKeyState::new(MasterSeed::from_bytes(&mut [b; 32]), epoch, P)
    }

    #[test]
    fn evolution_is_deterministic_given_entropy() {
        let (a, sa) = state(1, 0).evolve(b"fresh-entropy").unwrap();
        let (b, sb) = state(1, 0).evolve(b"fresh-entropy").unwrap();
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert!(bool::from(a.seed().ct_eq(b.seed())));
        assert_eq!(sa, sb);
        assert_eq!(a.epoch(), 1);
        assert_eq!((sa.from_epoch, sa.to_epoch), (0, 1));
    }

    #[test]
    fn different_epochs_entropy_and_seeds_give_different_keys() {
        let base = state(2, 0);
        let fp0 = base.fingerprint();
        let (e1, _) = base.evolve(b"x").unwrap();
        let (e1_other_epoch, _) = state(2, 5).evolve(b"x").unwrap();
        let (e1_other_entropy, _) = state(2, 0).evolve(b"y").unwrap();
        let (e1_no_entropy, _) = state(2, 0).evolve(b"").unwrap();
        let fps = [
            fp0,
            e1.fingerprint(),
            e1_other_epoch.fingerprint(),
            e1_other_entropy.fingerprint(),
            e1_no_entropy.fingerprint(),
        ];
        for i in 0..fps.len() {
            for j in i + 1..fps.len() {
                assert_ne!(fps[i], fps[j], "keys {i} and {j} collide");
            }
        }
    }

    #[test]
    fn chain_of_epochs_all_distinct_and_linked() {
        let mut s = state(3, 0);
        let mut seen = vec![s.fingerprint()];
        for e in 0..8u64 {
            let old_fp = s.fingerprint();
            let (next, st) = s.evolve(&e.to_le_bytes()).unwrap();
            assert_eq!(st.old_fingerprint, old_fp);
            assert_eq!(st.new_fingerprint, next.fingerprint());
            assert_eq!(st.to_epoch, e + 1);
            assert!(!seen.contains(&next.fingerprint()));
            seen.push(next.fingerprint());
            s = next;
        }
    }

    #[test]
    fn old_seed_is_zeroized_on_evolve() {
        let s = state(4, 0);
        let old_fp = test_hooks::fingerprint(s.seed().expose_secret());
        let _ = test_hooks::take_drops();
        let (next, _) = s.evolve(b"heal").unwrap();
        let drops = test_hooks::take_drops();
        assert!(
            drops.contains(&(old_fp, true)),
            "old seed must be dropped and all-zero after drop; events: {}",
            drops.len()
        );
        // Every recorded drop zeroized its buffer, and the live new seed was not dropped.
        assert!(drops.iter().all(|(_, z)| *z));
        let new_fp = test_hooks::fingerprint(next.seed().expose_secret());
        assert!(!drops.iter().any(|(fp, _)| *fp == new_fp));
    }

    #[test]
    fn prepare_then_commit_keeps_old_key_until_commit() {
        let s = state(5, 7);
        let pending = s.prepare_evolve(b"e").unwrap();
        assert_eq!(pending.statement().from_epoch, 7);
        assert_eq!(pending.statement().new_fingerprint, pending.next_public_key().fingerprint());

        // Old key still signs (e.g. the key-set transition) before commit.
        let msg = pending.statement().signing_message();
        let sig = s.sign(&msg, b"rotation").unwrap();
        assert!(s.public_key().verify(&msg, b"rotation", &sig));

        let old_pk = s.public_key().clone();
        let next = s.commit(pending).unwrap();
        assert_eq!(next.epoch(), 8);
        let sig2 = next.sign(b"after", b"ctx").unwrap();
        assert!(next.public_key().verify(b"after", b"ctx", &sig2));
        assert!(!old_pk.verify(b"after", b"ctx", &sig2));
    }

    #[test]
    fn commit_rejects_foreign_pending() {
        let a = state(6, 0);
        let b = state(7, 0);
        let pending_b = b.prepare_evolve(b"").unwrap();
        let fp_a = test_hooks::fingerprint(a.seed().expose_secret());
        let _ = test_hooks::take_drops();
        assert!(matches!(a.commit(pending_b), Err(Error::EvolutionMismatch(_))));
        // Fail closed: state `a` was consumed and erased.
        assert!(test_hooks::take_drops().contains(&(fp_a, true)));
    }

    #[test]
    fn os_entropy_evolution_is_unpredictable() {
        let (a, _) = state(8, 0).evolve_with_os_entropy().unwrap();
        let (b, _) = state(8, 0).evolve_with_os_entropy().unwrap();
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn rotation_statement_encoding() {
        let (_, st) = state(9, 41).evolve(b"z").unwrap();
        let bytes = st.to_bytes();
        assert_eq!(RotationStatement::from_bytes(&bytes).unwrap(), st);
        assert!(RotationStatement::from_bytes(&bytes[..81]).is_err());
        let mut long = bytes.to_vec();
        long.push(0);
        assert!(RotationStatement::from_bytes(&long).is_err());
        let mut skip = bytes;
        skip[10..18].copy_from_slice(&50u64.to_le_bytes());
        assert!(RotationStatement::from_bytes(&skip).is_err());
        let mut bad_version = bytes;
        bad_version[0] = 0;
        assert!(RotationStatement::from_bytes(&bad_version).is_err());
        assert!(st.signing_message().starts_with(b"qstate/v1/rotation-statement\0"));
        assert_eq!(bytes[1], 1, "default suite keeps the pre-suite parameter id");
        let mut bad_suite = bytes;
        bad_suite[1] = 0;
        assert!(RotationStatement::from_bytes(&bad_suite).is_err());
    }

    #[test]
    fn single_algorithm_suites_evolve_and_keep_their_suite() {
        for suite in
            [SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa65), SignatureSuite::SlhDsaOnly(SlhDsaParams::Sha2_128f)]
        {
            let s = NodeKeyState::new(MasterSeed::from_bytes(&mut [12; 32]), 3, suite);
            let (next, st) = s.evolve(b"fresh").unwrap();
            assert_eq!((next.suite(), st.suite, next.epoch()), (suite, suite, 4));
            assert_eq!(RotationStatement::from_bytes(&st.to_bytes()).unwrap(), st);
            assert_eq!(st.to_bytes()[1], suite.code());
            let sig = next.sign(b"m", b"ctx").unwrap();
            assert!(next.public_key().verify(b"m", b"ctx", &sig));
            // The ratchet is the same function for every suite: same seed, same next seed.
            let other = NodeKeyState::new(MasterSeed::from_bytes(&mut [12; 32]), 3, SignatureSuite::DEFAULT);
            let (other_next, _) = other.evolve(b"fresh").unwrap();
            assert!(bool::from(other_next.seed().ct_eq(next.seed())));
        }
    }

    #[test]
    fn epoch_overflow_is_an_error() {
        let s = state(10, u64::MAX);
        assert!(matches!(s.prepare_evolve(b""), Err(Error::EpochOverflow)));
    }

    #[test]
    fn debug_is_redacted() {
        let s = state(11, 0);
        let d = format!("{s:?}");
        assert!(d.contains("redacted") && d.contains("fingerprint"));
    }
}
