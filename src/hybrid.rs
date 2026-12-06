//! Signatures for every [`SignatureSuite`]. With the default (hybrid) suite every message is signed
//! with ML-DSA-87 (FIPS 204, lattice) **and** SLH-DSA-SHAKE-256f (FIPS 205, hash-based); a signature
//! is valid only if **both** verify. Other hybrid suites pair any ML-DSA level with any SLH-DSA
//! parameter set the same way; single-algorithm suites ([`SignatureSuite::MlDsaOnly`],
//! [`SignatureSuite::SlhDsaOnly`]) produce a signature with only that half and exist as comparison
//! baselines.
//!
//! # Exactly the halves the suite defines
//!
//! A [`HybridSignature`] carries its suite and one byte vector per algorithm; a vector is empty when
//! the suite has no such half. Verification requires the signature's suite to equal the key's suite,
//! every half the suite defines to verify, and every half it does not define to be absent. A
//! single-algorithm signature never satisfies a hybrid key, and a hybrid signature with one half cut
//! off and relabelled as single-algorithm never satisfies the single-algorithm key derived from the
//! same seed, because both halves sign a message that binds the suite code (below).
//!
//! # What the combination claims (default suite)
//!
//! The two halves are **not independent**. Both secret keys are derived from one 32-byte
//! [`crate::keys::MasterSeed`] through SHAKE256, and SLH-DSA's `PK.seed`, itself a SHAKE256 output of
//! that master seed, is published in every [`HybridPublicKey`]. The claim is therefore:
//!
//! * the pair is unforgeable if SLH-DSA-SHAKE-256 is secure (which rests on SHAKE256), **or**
//! * if ML-DSA-87 is secure (Module-LWE/SIS; FIPS 204's own analysis also models SHAKE as a random
//!   oracle) **and** SHAKE256 behaves as a one-way PRF for the shared-seed derivation in
//!   [`crate::keys`], so that no published SLH-DSA value reveals the master seed.
//!
//! SHAKE256 is a common dependency of both branches: a break that inverted the published `PK.seed`
//! would expose the master seed and with it both secret keys. The construction hedges against a
//! failure of the lattice assumptions, not against a failure of SHAKE256. Independent halves would
//! need two independently sampled seeds, which the ratchet and custody layers would then both have
//! to carry (a trade-off recorded in DESIGN.md, not taken). Nothing here proves quantum resistance
//! of the combination beyond what each standard claims.
//!
//! The same reasoning holds for every hybrid suite with its own parameter sets. For SLH-DSA-SHA2
//! suites the SLH-DSA half rests on SHA-256/SHA-512 instead of SHAKE256, but its seeds are still
//! SHAKE256 outputs of the master seed (and `PK.seed` is public), so SHAKE256 behaving as a one-way
//! PRF is needed on both branches. A single-algorithm suite claims what its one standard claims, plus
//! the same derivation assumption.
//!
//! # Erasure caveat for ML-DSA signing (DESIGN.md gaps G3, G4)
//!
//! `ml-dsa` 0.1.2 does not zeroize the per-signature intermediates of signing: the hedging value
//! `rnd` (`raw_sign_randomized`), the private seed `rho''` and the mask vector `y`
//! (`try_raw_sign_mu`) are stack locals that are left in memory (checked in the 0.1.2 source; only
//! the sampling buffers and the key types zeroize). Every signature publishes `z = y + c·s1` and
//! enough to recompute the challenge `c`, so a leftover `y` together with the public `z` gives `c·s1`
//! and, since `c` is almost always invertible mod `q`, the secret vector `s1`; fault-attack work on
//! Dilithium reports that the key part recovered this way suffices to sign arbitrary messages with a
//! modified signing algorithm (Bruinderink and Pessl, TCHES 2018; Ravi et al., AsiaCCS 2019; see
//! `docs/PAPER.md` for the references). Consequences here:
//! zeroizing a key or ratcheting past it does not protect that key's ML-DSA half against a later
//! memory read that finds such residue, so a snapshot taken during or after a signing operation,
//! before the stack is overwritten, must be counted as a compromise of that key epoch's ML-DSA key.
//! It does not reveal the master seed or any later key (`s1` is a SHAKE256 output of the seed), and a
//! hybrid forgery also needs the SLH-DSA half; whether `slh-dsa` 0.2.0 leaves comparable residue has
//! not been examined. Not mitigated in code: scrubbing the stack from safe Rust cannot be verified
//! here, and the fix belongs upstream (zeroize `y`, `rho''` and `rnd` in `ml-dsa`).
//!
//! # Details
//! * FIPS **context strings** (`ctx`, at most 255 bytes) are passed to every algorithm unchanged.
//! * Every half uses **hedged** signing: ML-DSA's 32-byte `rnd` and SLH-DSA's `n`-byte `opt_rand`
//!   come from the RNG (OS CSPRNG by default) and are mixed with the secret key by each algorithm.
//!   The RNG is read in that order (ML-DSA first), so seeded runs of the default suite reproduce the
//!   signatures of the pre-suite releases.
//! * Non-separability: every half signs the same bound message
//!   `qstate/v1/hybrid-sig ‖ 0x00 ‖ version ‖ suite code ‖ len(msg) ‖ msg`, not the raw message, so a
//!   half stripped from a hybrid signature does not verify as a plain single-algorithm signature on
//!   `msg`, nor as a qstate signature of another suite. For the default suite the suite code is 1,
//!   the parameter id the pre-suite releases used, so the bound message is unchanged.
//! * Verification always evaluates both halves (no short-circuit) and combines the results
//!   with `subtle::Choice`.

use core::fmt;

use rand::rngs::SysRng;
use rand_core::TryCryptoRng;
use subtle::Choice;
use zeroize::Zeroizing;

use crate::hash::{TAG_PREFIX, to_hex};
use crate::keys::{HybridPublicKey, HybridSecretKey};
use crate::suite::SignatureSuite;
use crate::{Error, Result};

/// Version byte of the [`HybridSignature`] encoding.
pub const SIGNATURE_VERSION: u8 = 1;
/// Maximum FIPS 204/205 context string length.
pub const MAX_CONTEXT_LEN: usize = 255;

/// A signature of any [`SignatureSuite`]: an ML-DSA signature and/or an SLH-DSA signature over the
/// same bound message (see the module docs).
///
/// Fields are public (they are public data); [`verify`] checks every length itself. A half the suite
/// does not define is an empty vector.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridSignature {
    /// Suite the signature claims; must equal the verifying key's suite.
    pub suite: SignatureSuite,
    /// Encoded ML-DSA signature (4627 bytes for ML-DSA-87), empty for SLH-DSA-only suites.
    pub ml_dsa: Vec<u8>,
    /// Encoded SLH-DSA signature (49 856 bytes for SHAKE-256f, 29 792 for 256s, ...), empty for
    /// ML-DSA-only suites.
    pub slh_dsa: Vec<u8>,
}

impl HybridSignature {
    /// Length of the encoding for a suite: version ‖ suite code ‖ ML-DSA sig ‖ SLH-DSA sig. Accepts a
    /// [`SignatureSuite`] or a legacy [`crate::keys::SlhParams`].
    pub fn encoded_len(suite: impl Into<SignatureSuite>) -> usize {
        suite.into().encoded_signature_len()
    }

    /// Canonical encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.ml_dsa.len() + self.slh_dsa.len());
        out.push(SIGNATURE_VERSION);
        out.push(self.suite.code());
        out.extend_from_slice(&self.ml_dsa);
        out.extend_from_slice(&self.slh_dsa);
        out
    }

    /// Strict decoding: known version and suite code, exact total length for that suite.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 2 {
            return Err(Error::Encoding("hybrid signature shorter than header"));
        }
        if bytes[0] != SIGNATURE_VERSION {
            return Err(Error::Encoding("unsupported hybrid signature version"));
        }
        let suite = SignatureSuite::from_code(bytes[1])?;
        let expected = suite.encoded_signature_len();
        if bytes.len() != expected {
            return Err(Error::LengthMismatch { expected, found: bytes.len() });
        }
        let split = 2 + suite.ml_dsa_signature_len();
        Ok(HybridSignature { suite, ml_dsa: bytes[2..split].to_vec(), slh_dsa: bytes[split..].to_vec() })
    }
}

#[cfg(feature = "serde")]
crate::serde_hex::serde_as_hex_encoding!(HybridSignature, |sig| sig.to_bytes());

impl fmt::Debug for HybridSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let head = |v: &[u8]| to_hex(&v[..v.len().min(8)]);
        f.debug_struct("HybridSignature")
            .field("suite", &format_args!("{}", self.suite))
            .field("ml_dsa", &format_args!("{} bytes, {}..", self.ml_dsa.len(), head(&self.ml_dsa)))
            .field("slh_dsa", &format_args!("{} bytes, {}..", self.slh_dsa.len(), head(&self.slh_dsa)))
            .finish()
    }
}

/// Per-half verification outcome, for diagnostics and research tooling.
///
/// For a half the key's suite defines, the field says whether that half verified. For a half the
/// suite does not define, it says whether the signature correctly leaves it out (no bytes, and a
/// suite label without that half). [`VerifyReport::valid`] is the verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct VerifyReport {
    /// ML-DSA half verified (or correctly absent).
    pub ml_dsa: bool,
    /// SLH-DSA half verified (or correctly absent).
    pub slh_dsa: bool,
}

impl VerifyReport {
    /// The verdict: every half the suite defines verified and no other half is present.
    pub fn valid(&self) -> bool {
        (Choice::from(self.ml_dsa as u8) & Choice::from(self.slh_dsa as u8)).into()
    }
}

/// The message actually given to every algorithm of the suite (see module docs).
fn bound_message(suite: SignatureSuite, msg: &[u8]) -> Vec<u8> {
    const PURPOSE: &[u8] = b"hybrid-sig";
    let mut m = Vec::with_capacity(TAG_PREFIX.len() + PURPOSE.len() + 1 + 2 + 8 + msg.len());
    m.extend_from_slice(TAG_PREFIX);
    m.extend_from_slice(PURPOSE);
    m.push(0);
    m.push(SIGNATURE_VERSION);
    m.push(suite.code());
    m.extend_from_slice(&(msg.len() as u64).to_le_bytes());
    m.extend_from_slice(msg);
    m
}

/// Sign `msg` under context `ctx` with hedged randomness from the OS CSPRNG.
pub fn sign(sk: &HybridSecretKey, msg: &[u8], ctx: &[u8]) -> Result<HybridSignature> {
    sign_with_rng(sk, msg, ctx, &mut SysRng)
}

/// Sign with a caller-supplied CSPRNG (e.g. a seeded generator for reproducible benchmarks).
/// The randomness only hedges: both algorithms also mix in secret key material.
pub fn sign_with_rng<R: TryCryptoRng + ?Sized>(
    sk: &HybridSecretKey,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut R,
) -> Result<HybridSignature> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(Error::ContextTooLong(ctx.len()));
    }
    let inner = sk.inner()?;
    let suite = sk.suite();
    let m = bound_message(suite, msg);

    // ML-DSA, FIPS 204 Algorithm 2 (hedged): `rnd` (32 bytes) is drawn from `rng` first.
    let ml_dsa = match &inner.ml {
        Some(k) => k.sign(&m, ctx, rng)?,
        None => Vec::new(),
    };

    // SLH-DSA, FIPS 205 Algorithm 22 (hedged): `opt_rand` is n fresh bytes (n = 16, 24 or 32).
    let slh_dsa = match &inner.slh {
        Some(k) => {
            let n = k.params().n();
            let mut opt_rand = Zeroizing::new([0u8; 32]);
            rng.try_fill_bytes(&mut opt_rand[..n]).map_err(|_| Error::Rng)?;
            k.sign(&m, ctx, &opt_rand[..n])?
        }
        None => Vec::new(),
    };

    Ok(HybridSignature { suite, ml_dsa, slh_dsa })
}

/// Evaluate every half independently and report each result.
///
/// The signature's suite must equal the key's: a half whose algorithm or parameter set differs from
/// the key's fails, and a half the key's suite does not define must be absent. A half whose
/// structure is invalid (wrong length, undecodable) counts as failed; the other half is still
/// evaluated. A context string over 255 bytes fails both (neither standard defines verification for
/// it).
pub fn verify_report(pk: &HybridPublicKey, msg: &[u8], ctx: &[u8], sig: &HybridSignature) -> VerifyReport {
    if ctx.len() > MAX_CONTEXT_LEN {
        return VerifyReport { ml_dsa: false, slh_dsa: false };
    }
    let suite = pk.suite();
    // The bound message always uses the key's own suite, so a signature made under any other suite
    // (or relabelled) does not verify even where the two suites share a key half.
    let m = bound_message(suite, msg);

    let ml_ok = sig.suite.ml_dsa() == suite.ml_dsa()
        && match pk.ml() {
            Some(vk) => sig.ml_dsa.len() == suite.ml_dsa_signature_len() && vk.verify(&m, ctx, &sig.ml_dsa),
            None => sig.ml_dsa.is_empty(),
        };

    let slh_ok = sig.suite.slh_dsa() == suite.slh_dsa()
        && match pk.slh() {
            Some(vk) => sig.slh_dsa.len() == suite.slh_dsa_signature_len() && vk.verify(&m, ctx, &sig.slh_dsa),
            None => sig.slh_dsa.is_empty(),
        };

    VerifyReport { ml_dsa: ml_ok, slh_dsa: slh_ok }
}

/// Verification: true iff every half the key's suite defines verifies (both ML-DSA and SLH-DSA for
/// hybrid suites) and no other half is present. Both halves are always evaluated.
pub fn verify(pk: &HybridPublicKey, msg: &[u8], ctx: &[u8], sig: &HybridSignature) -> bool {
    verify_report(pk, msg, ctx, sig).valid()
}

impl HybridSecretKey {
    /// Shorthand for [`sign`].
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<HybridSignature> {
        sign(self, msg, ctx)
    }
}

impl HybridPublicKey {
    /// Shorthand for [`verify`].
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &HybridSignature) -> bool {
        verify(self, msg, ctx, sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{ML_DSA_87_SIG_LEN, MasterSeed, SLH_SHAKE_256F_SIG_LEN, SLH_SHAKE_256S_SIG_LEN, SlhParams};
    use crate::suite::{MlDsaLevel, SlhDsaParams};
    use rand::rngs::ChaCha20Rng;
    use rand_core::SeedableRng;
    use zeroize::Zeroize;

    const CTX: &[u8] = b"qstate-test";
    const MSG: &[u8] = b"transfer 10 units from A to B";

    fn key(b: u8, suite: impl Into<SignatureSuite>) -> HybridSecretKey {
        HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [b; 32]), suite)
    }

    /// Keygen, sign, verify, tamper and encoding checks for one suite. `cases` messages are signed
    /// (keep it at 1 for the slow SLH-DSA `s` parameter sets).
    fn round_trip(suite: SignatureSuite, tag: u8, cases: usize) {
        let sk = key(tag, suite);
        let pk = sk.public_key();
        assert_eq!(pk.suite(), suite);
        for c in 0..cases {
            let msg = [MSG, &[c as u8]].concat();
            let sig = sign(&sk, &msg, CTX).unwrap();
            assert_eq!(sig.suite, suite);
            assert_eq!(sig.ml_dsa.len(), suite.ml_dsa_signature_len(), "{suite}");
            assert_eq!(sig.slh_dsa.len(), suite.slh_dsa_signature_len(), "{suite}");
            assert_eq!(verify_report(pk, &msg, CTX, &sig), VerifyReport { ml_dsa: true, slh_dsa: true }, "{suite}");
            assert!(pk.verify(&msg, CTX, &sig));

            // Encoding round trip (also through a lazily decoded public key).
            let enc = sig.to_bytes();
            assert_eq!(enc.len(), suite.encoded_signature_len());
            assert_eq!(enc.len(), HybridSignature::encoded_len(suite));
            let dec = HybridSignature::from_bytes(&enc).unwrap();
            assert_eq!(dec, sig);
            let pk2 = HybridPublicKey::from_bytes(pk.as_bytes()).unwrap();
            assert!(verify(&pk2, &msg, CTX, &dec), "{suite}");

            // Wrong message and wrong context fail every present half.
            let none = VerifyReport { ml_dsa: suite.ml_dsa().is_none(), slh_dsa: suite.slh_dsa().is_none() };
            assert_eq!(verify_report(pk, MSG, CTX, &sig), none, "{suite}");
            assert_eq!(verify_report(pk, &msg, b"other-ctx", &sig), none, "{suite}");

            // A flipped bit in either present half is detected, and only in that half.
            if !sig.ml_dsa.is_empty() {
                let mut bad = sig.clone();
                bad.ml_dsa[7] ^= 0x01;
                let r = verify_report(pk, &msg, CTX, &bad);
                assert!(!r.ml_dsa && r.slh_dsa && !r.valid(), "{suite}");
            }
            if !sig.slh_dsa.is_empty() {
                let mut bad = sig.clone();
                let last = bad.slh_dsa.len() - 1;
                bad.slh_dsa[last] ^= 0x80;
                let r = verify_report(pk, &msg, CTX, &bad);
                assert!(r.ml_dsa && !r.slh_dsa && !r.valid(), "{suite}");
            }
            // A half the suite does not define must be absent.
            let mut extra = sig.clone();
            if extra.ml_dsa.is_empty() {
                extra.ml_dsa = vec![0; 2420];
            } else if extra.slh_dsa.is_empty() {
                extra.slh_dsa = vec![0; 7856];
            }
            if extra != sig {
                assert!(!verify(pk, &msg, CTX, &extra), "{suite}");
            }
        }
        // Strict decoding.
        let enc = sign(&sk, MSG, CTX).unwrap().to_bytes();
        assert!(HybridSignature::from_bytes(&enc[..enc.len() - 1]).is_err());
        let mut long = enc.clone();
        long.push(0);
        assert!(HybridSignature::from_bytes(&long).is_err());
        let mut bad_version = enc.clone();
        bad_version[0] = 2;
        assert!(HybridSignature::from_bytes(&bad_version).is_err());
    }

    fn suites_where(f: impl Fn(&SignatureSuite) -> bool) -> Vec<SignatureSuite> {
        SignatureSuite::list_all().iter().copied().filter(f).collect()
    }

    #[test]
    fn every_ml_dsa_only_suite_round_trips() {
        for (i, s) in suites_where(|s| s.slh_dsa().is_none()).into_iter().enumerate() {
            round_trip(s, 100 + i as u8, 3);
        }
    }

    #[test]
    fn every_fast_slh_dsa_suite_round_trips() {
        let fast = suites_where(|s| s.slh_dsa().is_some_and(|p| p.is_fast()));
        assert_eq!(fast.len(), 24);
        for (i, s) in fast.into_iter().enumerate() {
            round_trip(s, 110 + i as u8, 2);
        }
    }

    /// The `s` (small) SLH-DSA parameter sets sign slowly: one message each.
    #[test]
    fn every_small_slh_dsa_suite_round_trips_once() {
        let small = suites_where(|s| s.slh_dsa().is_some_and(|p| !p.is_fast()));
        assert_eq!(small.len(), 24);
        for (i, s) in small.into_iter().enumerate() {
            round_trip(s, 140 + i as u8, 1);
        }
    }

    #[test]
    fn signatures_never_cross_suites() {
        // One seed, five suites that share key halves with the default suite (same ML-DSA-87 key or
        // same SLH-DSA-SHAKE-256f key), plus one with the same lengths (SHA2-256f).
        let seed = 21;
        let hybrid = key(seed, SignatureSuite::DEFAULT);
        let ml_only = key(seed, SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa87));
        let slh_only = key(seed, SignatureSuite::SlhDsaOnly(SlhDsaParams::Shake256f));
        let sha2 = key(seed, SignatureSuite::Hybrid { ml_dsa: MlDsaLevel::MlDsa87, slh_dsa: SlhDsaParams::Sha2_256f });
        let keys = [&hybrid, &ml_only, &slh_only, &sha2];
        let sigs: Vec<HybridSignature> = keys.iter().map(|k| sign(k, MSG, CTX).unwrap()).collect();
        for (i, k) in keys.iter().enumerate() {
            for (j, sig) in sigs.iter().enumerate() {
                assert_eq!(verify(k.public_key(), MSG, CTX, sig), i == j, "key {i} signature {j}");
            }
        }

        // Strip the SLH-DSA half off a hybrid signature and relabel it as ML-DSA-87-only: the
        // ML-DSA-only key derived from the same seed has the same ML-DSA verifying key, but the bound
        // message differs (suite code), so it is rejected.
        assert_eq!(hybrid.public_key().ml_dsa_bytes(), ml_only.public_key().ml_dsa_bytes());
        let stripped = HybridSignature { suite: ml_only.suite(), ml_dsa: sigs[0].ml_dsa.clone(), slh_dsa: vec![] };
        assert!(!verify(ml_only.public_key(), MSG, CTX, &stripped));
        let stripped = HybridSignature { suite: slh_only.suite(), ml_dsa: vec![], slh_dsa: sigs[0].slh_dsa.clone() };
        assert!(!verify(slh_only.public_key(), MSG, CTX, &stripped));
        // Conversely, an ML-DSA-only signature padded with the hybrid's SLH half does not verify as
        // hybrid (its ML-DSA half was bound to the ML-DSA-only suite code).
        let glued =
            HybridSignature { suite: hybrid.suite(), ml_dsa: sigs[1].ml_dsa.clone(), slh_dsa: sigs[0].slh_dsa.clone() };
        let r = verify_report(hybrid.public_key(), MSG, CTX, &glued);
        assert!(!r.ml_dsa && r.slh_dsa);
        // Relabelling the suite of a valid signature always fails.
        for &other in SignatureSuite::list_all() {
            if other != SignatureSuite::DEFAULT {
                let mut relabeled = sigs[0].clone();
                relabeled.suite = other;
                assert!(!verify(hybrid.public_key(), MSG, CTX, &relabeled), "{other}");
            }
        }
        // Encoded relabelling to a same-length suite decodes structurally and then fails to verify.
        let mut enc = sigs[0].to_bytes();
        enc[1] = sha2.suite().code();
        let dec = HybridSignature::from_bytes(&enc).unwrap();
        assert!(!verify(hybrid.public_key(), MSG, CTX, &dec) && !verify(sha2.public_key(), MSG, CTX, &dec));
    }

    #[test]
    fn default_suite_output_is_unchanged_by_the_suite_generalization() {
        // The bound message of the default suite is the pre-suite one (parameter id 1).
        let m = bound_message(SignatureSuite::DEFAULT, b"m");
        assert_eq!(&m[..21], b"qstate/v1/hybrid-sig\0");
        assert_eq!(&m[21..23], &[SIGNATURE_VERSION, 1]);
        // Seeded signing draws ML-DSA randomness first, then 32 bytes of SLH-DSA randomness, so the
        // same seed gives the same signature through the legacy and the suite API.
        let a = sign_with_rng(&key(30, SlhParams::Shake256f), MSG, CTX, &mut ChaCha20Rng::from_seed([5; 32])).unwrap();
        let b =
            sign_with_rng(&key(30, SignatureSuite::DEFAULT), MSG, CTX, &mut ChaCha20Rng::from_seed([5; 32])).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.to_bytes()[1], 1);
    }

    #[test]
    fn sign_verify_roundtrip_256f() {
        let sk = key(1, SlhParams::Shake256f);
        let sig = sign(&sk, MSG, CTX).unwrap();
        assert_eq!(sig.ml_dsa.len(), ML_DSA_87_SIG_LEN);
        assert_eq!(sig.slh_dsa.len(), SLH_SHAKE_256F_SIG_LEN);
        let r = verify_report(sk.public_key(), MSG, CTX, &sig);
        assert_eq!(r, VerifyReport { ml_dsa: true, slh_dsa: true });
        assert!(sk.public_key().verify(MSG, CTX, &sig));
        // Empty context and empty message are fine.
        let sig2 = sk.sign(b"", b"").unwrap();
        assert!(verify(sk.public_key(), b"", b"", &sig2));
    }

    #[test]
    fn sign_verify_roundtrip_256s() {
        let sk = key(2, SlhParams::Shake256s);
        let sig = sign(&sk, MSG, CTX).unwrap();
        assert_eq!(sig.slh_dsa.len(), SLH_SHAKE_256S_SIG_LEN);
        assert!(verify(sk.public_key(), MSG, CTX, &sig));
        let enc = sig.to_bytes();
        assert_eq!(enc.len(), HybridSignature::encoded_len(SlhParams::Shake256s));
        assert_eq!(HybridSignature::from_bytes(&enc).unwrap(), sig);
    }

    #[test]
    fn tampering_each_half_is_detected_independently() {
        let sk = key(3, SlhParams::Shake256f);
        let pk = sk.public_key();
        let sig = sign(&sk, MSG, CTX).unwrap();

        for pos in [0usize, 100, ML_DSA_87_SIG_LEN - 1] {
            let mut bad = sig.clone();
            bad.ml_dsa[pos] ^= 0x01;
            let r = verify_report(pk, MSG, CTX, &bad);
            assert!(!r.ml_dsa, "ML-DSA byte {pos}");
            assert!(r.slh_dsa, "SLH half still evaluated and valid");
            assert!(!r.valid());
        }
        for pos in [0usize, 1000, SLH_SHAKE_256F_SIG_LEN - 1] {
            let mut bad = sig.clone();
            bad.slh_dsa[pos] ^= 0x80;
            let r = verify_report(pk, MSG, CTX, &bad);
            assert!(r.ml_dsa, "ML half still evaluated and valid");
            assert!(!r.slh_dsa, "SLH-DSA byte {pos}");
            assert!(!verify(pk, MSG, CTX, &bad));
        }
        // Truncated halves fail structurally, without panicking.
        let mut short = sig.clone();
        short.ml_dsa.pop();
        assert!(!verify_report(pk, MSG, CTX, &short).ml_dsa);
        let mut short = sig.clone();
        short.slh_dsa.truncate(10);
        assert!(!verify_report(pk, MSG, CTX, &short).slh_dsa);
        // Swapping in halves from another signature of the same key/message is fine for each half
        // individually (each is a valid signature), so mixing two valid signatures verifies.
        let other = sign(&sk, MSG, CTX).unwrap();
        let mixed = HybridSignature { suite: sig.suite, ml_dsa: sig.ml_dsa.clone(), slh_dsa: other.slh_dsa };
        assert!(verify(pk, MSG, CTX, &mixed));
    }

    #[test]
    fn wrong_message_ctx_key_and_params_fail() {
        let sk = key(4, SlhParams::Shake256f);
        let pk = sk.public_key();
        let sig = sign(&sk, MSG, CTX).unwrap();
        assert_eq!(verify_report(pk, b"transfer 99 units", CTX, &sig), VerifyReport { ml_dsa: false, slh_dsa: false });
        assert_eq!(verify_report(pk, MSG, b"other-ctx", &sig), VerifyReport { ml_dsa: false, slh_dsa: false });
        assert_eq!(verify_report(pk, MSG, b"", &sig), VerifyReport { ml_dsa: false, slh_dsa: false });

        let other = key(5, SlhParams::Shake256f);
        assert_eq!(verify_report(other.public_key(), MSG, CTX, &sig), VerifyReport { ml_dsa: false, slh_dsa: false });

        // Same seed, other SLH parameter set: different key, different bound message.
        let other_params = key(4, SlhParams::Shake256s);
        assert!(!verify(other_params.public_key(), MSG, CTX, &sig));
        let mut relabeled = sig.clone();
        relabeled.suite = SlhParams::Shake256s.into();
        assert!(!verify(pk, MSG, CTX, &relabeled));
    }

    #[test]
    fn stripped_half_is_not_a_plain_signature_on_msg() {
        // Re-derive the bare ML-DSA verifying key and check the ML half against the raw message.
        let sk = key(6, SlhParams::Shake256f);
        let sig = sign(&sk, MSG, CTX).unwrap();
        let vk = sk.inner().unwrap().ml.as_ref().unwrap().verifying_key();
        assert!(!vk.verify(MSG, CTX, &sig.ml_dsa));
        assert!(vk.verify(&bound_message(SignatureSuite::DEFAULT, MSG), CTX, &sig.ml_dsa));
    }

    #[test]
    fn context_length_limit() {
        let sk = key(7, SlhParams::Shake256f);
        let long = [0u8; 256];
        assert_eq!(sign(&sk, MSG, &long).unwrap_err(), Error::ContextTooLong(256));
        let max = [1u8; 255];
        let sig = sign(&sk, MSG, &max).unwrap();
        assert!(verify(sk.public_key(), MSG, &max, &sig));
        assert!(!verify(sk.public_key(), MSG, &long, &sig));
    }

    #[test]
    fn hedged_signatures_differ() {
        let sk = key(8, SlhParams::Shake256f);
        let a = sign(&sk, MSG, CTX).unwrap();
        let b = sign(&sk, MSG, CTX).unwrap();
        assert_ne!(a.ml_dsa, b.ml_dsa);
        assert_ne!(a.slh_dsa, b.slh_dsa);
        assert!(verify(sk.public_key(), MSG, CTX, &a) && verify(sk.public_key(), MSG, CTX, &b));
    }

    #[test]
    fn signature_encoding_is_strict() {
        let sk = key(9, SlhParams::Shake256f);
        let sig = sign(&sk, MSG, CTX).unwrap();
        let enc = sig.to_bytes();
        assert_eq!(enc.len(), HybridSignature::encoded_len(SlhParams::Shake256f));
        let dec = HybridSignature::from_bytes(&enc).unwrap();
        assert_eq!(dec, sig);
        assert!(verify(sk.public_key(), MSG, CTX, &dec));

        assert!(HybridSignature::from_bytes(&[]).is_err());
        assert!(HybridSignature::from_bytes(&enc[..1]).is_err());
        assert!(HybridSignature::from_bytes(&enc[..enc.len() - 1]).is_err());
        let mut long = enc.clone();
        long.push(0);
        assert!(HybridSignature::from_bytes(&long).is_err());
        let mut bad_version = enc.clone();
        bad_version[0] = 2;
        assert!(HybridSignature::from_bytes(&bad_version).is_err());
        for bad_code in [0u8, 0x0D, 0x3F, 0x43, 0x80, 0x8D, 0xFF] {
            let mut bad_params = enc.clone();
            bad_params[1] = bad_code;
            assert!(HybridSignature::from_bytes(&bad_params).is_err(), "{bad_code:#04x}");
        }
        // A 256f-length body labelled 256s is the wrong length for 256s.
        let mut wrong_label = enc.clone();
        wrong_label[1] = SlhParams::Shake256s.id();
        assert!(matches!(HybridSignature::from_bytes(&wrong_label), Err(Error::LengthMismatch { .. })));
    }

    #[test]
    fn erased_key_cannot_sign() {
        for suite in [SignatureSuite::DEFAULT, SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa44)] {
            let mut sk = key(10, suite);
            sk.zeroize();
            assert_eq!(sign(&sk, MSG, CTX).unwrap_err(), Error::KeyErased);
        }
    }

    #[test]
    fn debug_shows_lengths_only() {
        let sk = key(11, SlhParams::Shake256f);
        let sig = sign(&sk, MSG, CTX).unwrap();
        let d = format!("{sig:?}");
        assert!(d.contains("4627 bytes") && d.contains("mldsa87+slh-shake-256f"));
        assert!(d.len() < 300);
    }
}
