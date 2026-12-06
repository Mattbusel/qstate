//! Key material for every [`SignatureSuite`], derived from one 32-byte [`MasterSeed`].
//!
//! A key holds the halves its suite defines: ML-DSA (FIPS 204, levels 44/65/87), SLH-DSA (FIPS 205,
//! SHAKE or SHA2, 128/192/256, `s` or `f`), or both. The type names keep the word "hybrid" because
//! the default suite ([`SignatureSuite::DEFAULT`], ML-DSA-87 + SLH-DSA-SHAKE-256f) is hybrid; the
//! single-algorithm suites exist as baselines for comparisons.
//!
//! Derivation (all SHAKE256, domain-separated per DESIGN.md rule 5; `alg` is the FIPS name of the
//! parameter set, e.g. `ML-DSA-87` or `SLH-DSA-SHA2-128s`, as a length-prefixed field, so different
//! parameter sets never share key material):
//!
//! | output | tag | FIPS input |
//! |---|---|---|
//! | `xi` (32 B) | `qstate/v1/mldsa-xi` | `ML-DSA.KeyGen_internal(xi)` (FIPS 204 Alg. 6) |
//! | `SK.seed` (`n` B) | `qstate/v1/slh-sk-seed` | `slh_keygen_internal` (FIPS 205 Alg. 18) |
//! | `SK.prf` (`n` B) | `qstate/v1/slh-sk-prf` | same |
//! | `PK.seed` (`n` B) | `qstate/v1/slh-pk-seed` | same |
//!
//! `n` is 16, 24 or 32 bytes ([`SlhDsaParams::n`]); the first `n` bytes of the 32-byte SHAKE256
//! output are used (a SHAKE256 output truncated to `n` bytes is the SHAKE256 output of length `n`).
//! For the default suite the derivation is unchanged from the pre-suite releases, so the same seed
//! still yields the same keys. Two suites that share a parameter set derive the same half from one
//! seed (e.g. ML-DSA-87 alone and ML-DSA-87 + SLH-DSA-SHAKE-256f); signatures still never transfer
//! between suites because every signature binds the suite code (see [`crate::hybrid`]).
//!
//! The signature algorithms themselves are the RustCrypto `ml-dsa` 0.1.2 and `slh-dsa` 0.2.0
//! implementations; this module only derives seeds and wraps the key types (enum dispatch over the
//! parameter sets).

use core::fmt;
use std::sync::OnceLock;

use ml_dsa::signature::Keypair;
use rand::rngs::SysRng;
use rand_core::TryCryptoRng;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::hash::{sha3_256_ds, shake256_ds_secret32, to_hex};
use crate::suite::{MlDsaLevel, SignatureSuite, SlhDsaParams};
use crate::{Error, Result};

/// Master seed length in bytes.
pub const SEED_LEN: usize = 32;
/// Encoded ML-DSA-87 verifying key length (FIPS 204 Table 2).
pub const ML_DSA_87_VK_LEN: usize = 2592;
/// Encoded ML-DSA-87 signature length (FIPS 204 Table 2).
pub const ML_DSA_87_SIG_LEN: usize = 4627;
/// Encoded SLH-DSA-SHAKE-256{s,f} verifying key length (2n, n = 32).
pub const SLH_256_VK_LEN: usize = 64;
/// SLH-DSA-SHAKE-256f signature length (FIPS 205 Table 2).
pub const SLH_SHAKE_256F_SIG_LEN: usize = 49856;
/// SLH-DSA-SHAKE-256s signature length (FIPS 205 Table 2).
pub const SLH_SHAKE_256S_SIG_LEN: usize = 29792;
/// Version byte of the [`HybridPublicKey`] encoding.
pub const PUBLIC_KEY_VERSION: u8 = 1;
/// Length of an encoded [`HybridPublicKey`] of the default suite (ML-DSA-87 + SLH-DSA-SHAKE-256f or
/// 256s): version ‖ suite code ‖ ML-DSA vk ‖ SLH-DSA vk. Other suites:
/// [`SignatureSuite::encoded_public_key_len`].
pub const PUBLIC_KEY_LEN: usize = 2 + ML_DSA_87_VK_LEN + SLH_256_VK_LEN;

/// The two hybrid suites of the pre-suite API: an SLH-DSA-SHAKE-256 parameter set paired with
/// ML-DSA-87 (both NIST category 5).
///
/// Kept so existing code keeps compiling: every function that takes a suite takes
/// `impl Into<SignatureSuite>`, and `SlhParams::Shake256f` converts to
/// `SignatureSuite::Hybrid { ml_dsa: MlDsa87, slh_dsa: Shake256f }`. New code should use
/// [`SignatureSuite`] directly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SlhParams {
    /// ML-DSA-87 + SLH-DSA-SHAKE-256f: faster signing, 49 856-byte SLH-DSA signatures (default).
    #[default]
    Shake256f,
    /// ML-DSA-87 + SLH-DSA-SHAKE-256s: smaller 29 792-byte SLH-DSA signatures, much slower signing.
    Shake256s,
}

impl SlhParams {
    /// Wire identifier (equal to the suite code, [`SignatureSuite::code`]).
    pub const fn id(self) -> u8 {
        self.suite().code()
    }

    /// Parse a wire identifier (1 or 2).
    pub fn from_id(id: u8) -> Result<Self> {
        match id {
            1 => Ok(SlhParams::Shake256f),
            2 => Ok(SlhParams::Shake256s),
            _ => Err(Error::Encoding("unknown SLH-DSA parameter set id")),
        }
    }

    /// FIPS 205 name of the SLH-DSA half.
    pub const fn name(self) -> &'static str {
        self.slh_dsa().name()
    }

    /// SLH-DSA signature length in bytes.
    pub const fn signature_len(self) -> usize {
        self.slh_dsa().signature_len()
    }

    /// The SLH-DSA parameter set.
    pub const fn slh_dsa(self) -> SlhDsaParams {
        match self {
            SlhParams::Shake256f => SlhDsaParams::Shake256f,
            SlhParams::Shake256s => SlhDsaParams::Shake256s,
        }
    }

    /// The full suite: ML-DSA-87 + this SLH-DSA parameter set.
    pub const fn suite(self) -> SignatureSuite {
        SignatureSuite::Hybrid { ml_dsa: MlDsaLevel::MlDsa87, slh_dsa: self.slh_dsa() }
    }
}

impl From<SlhParams> for SignatureSuite {
    fn from(p: SlhParams) -> Self {
        p.suite()
    }
}

// ---------------------------------------------------------------------------------------------
// MasterSeed
// ---------------------------------------------------------------------------------------------

/// 32 bytes of root key material from which a node's whole hybrid key is derived.
///
/// Heap-allocated so moving a `MasterSeed` moves a pointer, not the secret bytes (fewer stale
/// stack copies; erasure is still best effort, gap G3). Zeroized on drop, redacted `Debug`,
/// constant-time equality, no `Clone`.
pub struct MasterSeed(Box<[u8; SEED_LEN]>);

impl MasterSeed {
    /// Fresh seed from the operating system CSPRNG.
    pub fn generate() -> Result<Self> {
        Self::from_rng(&mut SysRng)
    }

    /// Fresh seed from a caller-supplied cryptographically secure RNG.
    pub fn from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self> {
        let mut b = Box::new([0u8; SEED_LEN]);
        rng.try_fill_bytes(b.as_mut_slice()).map_err(|_| Error::Rng)?;
        Ok(MasterSeed(b))
    }

    /// Take the bytes from `bytes` and zeroize the caller's buffer.
    pub fn from_bytes(bytes: &mut [u8; SEED_LEN]) -> Self {
        let mut b = Box::new([0u8; SEED_LEN]);
        b.copy_from_slice(bytes);
        bytes.zeroize();
        MasterSeed(b)
    }

    /// Copy a seed out of a slice (e.g. a Shamir reconstruction); the caller zeroizes the source.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SEED_LEN {
            return Err(Error::LengthMismatch { expected: SEED_LEN, found: bytes.len() });
        }
        let mut b = Box::new([0u8; SEED_LEN]);
        b.copy_from_slice(bytes);
        Ok(MasterSeed(b))
    }

    /// Borrow the raw seed (needed to Shamir-share it for Layer B custody). Key material.
    pub fn expose_secret(&self) -> &[u8; SEED_LEN] {
        &self.0
    }

    /// Domain-separated 32-byte sub-key: SHAKE256(`qstate/v1/<purpose>` ‖ fields… ‖ seed).
    pub(crate) fn derive(&self, purpose: &str, fields: &[&[u8]]) -> Zeroizing<[u8; 32]> {
        let mut all: Vec<&[u8]> = Vec::with_capacity(fields.len() + 1);
        all.extend_from_slice(fields);
        all.push(self.0.as_slice());
        shake256_ds_secret32(purpose, &all)
    }
}

impl Zeroize for MasterSeed {
    fn zeroize(&mut self) {
        self.0.as_mut().zeroize();
    }
}

impl Drop for MasterSeed {
    fn drop(&mut self) {
        #[cfg(test)]
        let fp = test_hooks::fingerprint(&self.0);
        self.0.as_mut().zeroize();
        #[cfg(test)]
        test_hooks::record_drop(fp, self.0.iter().all(|b| *b == 0));
    }
}

impl ZeroizeOnDrop for MasterSeed {}

impl ConstantTimeEq for MasterSeed {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.as_slice().ct_eq(other.0.as_slice())
    }
}

impl fmt::Debug for MasterSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterSeed(<redacted>)")
    }
}

/// Test-only observation of `MasterSeed` drops, used to show that evolving a key state really
/// erases the previous seed. It records a hash of the seed taken just before zeroization and
/// whether the buffer was all-zero afterwards; no raw secret bytes are copied and no `unsafe`
/// memory peeking is involved.
#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::RefCell;

    thread_local! {
        static DROPS: RefCell<Vec<([u8; 32], bool)>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn fingerprint(seed: &[u8; 32]) -> [u8; 32] {
        crate::hash::sha3_256_ds("test/seed-drop", &[seed])
    }

    pub(crate) fn record_drop(fp: [u8; 32], zeroed: bool) {
        DROPS.with(|d| d.borrow_mut().push((fp, zeroed)));
    }

    /// Drain the drop events recorded on this thread.
    pub(crate) fn take_drops() -> Vec<([u8; 32], bool)> {
        DROPS.with(|d| core::mem::take(&mut *d.borrow_mut()))
    }
}

// ---------------------------------------------------------------------------------------------
// Enum dispatch over the ML-DSA and SLH-DSA parameter sets
// ---------------------------------------------------------------------------------------------

/// Defines `MlSigningKey` / `MlVerifyingKey` with one variant per ML-DSA level. Variant names equal
/// both the [`MlDsaLevel`] variants and the `ml_dsa` parameter types.
macro_rules! ml_dsa_keys {
    ($($v:ident),* $(,)?) => {
        /// ML-DSA signing key of any level (zeroizes itself on drop: `ml-dsa` `zeroize` feature).
        pub(crate) enum MlSigningKey {
            $($v(ml_dsa::SigningKey<ml_dsa::$v>),)*
        }

        /// Decoded ML-DSA verifying key of any level (caches the expanded public matrix).
        #[derive(Clone)]
        pub(crate) enum MlVerifyingKey {
            $($v(ml_dsa::VerifyingKey<ml_dsa::$v>),)*
        }

        impl MlSigningKey {
            /// `ML-DSA.KeyGen_internal(xi)` (FIPS 204 Algorithm 6).
            fn from_seed(level: MlDsaLevel, xi: &ml_dsa::Seed) -> (Self, MlVerifyingKey) {
                match level {
                    $(MlDsaLevel::$v => {
                        let k = ml_dsa::SigningKey::<ml_dsa::$v>::from_seed(xi);
                        let vk = MlVerifyingKey::$v(k.verifying_key());
                        (MlSigningKey::$v(k), vk)
                    })*
                }
            }

            /// Hedged signing with a context string, FIPS 204 Algorithm 2: `rnd` (32 bytes) comes from
            /// `rng`. `expanded_key()` is the only route in ml-dsa 0.1.2 from a seed-based key to
            /// context-string signing with caller randomness.
            pub(crate) fn sign<R: TryCryptoRng + ?Sized>(&self, m: &[u8], ctx: &[u8], rng: &mut R) -> Result<Vec<u8>> {
                let sig = match self {
                    $(MlSigningKey::$v(k) => k.expanded_key().sign_randomized(m, ctx, rng).map(|s| s.encode().to_vec()),)*
                };
                sig.map_err(|_| Error::Signing("ML-DSA (rng failure or rejection-sampling bound)"))
            }

            /// The 32-byte `xi` seed (secret).
            fn seed(&self) -> &ml_dsa::Seed {
                match self {
                    $(MlSigningKey::$v(k) => k.as_seed(),)*
                }
            }

            /// Level of this key.
            fn level(&self) -> MlDsaLevel {
                match self {
                    $(MlSigningKey::$v(_) => MlDsaLevel::$v,)*
                }
            }

            /// The matching verifying key, freshly derived (tests).
            #[cfg(test)]
            pub(crate) fn verifying_key(&self) -> MlVerifyingKey {
                match self {
                    $(MlSigningKey::$v(k) => MlVerifyingKey::$v(k.verifying_key()),)*
                }
            }
        }

        impl MlVerifyingKey {
            /// FIPS 204 `pkDecode`; `bytes` must have the level's exact length (checked by callers).
            fn decode(level: MlDsaLevel, bytes: &[u8]) -> Self {
                match level {
                    $(MlDsaLevel::$v => {
                        let enc = ml_dsa::EncodedVerifyingKey::<ml_dsa::$v>::try_from(bytes)
                            .expect("length fixed at construction");
                        MlVerifyingKey::$v(ml_dsa::VerifyingKey::<ml_dsa::$v>::decode(&enc))
                    })*
                }
            }

            /// FIPS 204 `pkEncode`.
            #[cfg(test)]
            pub(crate) fn encode(&self) -> Vec<u8> {
                let mut out = Vec::new();
                self.extend_encoding(&mut out);
                out
            }

            /// Append FIPS 204 `pkEncode` to `out` (no intermediate heap buffer).
            fn extend_encoding(&self, out: &mut Vec<u8>) {
                match self {
                    $(MlVerifyingKey::$v(vk) => out.extend_from_slice(vk.encode().as_slice()),)*
                }
            }

            /// FIPS 204 verification with a context string; a structurally invalid signature is false.
            pub(crate) fn verify(&self, m: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
                match self {
                    $(MlVerifyingKey::$v(vk) => ml_dsa::Signature::<ml_dsa::$v>::try_from(sig)
                        .is_ok_and(|s| vk.verify_with_context(m, ctx, &s)),)*
                }
            }
        }
    };
}

ml_dsa_keys!(MlDsa44, MlDsa65, MlDsa87);

/// Defines `SlhSigningKey` / `SlhVerifyingKey` with one variant per SLH-DSA parameter set. Variant
/// names equal both the [`SlhDsaParams`] variants and the `slh_dsa` parameter types.
macro_rules! slh_dsa_keys {
    ($($v:ident),* $(,)?) => {
        /// SLH-DSA signing key of any parameter set (zeroizes itself on drop: `slh-dsa` `zeroize`
        /// feature). Never print or compare the raw `slh_dsa` type: its derived `Debug` prints the
        /// secret seeds and its `PartialEq` is not constant-time.
        pub(crate) enum SlhSigningKey {
            $($v(slh_dsa::SigningKey<slh_dsa::$v>),)*
        }

        /// SLH-DSA verifying key of any parameter set.
        #[derive(Clone)]
        pub(crate) enum SlhVerifyingKey {
            $($v(slh_dsa::VerifyingKey<slh_dsa::$v>),)*
        }

        impl SlhSigningKey {
            /// `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` (FIPS 205 Algorithm 18); each seed
            /// must be exactly `n` bytes.
            fn from_seeds(p: SlhDsaParams, sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> (Self, SlhVerifyingKey) {
                match p {
                    $(SlhDsaParams::$v => {
                        let k = slh_dsa::SigningKey::<slh_dsa::$v>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
                        let vk = SlhVerifyingKey::$v(k.as_ref().clone());
                        (SlhSigningKey::$v(k), vk)
                    })*
                }
            }

            /// Parameter set of this key.
            pub(crate) fn params(&self) -> SlhDsaParams {
                match self {
                    $(SlhSigningKey::$v(_) => SlhDsaParams::$v,)*
                }
            }

            /// Hedged signing with a context string (FIPS 205 Algorithm 22). `opt_rand` must be
            /// exactly `n` bytes (the `slh-dsa` crate panics otherwise, so this checks first).
            pub(crate) fn sign(&self, m: &[u8], ctx: &[u8], opt_rand: &[u8]) -> Result<Vec<u8>> {
                if opt_rand.len() != self.params().n() {
                    return Err(Error::Signing("SLH-DSA randomizer has the wrong length"));
                }
                let sig = match self {
                    $(SlhSigningKey::$v(k) => k.try_sign_with_context(m, ctx, Some(opt_rand)).map(|s| s.to_vec()),)*
                };
                sig.map_err(|_| Error::Signing("SLH-DSA"))
            }

            /// Constant-time comparison of the serialized keys (zeroized after use).
            fn ct_eq(&self, other: &Self) -> Choice {
                match (self, other) {
                    $((SlhSigningKey::$v(a), SlhSigningKey::$v(b)) => {
                        let (a, b) = (Zeroizing::new(a.to_bytes()), Zeroizing::new(b.to_bytes()));
                        a.as_slice().ct_eq(b.as_slice())
                    })*
                    // Different parameter sets: public information.
                    _ => Choice::from(0),
                }
            }
        }

        impl SlhVerifyingKey {
            /// Append the encoded verifying key `PK.seed ‖ PK.root` to `out`.
            fn extend_encoding(&self, out: &mut Vec<u8>) {
                match self {
                    $(SlhVerifyingKey::$v(vk) => out.extend_from_slice(vk.to_bytes().as_slice()),)*
                }
            }

            /// Decode a verifying key of parameter set `p`.
            fn decode(p: SlhDsaParams, bytes: &[u8]) -> Result<Self> {
                let e = |_| Error::Encoding("bad SLH-DSA verifying key");
                Ok(match p {
                    $(SlhDsaParams::$v => SlhVerifyingKey::$v(
                        slh_dsa::VerifyingKey::<slh_dsa::$v>::try_from(bytes).map_err(e)?,
                    ),)*
                })
            }

            /// FIPS 205 verification with a context string; a structurally invalid signature is false.
            pub(crate) fn verify(&self, m: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
                match self {
                    $(SlhVerifyingKey::$v(vk) => slh_dsa::Signature::<slh_dsa::$v>::try_from(sig)
                        .is_ok_and(|s| vk.try_verify_with_context(m, ctx, &s).is_ok()),)*
                }
            }
        }
    };
}

slh_dsa_keys!(
    Shake128s, Shake128f, Shake192s, Shake192f, Shake256s, Shake256f, Sha2_128s, Sha2_128f, Sha2_192s, Sha2_192f,
    Sha2_256s, Sha2_256f,
);

// ---------------------------------------------------------------------------------------------
// HybridPublicKey
// ---------------------------------------------------------------------------------------------

/// Public key of any [`SignatureSuite`]: the ML-DSA verifying key, the SLH-DSA verifying key, or
/// both (named "hybrid" after the default suite).
///
/// Holds the canonical encoding, the decoded SLH-DSA key and, once needed, the decoded ML-DSA key.
/// ML-DSA's decoded form caches the expanded public matrix (about 76.5 KB of heap for ML-DSA-87), so
/// it is built lazily: [`HybridPublicKey::from_bytes`] only copies and checks the bytes, and the first
/// verification (or [`HybridPublicKey::expand`]) decodes and caches the ML-DSA key. Decoding untrusted
/// input (a transaction carrying a 255-member key set, say) therefore costs memory proportional to
/// its size, not 29 times more before any signature has been checked. Keys derived from a secret key
/// start expanded. Equality and hashing use the encoding.
#[derive(Clone)]
pub struct HybridPublicKey {
    suite: SignatureSuite,
    /// Lazily decoded ML-DSA key; never initialized for suites without an ML-DSA half.
    ml: OnceLock<MlVerifyingKey>,
    slh: Option<SlhVerifyingKey>,
    encoded: Box<[u8]>,
    fingerprint: [u8; 32],
}

impl HybridPublicKey {
    fn from_parts(suite: SignatureSuite, ml: Option<MlVerifyingKey>, slh: Option<SlhVerifyingKey>) -> Self {
        let mut encoded = Vec::with_capacity(suite.encoded_public_key_len());
        encoded.push(PUBLIC_KEY_VERSION);
        encoded.push(suite.code());
        if let Some(vk) = &ml {
            vk.extend_encoding(&mut encoded);
        }
        if let Some(vk) = &slh {
            vk.extend_encoding(&mut encoded);
        }
        debug_assert_eq!(encoded.len(), suite.encoded_public_key_len());
        let fingerprint = sha3_256_ds("hybrid-pk-fingerprint", &[&encoded]);
        let ml = match ml {
            Some(vk) => OnceLock::from(vk),
            None => OnceLock::new(),
        };
        HybridPublicKey { suite, ml, slh, encoded: encoded.into_boxed_slice(), fingerprint }
    }

    /// Strictly decode `version ‖ suite code ‖ ML-DSA vk ‖ SLH-DSA vk` (each half present exactly
    /// when the suite has it, at its FIPS length; total length exact).
    ///
    /// Cheap: the ML-DSA half is decoded on first use (see the type docs). Deferring it changes no
    /// verdict: FIPS 204 `pkDecode` accepts every string of the right length for all three levels
    /// (`rho` is any 32 bytes and `t1` packs its coefficients into exactly 10 bits each) and
    /// `pkEncode` inverts it, so there is nothing to reject (checked by
    /// `ml_dsa_pk_decode_is_a_bijection`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 2 {
            return Err(Error::Encoding("public key shorter than header"));
        }
        if bytes[0] != PUBLIC_KEY_VERSION {
            return Err(Error::Encoding("unsupported public key version"));
        }
        let suite = SignatureSuite::from_code(bytes[1])?;
        let expected = suite.encoded_public_key_len();
        if bytes.len() != expected {
            return Err(Error::LengthMismatch { expected, found: bytes.len() });
        }
        let slh_bytes = &bytes[2 + suite.ml_dsa_verifying_key_len()..];
        let slh = match suite.slh_dsa() {
            Some(p) => {
                let vk = SlhVerifyingKey::decode(p, slh_bytes)?;
                // Decode/encode round trip of the SLH-DSA half must be exact.
                let mut reencoded = Vec::with_capacity(slh_bytes.len());
                vk.extend_encoding(&mut reencoded);
                if reencoded != slh_bytes {
                    return Err(Error::Encoding("non-canonical SLH-DSA verifying key encoding"));
                }
                Some(vk)
            }
            None => None,
        };
        let encoded: Box<[u8]> = bytes.into();
        let fingerprint = sha3_256_ds("hybrid-pk-fingerprint", &[&encoded]);
        Ok(HybridPublicKey { suite, ml: OnceLock::new(), slh, encoded, fingerprint })
    }

    /// Decode the ML-DSA half and cache its expanded matrix now (otherwise the first verification
    /// does it). Idempotent; about 76.5 KB of heap per ML-DSA-87 key. No-op without an ML-DSA half.
    pub fn expand(&self) {
        let _ = self.ml();
    }

    /// True once the ML-DSA half has been decoded and expanded (always true for suites without one).
    pub fn is_expanded(&self) -> bool {
        self.suite.ml_dsa().is_none() || self.ml.get().is_some()
    }

    /// Canonical encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }

    /// Canonical encoding as an owned vector.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encoded.to_vec()
    }

    /// The suite of this key.
    pub fn suite(&self) -> SignatureSuite {
        self.suite
    }

    /// SHA3-256(`qstate/v1/hybrid-pk-fingerprint` ‖ encoding): a stable 32-byte key identifier.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// The encoded ML-DSA verifying key (empty if the suite has no ML-DSA half).
    pub fn ml_dsa_bytes(&self) -> &[u8] {
        &self.encoded[2..2 + self.suite.ml_dsa_verifying_key_len()]
    }

    /// The encoded SLH-DSA verifying key (empty if the suite has no SLH-DSA half).
    pub fn slh_dsa_bytes(&self) -> &[u8] {
        &self.encoded[2 + self.suite.ml_dsa_verifying_key_len()..]
    }

    /// The decoded ML-DSA half (decoded and cached on first call), if the suite has one.
    pub(crate) fn ml(&self) -> Option<&MlVerifyingKey> {
        let level = self.suite.ml_dsa()?;
        Some(self.ml.get_or_init(|| MlVerifyingKey::decode(level, self.ml_dsa_bytes())))
    }

    /// The SLH-DSA half, if the suite has one.
    pub(crate) fn slh(&self) -> Option<&SlhVerifyingKey> {
        self.slh.as_ref()
    }
}

impl PartialEq for HybridPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.encoded == other.encoded
    }
}

impl Eq for HybridPublicKey {}

impl core::hash::Hash for HybridPublicKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.encoded.hash(state);
    }
}

#[cfg(feature = "serde")]
crate::serde_hex::serde_as_hex_encoding!(HybridPublicKey, |pk| pk.as_bytes());

impl fmt::Debug for HybridPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridPublicKey")
            .field("suite", &format_args!("{}", self.suite))
            .field("fingerprint", &to_hex(&self.fingerprint))
            .finish()
    }
}

// ---------------------------------------------------------------------------------------------
// HybridSecretKey
// ---------------------------------------------------------------------------------------------

/// The secret halves of a key; exactly the halves its suite defines are `Some`.
pub(crate) struct SecretInner {
    pub(crate) ml: Option<MlSigningKey>,
    pub(crate) slh: Option<SlhSigningKey>,
}

/// Secret key of any [`SignatureSuite`]: ML-DSA signing key, SLH-DSA signing key, or both.
///
/// Both component types zeroize themselves on drop (`ml-dsa`/`slh-dsa` `zeroize` features).
/// [`Zeroize::zeroize`] erases the key immediately; afterwards signing returns
/// [`Error::KeyErased`]. No `Clone`; `Debug` is redacted.
pub struct HybridSecretKey {
    inner: Option<Box<SecretInner>>,
    public: HybridPublicKey,
}

impl HybridSecretKey {
    /// Derive the key pair of `suite` from `seed` (see the module table for the derivation).
    /// `suite` accepts a [`SignatureSuite`] or a legacy [`SlhParams`].
    pub fn from_seed(seed: &MasterSeed, suite: impl Into<SignatureSuite>) -> Self {
        let suite = suite.into();
        let (ml, ml_vk) = match suite.ml_dsa() {
            Some(level) => {
                let xi_bytes = seed.derive("mldsa-xi", &[level.name().as_bytes()]);
                let mut xi = Zeroizing::new(ml_dsa::Seed::default());
                xi.copy_from_slice(xi_bytes.as_slice());
                let (sk, vk) = MlSigningKey::from_seed(level, &xi);
                (Some(sk), Some(vk))
            }
            None => (None, None),
        };
        let (slh, slh_vk) = match suite.slh_dsa() {
            Some(p) => {
                let alg = p.name().as_bytes();
                let n = p.n();
                let sk_seed = seed.derive("slh-sk-seed", &[alg]);
                let sk_prf = seed.derive("slh-sk-prf", &[alg]);
                let pk_seed = seed.derive("slh-pk-seed", &[alg]);
                let (sk, vk) = SlhSigningKey::from_seeds(p, &sk_seed[..n], &sk_prf[..n], &pk_seed[..n]);
                (Some(sk), Some(vk))
            }
            None => (None, None),
        };
        let public = HybridPublicKey::from_parts(suite, ml_vk, slh_vk);
        HybridSecretKey { inner: Some(Box::new(SecretInner { ml, slh })), public }
    }

    /// Fresh key pair from a fresh OS-random seed (the seed is dropped and zeroized afterwards).
    pub fn generate(suite: impl Into<SignatureSuite>) -> Result<Self> {
        Ok(Self::from_seed(&MasterSeed::generate()?, suite))
    }

    /// The matching public key.
    pub fn public_key(&self) -> &HybridPublicKey {
        &self.public
    }

    /// The suite of this key.
    pub fn suite(&self) -> SignatureSuite {
        self.public.suite
    }

    /// True once [`Zeroize::zeroize`] has erased the key.
    pub fn is_erased(&self) -> bool {
        self.inner.is_none()
    }

    pub(crate) fn inner(&self) -> Result<&SecretInner> {
        self.inner.as_deref().ok_or(Error::KeyErased)
    }
}

impl Zeroize for HybridSecretKey {
    fn zeroize(&mut self) {
        // Dropping the components runs their zeroizing Drop impls.
        self.inner = None;
    }
}

impl ZeroizeOnDrop for HybridSecretKey {}

impl ConstantTimeEq for HybridSecretKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        // Suites and erasure status are public.
        if self.public.suite != other.public.suite {
            return Choice::from(0);
        }
        match (&self.inner, &other.inner) {
            (Some(a), Some(b)) => {
                let ml = match (&a.ml, &b.ml) {
                    (Some(x), Some(y)) if x.level() == y.level() => x.seed().as_slice().ct_eq(y.seed().as_slice()),
                    (None, None) => Choice::from(1),
                    _ => Choice::from(0),
                };
                let slh = match (&a.slh, &b.slh) {
                    (Some(x), Some(y)) => x.ct_eq(y),
                    (None, None) => Choice::from(1),
                    _ => Choice::from(0),
                };
                ml & slh
            }
            (None, None) => Choice::from(1),
            _ => Choice::from(0),
        }
    }
}

impl fmt::Debug for HybridSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSecretKey")
            .field("suite", &format_args!("{}", self.public.suite))
            .field("public_fingerprint", &to_hex(&self.public.fingerprint))
            .field("erased", &self.inner.is_none())
            .field("secret", &format_args!("<redacted>"))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(b: u8) -> MasterSeed {
        MasterSeed::from_bytes(&mut [b; 32])
    }

    #[test]
    fn derivation_is_deterministic_and_seed_bound() {
        let a = HybridSecretKey::from_seed(&seed(1), SlhParams::Shake256f);
        let b = HybridSecretKey::from_seed(&seed(1), SlhParams::Shake256f);
        let c = HybridSecretKey::from_seed(&seed(2), SlhParams::Shake256f);
        assert_eq!(a.public_key(), b.public_key());
        assert!(bool::from(a.ct_eq(&b)));
        assert_ne!(a.public_key(), c.public_key());
        assert!(!bool::from(a.ct_eq(&c)));
        assert_ne!(a.public_key().fingerprint(), c.public_key().fingerprint());
        // The legacy parameter type and the suite it names give the same key.
        let d = HybridSecretKey::from_seed(&seed(1), SignatureSuite::DEFAULT);
        assert_eq!(a.public_key(), d.public_key());
        assert_eq!(a.suite(), SignatureSuite::DEFAULT);
    }

    #[test]
    fn parameter_sets_get_independent_slh_keys() {
        let f = HybridSecretKey::from_seed(&seed(3), SlhParams::Shake256f);
        let s = HybridSecretKey::from_seed(&seed(3), SlhParams::Shake256s);
        // ML-DSA part is shared (same seed, same algorithm); SLH part differs.
        assert_eq!(f.public_key().ml_dsa_bytes(), s.public_key().ml_dsa_bytes());
        assert_ne!(f.public_key().slh_dsa_bytes(), s.public_key().slh_dsa_bytes());
        assert_ne!(f.public_key().fingerprint(), s.public_key().fingerprint());
        assert!(!bool::from(f.ct_eq(&s)));
    }

    /// Key generation for every suite: halves present exactly as the suite says, FIPS lengths,
    /// strict encoding round trip. (Signing is covered in `hybrid`.)
    #[test]
    fn every_suite_keygen_and_public_key_encoding() {
        for (i, &suite) in SignatureSuite::list_all().iter().enumerate() {
            let sk = HybridSecretKey::from_seed(&seed(i as u8), suite);
            let pk = sk.public_key();
            assert_eq!(pk.suite(), suite);
            assert_eq!(pk.ml_dsa_bytes().len(), suite.ml_dsa_verifying_key_len(), "{suite}");
            assert_eq!(pk.slh_dsa_bytes().len(), suite.slh_dsa_verifying_key_len(), "{suite}");
            assert_eq!(pk.as_bytes().len(), suite.encoded_public_key_len(), "{suite}");
            assert_eq!(pk.as_bytes()[1], suite.code());
            assert_eq!(sk.inner().unwrap().ml.is_some(), suite.ml_dsa().is_some());
            assert_eq!(sk.inner().unwrap().slh.as_ref().map(|k| k.params()), suite.slh_dsa());
            let back = HybridPublicKey::from_bytes(pk.as_bytes()).unwrap();
            assert_eq!(&back, pk);
            assert_eq!(back.suite(), suite);
            assert_eq!(back.is_expanded(), suite.ml_dsa().is_none());
            back.expand();
            assert!(back.is_expanded());
            if let Some(ml) = back.ml() {
                assert_eq!(ml.encode().as_slice(), pk.ml_dsa_bytes());
            }
            // Strictness: one byte short or long, and the code of a suite with another length.
            let bytes = pk.to_bytes();
            assert!(HybridPublicKey::from_bytes(&bytes[..bytes.len() - 1]).is_err());
            let mut long = bytes.clone();
            long.push(0);
            assert!(HybridPublicKey::from_bytes(&long).is_err());
            for &other in SignatureSuite::list_all() {
                if other.encoded_public_key_len() != suite.encoded_public_key_len() {
                    let mut relabeled = bytes.clone();
                    relabeled[1] = other.code();
                    assert!(matches!(HybridPublicKey::from_bytes(&relabeled), Err(Error::LengthMismatch { .. })));
                }
            }
        }
    }

    #[test]
    fn suites_sharing_a_parameter_set_share_that_half_only() {
        let hybrid = HybridSecretKey::from_seed(&seed(9), SignatureSuite::DEFAULT);
        let ml_only = HybridSecretKey::from_seed(&seed(9), SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa87));
        let slh_only = HybridSecretKey::from_seed(&seed(9), SignatureSuite::SlhDsaOnly(SlhDsaParams::Shake256f));
        let ml65 = HybridSecretKey::from_seed(&seed(9), SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa65));
        let sha2 = HybridSecretKey::from_seed(&seed(9), SignatureSuite::SlhDsaOnly(SlhDsaParams::Sha2_256f));
        assert_eq!(hybrid.public_key().ml_dsa_bytes(), ml_only.public_key().ml_dsa_bytes());
        assert_eq!(hybrid.public_key().slh_dsa_bytes(), slh_only.public_key().slh_dsa_bytes());
        assert!(ml_only.public_key().slh_dsa_bytes().is_empty() && slh_only.public_key().ml_dsa_bytes().is_empty());
        // Different parameter sets of one algorithm never share key material.
        assert_ne!(ml65.public_key().ml_dsa_bytes()[..32], ml_only.public_key().ml_dsa_bytes()[..32]);
        assert_ne!(sha2.public_key().slh_dsa_bytes(), slh_only.public_key().slh_dsa_bytes());
        // Distinct suites are distinct keys (and never compare equal as secret keys).
        let fps = [&hybrid, &ml_only, &slh_only, &ml65, &sha2].map(|k| k.public_key().fingerprint());
        for i in 0..fps.len() {
            for j in i + 1..fps.len() {
                assert_ne!(fps[i], fps[j]);
            }
        }
        assert!(!bool::from(hybrid.ct_eq(&ml_only)));
    }

    #[test]
    fn public_key_roundtrip_and_strict_decoding() {
        for params in [SlhParams::Shake256f, SlhParams::Shake256s] {
            let sk = HybridSecretKey::from_seed(&seed(4), params);
            let pk = sk.public_key();
            let bytes = pk.to_bytes();
            assert_eq!(bytes.len(), PUBLIC_KEY_LEN);
            assert_eq!(bytes[1], params.id());
            let back = HybridPublicKey::from_bytes(&bytes).unwrap();
            assert_eq!(&back, pk);
            assert_eq!(back.fingerprint(), pk.fingerprint());

            assert!(HybridPublicKey::from_bytes(&bytes[..bytes.len() - 1]).is_err());
            let mut long = bytes.clone();
            long.push(0);
            assert!(HybridPublicKey::from_bytes(&long).is_err());
            assert!(HybridPublicKey::from_bytes(&[]).is_err());
            assert!(HybridPublicKey::from_bytes(&bytes[..1]).is_err());
            let mut bad_version = bytes.clone();
            bad_version[0] = 9;
            assert!(HybridPublicKey::from_bytes(&bad_version).is_err());
            let mut bad_params = bytes.clone();
            bad_params[1] = 0;
            assert!(HybridPublicKey::from_bytes(&bad_params).is_err());
            // SHAKE-256f and SHA2-256f keys have the same length: relabelling decodes structurally
            // (it is a different key), but verification binds the suite (see `hybrid` tests).
            let mut sha2 = bytes.clone();
            sha2[1] = SignatureSuite::Hybrid { ml_dsa: MlDsaLevel::MlDsa87, slh_dsa: SlhDsaParams::Sha2_256f }.code();
            let relabeled = HybridPublicKey::from_bytes(&sha2).unwrap();
            assert_ne!(relabeled.fingerprint(), pk.fingerprint());
        }
    }

    /// Lazy ML-DSA decoding is only sound if `pkDecode` rejects nothing: for every level, every
    /// string of the verifying-key length decodes, and `pkEncode` gives the same bytes back.
    #[test]
    fn ml_dsa_pk_decode_is_a_bijection() {
        use rand::rngs::ChaCha20Rng;
        use rand_core::{Rng, SeedableRng};
        let mut rng = ChaCha20Rng::from_seed([7; 32]);
        for level in MlDsaLevel::ALL {
            let len = level.verifying_key_len();
            let mut patterns: Vec<Vec<u8>> = vec![vec![0x00; len], vec![0xFF; len]];
            for _ in 0..30 {
                let mut b = vec![0u8; len];
                rng.fill_bytes(&mut b);
                patterns.push(b);
            }
            for raw in &patterns {
                let vk = MlVerifyingKey::decode(level, raw);
                assert_eq!(vk.encode().as_slice(), raw.as_slice(), "{level}");
            }
        }
    }

    #[test]
    fn decoded_public_key_expands_lazily() {
        let sk = HybridSecretKey::from_seed(&seed(5), SlhParams::Shake256f);
        assert!(sk.public_key().is_expanded(), "keys derived from a secret key start expanded");
        let pk = HybridPublicKey::from_bytes(&sk.public_key().to_bytes()).unwrap();
        assert!(!pk.is_expanded());
        assert_eq!(&pk, sk.public_key());
        // A key made of arbitrary ML-DSA bytes decodes (pkDecode rejects nothing) and still
        // re-encodes to its input once expanded.
        let mut bytes = sk.public_key().to_bytes();
        bytes[2..2 + ML_DSA_87_VK_LEN].fill(0xA5);
        let junk = HybridPublicKey::from_bytes(&bytes).unwrap();
        junk.expand();
        assert!(junk.is_expanded());
        assert_eq!(junk.ml().unwrap().encode().as_slice(), &bytes[2..2 + ML_DSA_87_VK_LEN]);
        // Cloning an unexpanded key and expanding the clone leaves the original unexpanded.
        let c = pk.clone();
        c.expand();
        assert!(c.is_expanded() && !pk.is_expanded());
    }

    #[test]
    fn seed_handling() {
        let mut raw = [7u8; 32];
        let s = MasterSeed::from_bytes(&mut raw);
        assert_eq!(raw, [0u8; 32], "caller buffer zeroized");
        assert_eq!(s.expose_secret(), &[7u8; 32]);
        assert!(MasterSeed::from_slice(&[1u8; 31]).is_err());
        let t = MasterSeed::from_slice(&[7u8; 32]).unwrap();
        assert!(bool::from(s.ct_eq(&t)));
        let g1 = MasterSeed::generate().unwrap();
        let g2 = MasterSeed::generate().unwrap();
        assert!(!bool::from(g1.ct_eq(&g2)));
        assert_eq!(format!("{g1:?}"), "MasterSeed(<redacted>)");
    }

    #[test]
    fn seed_drop_zeroizes() {
        let s = seed(42);
        let fp = test_hooks::fingerprint(s.expose_secret());
        let _ = test_hooks::take_drops();
        drop(s);
        let drops = test_hooks::take_drops();
        assert!(drops.contains(&(fp, true)));
    }

    #[test]
    fn explicit_erasure_and_redacted_debug() {
        for suite in [
            SignatureSuite::DEFAULT,
            SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa44),
            SignatureSuite::SlhDsaOnly(SlhDsaParams::Sha2_128f),
        ] {
            let mut sk = HybridSecretKey::from_seed(&seed(5), suite);
            let dbg = format!("{sk:?}");
            assert!(dbg.contains("redacted") && dbg.contains(&suite.id()));
            assert!(!sk.is_erased());
            sk.zeroize();
            assert!(sk.is_erased());
            assert!(matches!(sk.inner(), Err(Error::KeyErased)));
        }
    }

    #[test]
    fn param_ids() {
        for p in [SlhParams::Shake256f, SlhParams::Shake256s] {
            assert_eq!(SlhParams::from_id(p.id()).unwrap(), p);
            assert_eq!(SignatureSuite::from(p).code(), p.id());
            assert_eq!(p.signature_len(), p.slh_dsa().signature_len());
        }
        assert!(SlhParams::from_id(0).is_err());
        assert_eq!(SlhParams::default(), SlhParams::Shake256f);
        assert_eq!(SignatureSuite::from(SlhParams::default()), SignatureSuite::DEFAULT);
    }
}
