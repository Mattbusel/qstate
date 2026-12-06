//! Signature suites: which FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) parameter sets a node key uses.
//!
//! A [`SignatureSuite`] is one of
//!
//! * [`SignatureSuite::Hybrid`]: one ML-DSA key **and** one SLH-DSA key; a signature is valid only if
//!   both halves verify. The qstate default is ML-DSA-87 + SLH-DSA-SHAKE-256f.
//! * [`SignatureSuite::MlDsaOnly`] / [`SignatureSuite::SlhDsaOnly`]: a single algorithm, as a
//!   baseline for comparisons (what a conventional single-algorithm deployment would run).
//!
//! Every suite has a stable string id (`mldsa87+slh-shake-256f`, `mldsa65`, `slh-sha2-128s`, ...),
//! used in configs, APIs and reports ([`core::fmt::Display`] / [`core::str::FromStr`]), and a one-byte
//! wire code carried by every encoded public key, signature and rotation statement
//! ([`SignatureSuite::code`]).
//!
//! # Wire codes
//!
//! | suite | code |
//! |---|---|
//! | Hybrid, ML-DSA-87 + SLH-DSA `s` | `0x00 \| s` |
//! | Hybrid, ML-DSA-65 + SLH-DSA `s` | `0x10 \| s` |
//! | Hybrid, ML-DSA-44 + SLH-DSA `s` | `0x20 \| s` |
//! | ML-DSA-87 / 65 / 44 only | `0x40` / `0x41` / `0x42` |
//! | SLH-DSA `s` only | `0x80 \| s` |
//!
//! with the SLH-DSA nibble `s`: SHAKE-256f = 1, SHAKE-256s = 2, SHAKE-128s = 3, SHAKE-128f = 4,
//! SHAKE-192s = 5, SHAKE-192f = 6, SHA2-128s = 7, SHA2-128f = 8, SHA2-192s = 9, SHA2-192f = 10,
//! SHA2-256s = 11, SHA2-256f = 12. Codes 1 and 2 (ML-DSA-87 + SLH-DSA-SHAKE-256f / 256s) are the ids
//! the encodings used before suites existed, so those encodings are unchanged byte for byte. Every
//! other byte value is rejected.
//!
//! # NIST categories
//!
//! [`MlDsaLevel::nist_category`] and [`SlhDsaParams::nist_category`] are the categories FIPS 204 and
//! FIPS 205 assign. [`SignatureSuite::nist_category`] of a hybrid suite is the *lower* of its two
//! halves: qstate claims no higher category for a combination than each part meets on its own
//! (see [`crate::hybrid`] for what the combination does claim). These are the standards'
//! categories, not something qstate measures or proves.

use core::fmt;
use core::str::FromStr;

use crate::{Error, Result};

// ---------------------------------------------------------------------------------------------
// ML-DSA
// ---------------------------------------------------------------------------------------------

/// ML-DSA (FIPS 204) parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MlDsaLevel {
    /// ML-DSA-44 (NIST category 2).
    MlDsa44,
    /// ML-DSA-65 (NIST category 3).
    MlDsa65,
    /// ML-DSA-87 (NIST category 5).
    MlDsa87,
}

impl MlDsaLevel {
    /// Every ML-DSA parameter set, smallest first.
    pub const ALL: [MlDsaLevel; 3] = [MlDsaLevel::MlDsa44, MlDsaLevel::MlDsa65, MlDsaLevel::MlDsa87];

    /// FIPS 204 name, e.g. `ML-DSA-87`.
    pub const fn name(self) -> &'static str {
        match self {
            MlDsaLevel::MlDsa44 => "ML-DSA-44",
            MlDsaLevel::MlDsa65 => "ML-DSA-65",
            MlDsaLevel::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Stable string id, e.g. `mldsa87`.
    pub const fn id(self) -> &'static str {
        match self {
            MlDsaLevel::MlDsa44 => "mldsa44",
            MlDsaLevel::MlDsa65 => "mldsa65",
            MlDsaLevel::MlDsa87 => "mldsa87",
        }
    }

    /// NIST security category from FIPS 204 (ML-DSA-44 = 2, ML-DSA-65 = 3, ML-DSA-87 = 5).
    pub const fn nist_category(self) -> u8 {
        match self {
            MlDsaLevel::MlDsa44 => 2,
            MlDsaLevel::MlDsa65 => 3,
            MlDsaLevel::MlDsa87 => 5,
        }
    }

    /// Encoded verifying key length in bytes (FIPS 204 Table 2).
    pub const fn verifying_key_len(self) -> usize {
        match self {
            MlDsaLevel::MlDsa44 => 1312,
            MlDsaLevel::MlDsa65 => 1952,
            MlDsaLevel::MlDsa87 => 2592,
        }
    }

    /// Encoded signature length in bytes (FIPS 204 Table 2).
    pub const fn signature_len(self) -> usize {
        match self {
            MlDsaLevel::MlDsa44 => 2420,
            MlDsaLevel::MlDsa65 => 3309,
            MlDsaLevel::MlDsa87 => 4627,
        }
    }

    /// Wire nibble (see the module docs): ML-DSA-87 = 0 so the pre-suite codes stay valid.
    const fn nibble(self) -> u8 {
        match self {
            MlDsaLevel::MlDsa87 => 0,
            MlDsaLevel::MlDsa65 => 1,
            MlDsaLevel::MlDsa44 => 2,
        }
    }
}

impl fmt::Display for MlDsaLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl FromStr for MlDsaLevel {
    type Err = Error;

    /// Parse a stable id (`mldsa44`, `mldsa65`, `mldsa87`); exact, lowercase.
    fn from_str(s: &str) -> Result<Self> {
        MlDsaLevel::ALL.into_iter().find(|l| l.id() == s).ok_or_else(|| Error::UnknownSuite(s.to_owned()))
    }
}

// ---------------------------------------------------------------------------------------------
// SLH-DSA
// ---------------------------------------------------------------------------------------------

/// SLH-DSA (FIPS 205) parameter set: hash family (SHAKE or SHA2), security level (128/192/256) and
/// variant (`s` = small signatures, slow signing; `f` = fast signing, larger signatures).
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SlhDsaParams {
    /// SLH-DSA-SHAKE-128s.
    Shake128s,
    /// SLH-DSA-SHAKE-128f.
    Shake128f,
    /// SLH-DSA-SHAKE-192s.
    Shake192s,
    /// SLH-DSA-SHAKE-192f.
    Shake192f,
    /// SLH-DSA-SHAKE-256s.
    Shake256s,
    /// SLH-DSA-SHAKE-256f (the qstate default).
    Shake256f,
    /// SLH-DSA-SHA2-128s.
    Sha2_128s,
    /// SLH-DSA-SHA2-128f.
    Sha2_128f,
    /// SLH-DSA-SHA2-192s.
    Sha2_192s,
    /// SLH-DSA-SHA2-192f.
    Sha2_192f,
    /// SLH-DSA-SHA2-256s.
    Sha2_256s,
    /// SLH-DSA-SHA2-256f.
    Sha2_256f,
}

impl SlhDsaParams {
    /// Every SLH-DSA parameter set: SHAKE then SHA2, each 128s, 128f, 192s, 192f, 256s, 256f.
    pub const ALL: [SlhDsaParams; 12] = [
        SlhDsaParams::Shake128s,
        SlhDsaParams::Shake128f,
        SlhDsaParams::Shake192s,
        SlhDsaParams::Shake192f,
        SlhDsaParams::Shake256s,
        SlhDsaParams::Shake256f,
        SlhDsaParams::Sha2_128s,
        SlhDsaParams::Sha2_128f,
        SlhDsaParams::Sha2_192s,
        SlhDsaParams::Sha2_192f,
        SlhDsaParams::Sha2_256s,
        SlhDsaParams::Sha2_256f,
    ];

    /// FIPS 205 name, e.g. `SLH-DSA-SHAKE-256f` (identical to the `slh-dsa` crate's `NAME`).
    pub const fn name(self) -> &'static str {
        match self {
            SlhDsaParams::Shake128s => "SLH-DSA-SHAKE-128s",
            SlhDsaParams::Shake128f => "SLH-DSA-SHAKE-128f",
            SlhDsaParams::Shake192s => "SLH-DSA-SHAKE-192s",
            SlhDsaParams::Shake192f => "SLH-DSA-SHAKE-192f",
            SlhDsaParams::Shake256s => "SLH-DSA-SHAKE-256s",
            SlhDsaParams::Shake256f => "SLH-DSA-SHAKE-256f",
            SlhDsaParams::Sha2_128s => "SLH-DSA-SHA2-128s",
            SlhDsaParams::Sha2_128f => "SLH-DSA-SHA2-128f",
            SlhDsaParams::Sha2_192s => "SLH-DSA-SHA2-192s",
            SlhDsaParams::Sha2_192f => "SLH-DSA-SHA2-192f",
            SlhDsaParams::Sha2_256s => "SLH-DSA-SHA2-256s",
            SlhDsaParams::Sha2_256f => "SLH-DSA-SHA2-256f",
        }
    }

    /// Stable string id, e.g. `slh-shake-256f`, `slh-sha2-128s`.
    pub const fn id(self) -> &'static str {
        match self {
            SlhDsaParams::Shake128s => "slh-shake-128s",
            SlhDsaParams::Shake128f => "slh-shake-128f",
            SlhDsaParams::Shake192s => "slh-shake-192s",
            SlhDsaParams::Shake192f => "slh-shake-192f",
            SlhDsaParams::Shake256s => "slh-shake-256s",
            SlhDsaParams::Shake256f => "slh-shake-256f",
            SlhDsaParams::Sha2_128s => "slh-sha2-128s",
            SlhDsaParams::Sha2_128f => "slh-sha2-128f",
            SlhDsaParams::Sha2_192s => "slh-sha2-192s",
            SlhDsaParams::Sha2_192f => "slh-sha2-192f",
            SlhDsaParams::Sha2_256s => "slh-sha2-256s",
            SlhDsaParams::Sha2_256f => "slh-sha2-256f",
        }
    }

    /// Security parameter `n` in bytes (16, 24 or 32): the length of `SK.seed`, `SK.prf`, `PK.seed`
    /// and the optional signing randomness.
    pub const fn n(self) -> usize {
        match self {
            SlhDsaParams::Shake128s | SlhDsaParams::Shake128f | SlhDsaParams::Sha2_128s | SlhDsaParams::Sha2_128f => 16,
            SlhDsaParams::Shake192s | SlhDsaParams::Shake192f | SlhDsaParams::Sha2_192s | SlhDsaParams::Sha2_192f => 24,
            SlhDsaParams::Shake256s | SlhDsaParams::Shake256f | SlhDsaParams::Sha2_256s | SlhDsaParams::Sha2_256f => 32,
        }
    }

    /// NIST security category from FIPS 205 (128 = 1, 192 = 3, 256 = 5).
    pub const fn nist_category(self) -> u8 {
        match self.n() {
            16 => 1,
            24 => 3,
            _ => 5,
        }
    }

    /// True for the SHA2 family, false for SHAKE.
    pub const fn is_sha2(self) -> bool {
        matches!(
            self,
            SlhDsaParams::Sha2_128s
                | SlhDsaParams::Sha2_128f
                | SlhDsaParams::Sha2_192s
                | SlhDsaParams::Sha2_192f
                | SlhDsaParams::Sha2_256s
                | SlhDsaParams::Sha2_256f
        )
    }

    /// True for the `f` (fast signing) variants, false for `s` (small signatures).
    pub const fn is_fast(self) -> bool {
        matches!(
            self,
            SlhDsaParams::Shake128f
                | SlhDsaParams::Shake192f
                | SlhDsaParams::Shake256f
                | SlhDsaParams::Sha2_128f
                | SlhDsaParams::Sha2_192f
                | SlhDsaParams::Sha2_256f
        )
    }

    /// Encoded verifying key length in bytes (`2n`, FIPS 205 Table 2).
    pub const fn verifying_key_len(self) -> usize {
        2 * self.n()
    }

    /// Signature length in bytes (FIPS 205 Table 2; identical for SHAKE and SHA2).
    pub const fn signature_len(self) -> usize {
        match self {
            SlhDsaParams::Shake128s | SlhDsaParams::Sha2_128s => 7856,
            SlhDsaParams::Shake128f | SlhDsaParams::Sha2_128f => 17088,
            SlhDsaParams::Shake192s | SlhDsaParams::Sha2_192s => 16224,
            SlhDsaParams::Shake192f | SlhDsaParams::Sha2_192f => 35664,
            SlhDsaParams::Shake256s | SlhDsaParams::Sha2_256s => 29792,
            SlhDsaParams::Shake256f | SlhDsaParams::Sha2_256f => 49856,
        }
    }

    /// Wire nibble (1..=12, see the module docs); SHAKE-256f = 1 and SHAKE-256s = 2 as before suites.
    const fn nibble(self) -> u8 {
        match self {
            SlhDsaParams::Shake256f => 1,
            SlhDsaParams::Shake256s => 2,
            SlhDsaParams::Shake128s => 3,
            SlhDsaParams::Shake128f => 4,
            SlhDsaParams::Shake192s => 5,
            SlhDsaParams::Shake192f => 6,
            SlhDsaParams::Sha2_128s => 7,
            SlhDsaParams::Sha2_128f => 8,
            SlhDsaParams::Sha2_192s => 9,
            SlhDsaParams::Sha2_192f => 10,
            SlhDsaParams::Sha2_256s => 11,
            SlhDsaParams::Sha2_256f => 12,
        }
    }
}

impl fmt::Display for SlhDsaParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl FromStr for SlhDsaParams {
    type Err = Error;

    /// Parse a stable id (`slh-shake-128s` ... `slh-sha2-256f`); exact, lowercase.
    fn from_str(s: &str) -> Result<Self> {
        SlhDsaParams::ALL.into_iter().find(|p| p.id() == s).ok_or_else(|| Error::UnknownSuite(s.to_owned()))
    }
}

// ---------------------------------------------------------------------------------------------
// SignatureSuite
// ---------------------------------------------------------------------------------------------

/// What a node key is: a hybrid ML-DSA + SLH-DSA pair, or a single algorithm.
///
/// `Default` is the qstate default, ML-DSA-87 + SLH-DSA-SHAKE-256f ([`SignatureSuite::DEFAULT`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SignatureSuite {
    /// Both algorithms; a signature is valid only if both halves verify.
    Hybrid {
        /// The ML-DSA half.
        ml_dsa: MlDsaLevel,
        /// The SLH-DSA half.
        slh_dsa: SlhDsaParams,
    },
    /// ML-DSA alone (single-algorithm baseline).
    MlDsaOnly(MlDsaLevel),
    /// SLH-DSA alone (single-algorithm baseline).
    SlhDsaOnly(SlhDsaParams),
}

/// Number of suites: 3 x 12 hybrids, 3 ML-DSA-only, 12 SLH-DSA-only.
const SUITE_COUNT: usize = 3 * 12 + 3 + 12;

/// Every suite, in [`SignatureSuite::list_all`] order.
const ALL_SUITES: [SignatureSuite; SUITE_COUNT] = {
    let mut out = [SignatureSuite::DEFAULT; SUITE_COUNT];
    let mut i = 0;
    let mut m = 0;
    while m < MlDsaLevel::ALL.len() {
        let mut s = 0;
        while s < SlhDsaParams::ALL.len() {
            out[i] = SignatureSuite::Hybrid { ml_dsa: MlDsaLevel::ALL[m], slh_dsa: SlhDsaParams::ALL[s] };
            i += 1;
            s += 1;
        }
        m += 1;
    }
    let mut m = 0;
    while m < MlDsaLevel::ALL.len() {
        out[i] = SignatureSuite::MlDsaOnly(MlDsaLevel::ALL[m]);
        i += 1;
        m += 1;
    }
    let mut s = 0;
    while s < SlhDsaParams::ALL.len() {
        out[i] = SignatureSuite::SlhDsaOnly(SlhDsaParams::ALL[s]);
        i += 1;
        s += 1;
    }
    out
};

impl SignatureSuite {
    /// The qstate default: ML-DSA-87 + SLH-DSA-SHAKE-256f (both NIST category 5).
    pub const DEFAULT: SignatureSuite =
        SignatureSuite::Hybrid { ml_dsa: MlDsaLevel::MlDsa87, slh_dsa: SlhDsaParams::Shake256f };

    /// Every supported suite (51): the 36 hybrids (ML-DSA-44, 65, 87, each with every SLH-DSA set in
    /// [`SlhDsaParams::ALL`] order), then ML-DSA-only, then SLH-DSA-only. The order is stable.
    pub fn list_all() -> &'static [SignatureSuite] {
        &ALL_SUITES
    }

    /// The ML-DSA half, if the suite has one.
    pub const fn ml_dsa(self) -> Option<MlDsaLevel> {
        match self {
            SignatureSuite::Hybrid { ml_dsa, .. } | SignatureSuite::MlDsaOnly(ml_dsa) => Some(ml_dsa),
            SignatureSuite::SlhDsaOnly(_) => None,
        }
    }

    /// The SLH-DSA half, if the suite has one.
    pub const fn slh_dsa(self) -> Option<SlhDsaParams> {
        match self {
            SignatureSuite::Hybrid { slh_dsa, .. } | SignatureSuite::SlhDsaOnly(slh_dsa) => Some(slh_dsa),
            SignatureSuite::MlDsaOnly(_) => None,
        }
    }

    /// True for [`SignatureSuite::Hybrid`].
    pub const fn is_hybrid(self) -> bool {
        matches!(self, SignatureSuite::Hybrid { .. })
    }

    /// Stable string id: `mldsa87+slh-shake-256f`, `mldsa65`, `slh-sha2-128s`, ... (same as
    /// `Display`; parse with [`str::parse`]).
    pub fn id(self) -> String {
        self.to_string()
    }

    /// Human-readable name, e.g. `ML-DSA-87 + SLH-DSA-SHAKE-256f`.
    pub fn name(self) -> String {
        match self {
            SignatureSuite::Hybrid { ml_dsa, slh_dsa } => format!("{} + {}", ml_dsa.name(), slh_dsa.name()),
            SignatureSuite::MlDsaOnly(l) => l.name().to_owned(),
            SignatureSuite::SlhDsaOnly(p) => p.name().to_owned(),
        }
    }

    /// NIST security category: the component's category for single-algorithm suites, the lower of the
    /// two for hybrids (see the module docs).
    pub const fn nist_category(self) -> u8 {
        match self {
            SignatureSuite::Hybrid { ml_dsa, slh_dsa } => {
                let (a, b) = (ml_dsa.nist_category(), slh_dsa.nist_category());
                if a < b { a } else { b }
            }
            SignatureSuite::MlDsaOnly(l) => l.nist_category(),
            SignatureSuite::SlhDsaOnly(p) => p.nist_category(),
        }
    }

    /// One-byte wire code (see the module docs). Never 0.
    pub const fn code(self) -> u8 {
        match self {
            SignatureSuite::Hybrid { ml_dsa, slh_dsa } => (ml_dsa.nibble() << 4) | slh_dsa.nibble(),
            SignatureSuite::MlDsaOnly(l) => 0x40 | l.nibble(),
            SignatureSuite::SlhDsaOnly(p) => 0x80 | p.nibble(),
        }
    }

    /// Parse a wire code; every byte that is not the code of a supported suite is rejected.
    pub fn from_code(code: u8) -> Result<Self> {
        ALL_SUITES.iter().copied().find(|s| s.code() == code).ok_or(Error::Encoding("unknown signature suite code"))
    }

    /// ML-DSA verifying key length (0 without an ML-DSA half).
    pub const fn ml_dsa_verifying_key_len(self) -> usize {
        match self.ml_dsa() {
            Some(l) => l.verifying_key_len(),
            None => 0,
        }
    }

    /// SLH-DSA verifying key length (0 without an SLH-DSA half).
    pub const fn slh_dsa_verifying_key_len(self) -> usize {
        match self.slh_dsa() {
            Some(p) => p.verifying_key_len(),
            None => 0,
        }
    }

    /// ML-DSA signature length (0 without an ML-DSA half).
    pub const fn ml_dsa_signature_len(self) -> usize {
        match self.ml_dsa() {
            Some(l) => l.signature_len(),
            None => 0,
        }
    }

    /// SLH-DSA signature length (0 without an SLH-DSA half).
    pub const fn slh_dsa_signature_len(self) -> usize {
        match self.slh_dsa() {
            Some(p) => p.signature_len(),
            None => 0,
        }
    }

    /// Length of an encoded [`crate::keys::HybridPublicKey`] of this suite:
    /// version ‖ suite code ‖ ML-DSA vk ‖ SLH-DSA vk.
    pub const fn encoded_public_key_len(self) -> usize {
        2 + self.ml_dsa_verifying_key_len() + self.slh_dsa_verifying_key_len()
    }

    /// Length of an encoded [`crate::hybrid::HybridSignature`] of this suite:
    /// version ‖ suite code ‖ ML-DSA signature ‖ SLH-DSA signature.
    pub const fn encoded_signature_len(self) -> usize {
        2 + self.ml_dsa_signature_len() + self.slh_dsa_signature_len()
    }
}

impl Default for SignatureSuite {
    fn default() -> Self {
        SignatureSuite::DEFAULT
    }
}

impl fmt::Display for SignatureSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureSuite::Hybrid { ml_dsa, slh_dsa } => write!(f, "{}+{}", ml_dsa.id(), slh_dsa.id()),
            SignatureSuite::MlDsaOnly(l) => f.write_str(l.id()),
            SignatureSuite::SlhDsaOnly(p) => f.write_str(p.id()),
        }
    }
}

impl FromStr for SignatureSuite {
    type Err = Error;

    /// Parse a stable id: `<mldsa id>+<slh id>`, `<mldsa id>` or `<slh id>`; exact, lowercase, no
    /// whitespace.
    fn from_str(s: &str) -> Result<Self> {
        let unknown = || Error::UnknownSuite(s.to_owned());
        match s.split_once('+') {
            Some((ml, slh)) => Ok(SignatureSuite::Hybrid {
                ml_dsa: ml.parse().map_err(|_| unknown())?,
                slh_dsa: slh.parse().map_err(|_| unknown())?,
            }),
            None => {
                if let Ok(l) = s.parse::<MlDsaLevel>() {
                    Ok(SignatureSuite::MlDsaOnly(l))
                } else if let Ok(p) = s.parse::<SlhDsaParams>() {
                    Ok(SignatureSuite::SlhDsaOnly(p))
                } else {
                    Err(unknown())
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// serde: suites travel as their stable string ids
// ---------------------------------------------------------------------------------------------

#[cfg(feature = "serde")]
macro_rules! serde_as_id {
    ($($ty:ty),*) => {$(
        impl serde::Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }

        impl<'de> serde::Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
                let s = <std::borrow::Cow<'de, str> as serde::Deserialize>::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    )*};
}

#[cfg(feature = "serde")]
serde_as_id!(MlDsaLevel, SlhDsaParams, SignatureSuite);

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn list_all_is_complete_and_unique() {
        let all = SignatureSuite::list_all();
        assert_eq!(all.len(), 51);
        let ids: HashSet<String> = all.iter().map(|s| s.id()).collect();
        let codes: HashSet<u8> = all.iter().map(|s| s.code()).collect();
        assert_eq!(ids.len(), 51);
        assert_eq!(codes.len(), 51);
        assert!(!codes.contains(&0));
        assert_eq!(all.iter().filter(|s| s.is_hybrid()).count(), 36);
        assert!(all.contains(&SignatureSuite::DEFAULT));
        for l in MlDsaLevel::ALL {
            assert!(all.contains(&SignatureSuite::MlDsaOnly(l)));
            for p in SlhDsaParams::ALL {
                assert!(all.contains(&SignatureSuite::Hybrid { ml_dsa: l, slh_dsa: p }));
                assert!(all.contains(&SignatureSuite::SlhDsaOnly(p)));
            }
        }
    }

    #[test]
    fn ids_round_trip_and_parsing_is_strict() {
        for &s in SignatureSuite::list_all() {
            assert_eq!(s.id().parse::<SignatureSuite>().unwrap(), s);
            assert_eq!(s.to_string(), s.id());
        }
        assert_eq!("mldsa87+slh-shake-256f".parse::<SignatureSuite>().unwrap(), SignatureSuite::DEFAULT);
        assert_eq!("mldsa65".parse::<SignatureSuite>().unwrap(), SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa65));
        assert_eq!(
            "slh-sha2-128s".parse::<SignatureSuite>().unwrap(),
            SignatureSuite::SlhDsaOnly(SlhDsaParams::Sha2_128s)
        );
        for bad in [
            "",
            "MLDSA87",
            "mldsa87 ",
            " mldsa87",
            "mldsa86",
            "mldsa87+",
            "+slh-shake-256f",
            "slh-shake-256f+mldsa87",
            "mldsa87+mldsa65",
            "mldsa87+slh-shake-256f+slh-shake-256s",
            "slh-shake-256",
            "slh-sha3-256f",
            "default",
        ] {
            assert!(
                matches!(bad.parse::<SignatureSuite>(), Err(Error::UnknownSuite(ref s)) if s == bad),
                "{bad:?} must be rejected"
            );
        }
        assert!("mldsa44".parse::<MlDsaLevel>().is_ok() && "slh-shake-128f".parse::<SlhDsaParams>().is_ok());
        assert!("slh-shake-128f".parse::<MlDsaLevel>().is_err() && "mldsa44".parse::<SlhDsaParams>().is_err());
    }

    #[test]
    fn wire_codes_round_trip_and_reject_everything_else() {
        let valid: HashSet<u8> = SignatureSuite::list_all().iter().map(|s| s.code()).collect();
        for code in 0..=u8::MAX {
            match SignatureSuite::from_code(code) {
                Ok(s) => {
                    assert!(valid.contains(&code));
                    assert_eq!(s.code(), code);
                }
                Err(e) => {
                    assert!(!valid.contains(&code), "code {code:#04x}");
                    assert!(matches!(e, Error::Encoding(_)));
                }
            }
        }
        // The pre-suite ids keep their meaning.
        assert_eq!(SignatureSuite::DEFAULT.code(), 1);
        assert_eq!(
            SignatureSuite::from_code(2).unwrap(),
            SignatureSuite::Hybrid { ml_dsa: MlDsaLevel::MlDsa87, slh_dsa: SlhDsaParams::Shake256s }
        );
    }

    #[test]
    fn categories_and_sizes_follow_fips_tables() {
        let cat = |s: &str| s.parse::<SignatureSuite>().unwrap().nist_category();
        assert_eq!(cat("mldsa44"), 2);
        assert_eq!(cat("mldsa65"), 3);
        assert_eq!(cat("mldsa87"), 5);
        assert_eq!(cat("slh-shake-128f"), 1);
        assert_eq!(cat("slh-sha2-192s"), 3);
        assert_eq!(cat("slh-shake-256s"), 5);
        assert_eq!(cat("mldsa87+slh-shake-256f"), 5);
        assert_eq!(cat("mldsa87+slh-sha2-128s"), 1, "hybrid category is the lower half");
        assert_eq!(cat("mldsa44+slh-shake-192f"), 2);
        let d = SignatureSuite::DEFAULT;
        assert_eq!(d.encoded_public_key_len(), 2658, "unchanged from the pre-suite encoding");
        assert_eq!(d.encoded_signature_len(), 2 + 4627 + 49856);
        let ml = SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa44);
        assert_eq!((ml.encoded_public_key_len(), ml.encoded_signature_len()), (2 + 1312, 2 + 2420));
        let slh = SignatureSuite::SlhDsaOnly(SlhDsaParams::Sha2_128s);
        assert_eq!((slh.encoded_public_key_len(), slh.encoded_signature_len()), (2 + 32, 2 + 7856));
        for p in SlhDsaParams::ALL {
            assert_eq!(p.is_fast(), p.id().ends_with('f'));
            assert_eq!(p.is_sha2(), p.id().contains("sha2"));
        }
    }

    #[test]
    fn names_match_the_slh_dsa_crate() {
        use slh_dsa::ParameterSet;
        let names = [
            <slh_dsa::Shake128s as ParameterSet>::NAME,
            <slh_dsa::Shake128f as ParameterSet>::NAME,
            <slh_dsa::Shake192s as ParameterSet>::NAME,
            <slh_dsa::Shake192f as ParameterSet>::NAME,
            <slh_dsa::Shake256s as ParameterSet>::NAME,
            <slh_dsa::Shake256f as ParameterSet>::NAME,
            <slh_dsa::Sha2_128s as ParameterSet>::NAME,
            <slh_dsa::Sha2_128f as ParameterSet>::NAME,
            <slh_dsa::Sha2_192s as ParameterSet>::NAME,
            <slh_dsa::Sha2_192f as ParameterSet>::NAME,
            <slh_dsa::Sha2_256s as ParameterSet>::NAME,
            <slh_dsa::Sha2_256f as ParameterSet>::NAME,
        ];
        for (p, name) in SlhDsaParams::ALL.iter().zip(names) {
            assert_eq!(p.name(), name);
        }
        assert_eq!(SignatureSuite::DEFAULT.name(), "ML-DSA-87 + SLH-DSA-SHAKE-256f");
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_uses_string_ids() {
        for &s in SignatureSuite::list_all() {
            let json = serde_json::to_string(&s).unwrap();
            assert_eq!(json, format!("\"{}\"", s.id()));
            assert_eq!(serde_json::from_str::<SignatureSuite>(&json).unwrap(), s);
        }
        assert!(serde_json::from_str::<SignatureSuite>("\"mldsa88\"").is_err());
        assert_eq!(serde_json::to_string(&MlDsaLevel::MlDsa65).unwrap(), "\"mldsa65\"");
        assert_eq!(serde_json::from_str::<SlhDsaParams>("\"slh-sha2-256f\"").unwrap(), SlhDsaParams::Sha2_256f);
    }
}
