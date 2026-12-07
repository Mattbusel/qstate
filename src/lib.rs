//! qstate: post-quantum hybrid signatures (ML-DSA and SLH-DSA, both required) with continuously
//! evolving, proactively refreshed distributed secret state.
//!
//! A signature is valid only if both FIPS 204 ML-DSA and FIPS 205 SLH-DSA verify, so a forgery must
//! break both the lattice and the hash-based foundation. qstate composes standard primitives only
//! (FIPS 204 ML-DSA, FIPS 205 SLH-DSA, FIPS 202 SHA-3/SHAKE256, Shamir secret sharing,
//! Herzberg-Jarecki-Krawczyk-Yung proactive refresh) and invents no new primitive. The signature
//! algorithms come from the RustCrypto `ml-dsa` and `slh-dsa` crates and are checked against NIST
//! ACVP vectors; quantum resistance is that of those standards. No independent audit has been
//! performed yet, of qstate or of those crates.
//!
//! # Two layers
//!
//! * **Layer A, signing (no key is ever reconstructed).** Every node owns an independent hybrid
//!   key ([`keys`], [`hybrid`]: a signature is valid only if ML-DSA-87 *and* SLH-DSA verify) that
//!   evolves with a one-way ratchet mixed with fresh entropy ([`ratchet`]). An action is authorized
//!   by `t` of `n` such signatures under a [`policy::KeySet`]; the key set rotates to the next
//!   epoch only with `t` signatures from the current one. [`chain`] is a small ledger state machine
//!   on top (nonces, chain id, key set epoch, expiry). This is a policy threshold (`t` full
//!   signatures), not a threshold signature scheme: no standardized threshold ML-DSA or SLH-DSA
//!   exists to build on (research gap G1).
//! * **Layer B, custody (does reconstruct, on recovery only).** Each node's 32-byte master seed is
//!   Shamir-shared `t`-of-`n` over GF(2^8) ([`gf256`], [`shamir`]) and proactively refreshed
//!   ([`proactive`]), so a thief must collect `t` shares of one refresh epoch. Refresh is not
//!   verifiable: no post-quantum VSS is implemented (gap G2), so dealers are assumed honest.
//!
//! [`parallel`] runs batch signing and verification on rayon; [`sim`] is a mobile-adversary
//! simulator over the real objects; [`hash`] is the single domain-separation encoder.
//!
//! # Signature suites
//!
//! Node keys default to the hybrid ML-DSA-87 + SLH-DSA-SHAKE-256f ([`SignatureSuite::DEFAULT`]).
//! [`suite`] lists every other supported combination: any ML-DSA level (44, 65, 87) with any SLH-DSA
//! parameter set (SHAKE or SHA2, 128/192/256, `s` or `f`), and each algorithm alone as a
//! single-algorithm baseline. Every layer (keys, ratchet, policy, chain, parallel, sim) works with
//! every suite, and every encoding carries the suite code. The optional `serde` feature (off by
//! default) adds `Serialize`/`Deserialize` for public types only (suites travel as their string ids,
//! keys and signatures as hex of their canonical encodings); no secret type implements them.
//!
//! # Quick start
//!
//! A 2-of-3 policy over three independent hybrid keys (run with `--release`: SLH-DSA signing is
//! slow in debug builds):
//!
//! ```
//! use qstate::policy::{self, KeySet};
//! use qstate::{HybridSecretKey, SignatureSuite};
//!
//! let ctx = b"qstate/doc-example"; // FIPS 204/205 context string, at most 255 bytes
//! let sks = (0..3)
//!     .map(|_| HybridSecretKey::generate(SignatureSuite::DEFAULT))
//!     .collect::<qstate::Result<Vec<_>>>()?;
//! let keyset = KeySet::new(0, 2, sks.iter().map(|sk| sk.public_key().clone()).collect())?;
//!
//! let msg = b"transfer 10 units";
//! let auths = vec![keyset.authorize(0, &sks[0], msg, ctx)?, keyset.authorize(2, &sks[2], msg, ctx)?];
//! let approval = policy::verify_threshold(&keyset, msg, ctx, &auths)?;
//! assert_eq!(approval.signers, vec![0, 2]);
//!
//! // One signature is not enough, and an authorization does not transfer to another message.
//! assert!(policy::verify_threshold(&keyset, msg, ctx, &auths[..1]).is_err());
//! assert!(policy::verify_threshold(&keyset, b"transfer 99 units", ctx, &auths).is_err());
//! # Ok::<(), qstate::Error>(())
//! ```
//!
//! # Documentation map (repository files)
//!
//! * `README.md`: overview, limitations, how to run tests, benches, examples and fuzz targets.
//! * `docs/THREAT_MODEL.md`: system model, adversaries, security goals and non-goals.
//! * `docs/ARCHITECTURE.md`: layers, per-epoch data flow, the distributed demo's messages,
//!   parallelism and what is actually vectorized, memory hygiene.
//! * `docs/PAPER.md`: research paper (design, security analysis, evaluation, research gaps G1-G5).
//! * `DESIGN.md`: the build contract and implementation notes; `bench-results/SUMMARY.md`: every
//!   recorded measurement and how to reproduce it.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod chain;
pub mod error;
pub mod gf256;
pub mod hash;
pub mod hybrid;
pub mod keys;
pub mod parallel;
pub mod policy;
pub mod proactive;
pub mod ratchet;
pub mod shamir;
pub mod sim;
pub mod suite;

#[cfg(feature = "serde")]
mod serde_hex;

pub use error::{Error, Result};
pub use hybrid::{HybridSignature, sign, verify};
pub use keys::{HybridPublicKey, HybridSecretKey, MasterSeed, SlhParams};
pub use proactive::Committee;
pub use ratchet::{NodeKeyState, RotationStatement};
pub use shamir::{Params, Share};
pub use suite::{MlDsaLevel, SignatureSuite, SlhDsaParams};
