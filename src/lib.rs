//! qstate: experimental post-quantum hybrid signatures with continuously evolving, proactively
//! refreshed distributed secret state.
//!
//! **Status: research software. Not audited, not for production use.** qstate composes standard
//! primitives (FIPS 204 ML-DSA-87, FIPS 205 SLH-DSA-SHAKE-256f/s, FIPS 202 SHA-3/SHAKE256, Shamir
//! secret sharing, Herzberg-Jarecki-Krawczyk-Yung proactive refresh); it invents no new primitive.
//! The signature algorithms come from the RustCrypto `ml-dsa` 0.1.2 and `slh-dsa` 0.2.0 crates,
//! whose own READMEs state that they have never been independently audited. Quantum resistance is
//! inherited from those standards and their assumptions; nothing here proves more.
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
//! # Quick start
//!
//! A 2-of-3 policy over three independent hybrid keys (run with `--release`: SLH-DSA signing is
//! slow in debug builds):
//!
//! ```
//! use qstate::policy::{self, KeySet};
//! use qstate::{HybridSecretKey, SlhParams};
//!
//! let ctx = b"qstate/doc-example"; // FIPS 204/205 context string, at most 255 bytes
//! let sks = (0..3)
//!     .map(|_| HybridSecretKey::generate(SlhParams::Shake256f))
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

pub mod error;
pub mod hash;
pub mod gf256;
pub mod shamir;
pub mod proactive;
pub mod keys;
pub mod hybrid;
pub mod ratchet;
pub mod policy;
pub mod parallel;
pub mod chain;
pub mod sim;

pub use error::{Error, Result};
pub use hybrid::{HybridSignature, sign, verify};
pub use keys::{HybridPublicKey, HybridSecretKey, MasterSeed, SlhParams};
pub use proactive::Committee;
pub use ratchet::{NodeKeyState, RotationStatement};
pub use shamir::{Params, Share};
