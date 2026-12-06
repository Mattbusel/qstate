//! Error type shared by every qstate module.
//!
//! Errors never carry secret material: only public indices, epochs, lengths and static
//! descriptions.

/// Convenience alias used throughout the crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Everything that can go wrong in qstate.
///
/// The enum is `#[non_exhaustive]` so later layers (policy, chain, sim) can add variants without
/// breaking downstream matches.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Threshold parameters are out of range (need `1 <= t <= n <= 255`).
    #[error("invalid threshold parameters: t={t}, n={n} (need 1 <= t <= n <= 255)")]
    InvalidParams {
        /// Requested threshold.
        t: usize,
        /// Requested number of shares.
        n: usize,
    },

    /// A secret (or share payload) of length zero was supplied.
    #[error("secret must not be empty")]
    EmptySecret,

    /// Fewer shares than the threshold were supplied.
    #[error("not enough shares: need {need}, got {got}")]
    NotEnoughShares {
        /// Shares required.
        need: usize,
        /// Shares supplied.
        got: usize,
    },

    /// Two shares carry the same x-coordinate.
    #[error("duplicate share index {0}")]
    DuplicateShareIndex(u8),

    /// No share / node with this index exists.
    #[error("unknown share index {0}")]
    UnknownShareIndex(u8),

    /// Share index 0 would be the secret itself and is never valid.
    #[error("share index 0 is invalid (x = 0 is the secret)")]
    ZeroShareIndex,

    /// Shares (or refresh contributions) belong to different epochs.
    #[error("epoch mismatch: expected {expected}, found {found}")]
    EpochMismatch {
        /// Epoch the operation expected.
        expected: u64,
        /// Epoch actually found.
        found: u64,
    },

    /// Shares disagree about the threshold they were dealt with.
    #[error("threshold mismatch: expected {expected}, found {found}")]
    ThresholdMismatch {
        /// Threshold the operation expected.
        expected: u8,
        /// Threshold actually found.
        found: u8,
    },

    /// Byte strings that must have equal length do not.
    #[error("length mismatch: expected {expected}, found {found}")]
    LengthMismatch {
        /// Expected length in bytes.
        expected: usize,
        /// Actual length in bytes.
        found: usize,
    },

    /// More than `t` shares were supplied and the extra ones do not lie on the same polynomial.
    #[error("shares are inconsistent (extra shares do not match the interpolated polynomial)")]
    InconsistentShares,

    /// A refresh contribution was addressed to a different share index.
    #[error("refresh contribution addressed to index {found}, expected {expected}")]
    WrongRecipient {
        /// Index of the share being refreshed.
        expected: u8,
        /// Recipient index on the contribution.
        found: u8,
    },

    /// Two refresh contributions came from the same dealer.
    #[error("duplicate refresh dealer {0}")]
    DuplicateDealer(u8),

    /// A published hash commitment does not match the share it should commit to.
    #[error("share does not match its published commitment")]
    CommitmentMismatch,

    /// An epoch counter would overflow `u64`.
    #[error("epoch counter overflow")]
    EpochOverflow,

    /// FIPS 204/205 context strings are limited to 255 bytes.
    #[error("context string too long: {0} bytes (max 255)")]
    ContextTooLong(usize),

    /// The underlying signature implementation reported a failure.
    #[error("signing failed: {0}")]
    Signing(&'static str),

    /// The secret key was explicitly erased (zeroized) and can no longer sign.
    #[error("secret key has been erased")]
    KeyErased,

    /// A signature did not verify.
    #[error("signature verification failed")]
    VerificationFailed,

    /// Malformed or wrongly sized encoding.
    #[error("malformed encoding: {0}")]
    Encoding(&'static str),

    /// The operating system randomness source failed.
    #[error("randomness source failure")]
    Rng,

    /// An epoch-evolution step does not belong to the state it is applied to.
    #[error("evolution mismatch: {0}")]
    EvolutionMismatch(&'static str),

    /// Fewer valid, distinct authorizations than the policy threshold.
    #[error("threshold not met: need {need}, got {got}")]
    ThresholdNotMet {
        /// Valid authorizations required.
        need: usize,
        /// Valid authorizations found.
        got: usize,
    },

    /// Authorization policy violation (policy layer).
    #[error("policy violation: {0}")]
    Policy(String),

    /// Ledger / transaction rule violation (chain layer).
    #[error("ledger rule violation: {0}")]
    Ledger(String),

    /// A dedicated rayon thread pool could not be built (parallel layer).
    #[error("thread pool error: {0}")]
    ThreadPool(String),

    /// Invalid adversary-simulator configuration (sim layer).
    #[error("invalid simulation config: {0}")]
    Simulation(String),

    /// A signature suite (or ML-DSA / SLH-DSA parameter set) id that qstate does not know.
    #[error("unknown signature suite id {0:?} (see SignatureSuite::list_all)")]
    UnknownSuite(String),
}
