//! qstate-adapters: experimental, **application-level** adapters that put a qstate `t`-of-`n`
//! post-quantum key set (ML-DSA / SLH-DSA, see `qstate::SignatureSuite`) in front of existing
//! blockchain and custody workflows, plus the synthetic workload format external engineers use to
//! evaluate them.
//!
//! **Experimental research software. Not audited. Not production-certified.**
//!
//! # What "application-level" means here
//!
//! Every adapter in this crate works with unmodified chains. qstate authorizes a chain-native digest
//! (a Bitcoin BIP-143/BIP-341 sighash, an Ethereum EIP-712/EIP-191 digest, a Solana message) *off
//! chain*: a policy gate refuses to release the request to the chain's own signer unless `t` of `n`
//! qstate members signed it. The transaction that reaches the chain is still authorized on chain by
//! that chain's own scheme (ECDSA / Schnorr on Bitcoin, ECDSA on Ethereum EOAs, Ed25519 on Solana),
//! which is **not post-quantum**. An attacker who can forge those classical signatures (for example
//! with a large quantum computer) bypasses the gate entirely, because the chain never sees the qstate
//! signatures. Native post-quantum verification by the chain itself is
//! [`IntegrationLevel::RequiresConsensusChange`] and is not implemented anywhere in this crate; each
//! adapter's `CAPABILITIES` table lists what is implemented and what would need a consensus change.
//!
//! # Modules
//!
//! * [`gate`]: the generic policy gate ([`gate::PolicyGate`]) and the synthetic signing committee
//!   ([`gate::SigningCommittee`]) every adapter uses.
//! * [`bitcoin`]: BIP-143 (P2WPKH) and BIP-341 (P2TR key path) sighashes computed with the `bitcoin`
//!   crate, a `t`-of-`n` co-signing gate, and the classical secp256k1 signer behind it.
//! * [`ethereum`]: Keccak-256, EIP-191 and EIP-712 hashing (checked against the EIP-712 "Mail"
//!   example), digests authorized off chain.
//! * [`solana`]: legacy message serialization (compact-u16 arrays) and raw message bytes authorized
//!   off chain; the size and compute limits that block on-chain verification today.
//! * [`custody`]: an institutional custody workflow entirely at application level: amount tiers with
//!   different thresholds, role quorums, allowlists, time locks, withdrawal lifecycle with replay
//!   protection, a hybrid-signed hash-chained audit log, key ceremony and node recovery.
//! * [`workload`]: the JSON Lines workload format (`workloads/schema.json`), loader and validator.
//! * [`eval`]: [`eval::evaluate_workload`], the hook `qstate-eval` calls: per-item outcomes and
//!   timings measured on the running machine.
//!
//! # Plugging in a custom chain
//!
//! Implement [`ChainAdapter`] and register it in a [`Registry`]; workload lines whose `chain` field
//! names it are then validated and evaluated by your adapter. See `examples/custom_chain.rs` and
//! `docs/ADAPTERS.md`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bitcoin;
pub mod custody;
pub mod ethereum;
pub mod eval;
pub mod gate;
pub mod solana;
pub mod workload;

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

pub use eval::{EvalParams, WorkloadEvaluation, evaluate_items, evaluate_workload};
pub use gate::{GateApproval, PolicyGate, SigningCommittee};
pub use workload::{Workload, WorkloadError, WorkloadItem, load_workload, parse_workload};

/// Sentence every report built from this crate's output must carry.
pub const DISCLAIMER: &str = "Experimental research software. Not audited. Not production-certified.";

/// Label for every evaluation result: what the numbers are and what they are not.
pub const LABEL: &str = "application-level demonstration over synthetic data: qstate authorizes chain digests off \
chain; on-chain security is unchanged (ECDSA / Schnorr / Ed25519, which are not post-quantum); no quantum \
cryptanalysis performed";

/// How deeply an adapter capability integrates with a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntegrationLevel {
    /// Works today with the unmodified chain. qstate authorizes off chain; on-chain security is still
    /// whatever the chain uses (ECDSA / Schnorr / Ed25519), which is NOT post-quantum.
    ApplicationLevel,
    /// Native on-chain post-quantum verification. Needs a consensus change (soft/hard fork, new
    /// precompile or runtime feature); not possible on mainnet today and not implemented here.
    RequiresConsensusChange,
}

impl IntegrationLevel {
    /// Stable string id: `application-level` or `requires-consensus-change`.
    pub fn as_str(self) -> &'static str {
        match self {
            IntegrationLevel::ApplicationLevel => "application-level",
            IntegrationLevel::RequiresConsensusChange => "requires-consensus-change",
        }
    }
}

impl fmt::Display for IntegrationLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One row of an adapter's capability table: what exists, at which integration level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Capability {
    /// Short name.
    pub name: &'static str,
    /// Integration level this capability needs.
    pub level: IntegrationLevel,
    /// Whether this crate implements it (`false` for every consensus-change row).
    pub implemented: bool,
    /// What it does, or what it would need.
    pub description: &'static str,
}

/// Errors raised by adapters and the evaluation hook (never carry secret material).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AdapterError {
    /// Malformed or unsupported input.
    #[error("invalid input: {0}")]
    Invalid(String),
    /// Error from the qstate library.
    #[error(transparent)]
    Qstate(#[from] qstate::Error),
    /// Reading a workload or policy file failed.
    #[error("i/o error on {path}: {message}")]
    Io {
        /// File path.
        path: String,
        /// Error text.
        message: String,
    },
    /// The workload failed validation (every problem found, with line numbers).
    #[error("{}", workload::format_errors(.0))]
    Workload(Vec<WorkloadError>),
}

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, AdapterError>;

/// A policy-level refusal: the request was rejected (by the gate, the ledger or the custody policy).
/// This is an expected evaluation outcome, not an error.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rejected(pub String);

impl fmt::Display for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Rejected {}

/// What an adapter reports for an accepted item (public data only).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Accepted {
    /// Chain-native digest or message hash that was authorized, hex (public).
    pub digest_hex: Option<String>,
    /// Short human-readable detail (for example "classical ECDSA signature verified").
    pub detail: Option<String>,
}

/// A chain integration the evaluator can drive. Implemented by every built-in adapter; implement it
/// to evaluate your own chain or workflow with qstate (see `examples/custom_chain.rs`).
///
/// An adapter turns one [`WorkloadItem`] into the exact bytes the qstate key set authorizes, asks the
/// [`eval::SignerHandle`] for authorizations (timed as signing), checks them (timed as verification
/// through the handle) and applies whatever application-level effect follows. Policy refusals are
/// returned as [`Rejected`]; only broken input or library failures are errors.
pub trait ChainAdapter {
    /// Chain name used in the workload `chain` field: lowercase `[a-z][a-z0-9-]*`, at most 32 chars.
    fn chain(&self) -> &str;
    /// Integration level of what [`ChainAdapter::evaluate`] does.
    fn integration_level(&self) -> IntegrationLevel;
    /// Item `type` values this adapter accepts.
    fn item_types(&self) -> Vec<&'static str>;
    /// Check an item's fields without evaluating it (called by [`Workload::validate`]).
    fn validate(&self, item: &WorkloadItem) -> core::result::Result<(), String>;
    /// Evaluate one item.
    fn evaluate(
        &mut self,
        item: &WorkloadItem,
        signer: &mut eval::SignerHandle<'_>,
    ) -> Result<core::result::Result<Accepted, Rejected>>;
}

/// Chain adapters by name. [`Registry::builtin`] holds `qstate`, `bitcoin`, `ethereum`, `solana` and
/// `custody`; [`Registry::register`] adds or replaces one.
pub struct Registry {
    adapters: BTreeMap<String, Box<dyn ChainAdapter>>,
}

impl Registry {
    /// Empty registry.
    pub fn empty() -> Self {
        Registry { adapters: BTreeMap::new() }
    }

    /// The built-in adapters, configured from `params` (chain id, custody policy).
    pub fn builtin(params: &EvalParams) -> Result<Self> {
        let mut r = Registry::empty();
        r.register(Box::new(eval::LedgerAdapter::new(params.chain_id).with_initial_balance(params.initial_balance)))?;
        r.register(Box::new(bitcoin::BitcoinAdapter::new(params.seed)?))?;
        r.register(Box::new(ethereum::EthereumAdapter::new()))?;
        r.register(Box::new(solana::SolanaAdapter::new(params.seed)))?;
        r.register(Box::new(custody::CustodyAdapter::new(params.custody_policy.clone())))?;
        Ok(r)
    }

    /// Add an adapter (replaces one with the same chain name). The name must be a valid chain name.
    pub fn register(&mut self, adapter: Box<dyn ChainAdapter>) -> Result<()> {
        let name = adapter.chain().to_string();
        if !workload::is_valid_chain_name(&name) {
            return Err(AdapterError::Invalid(format!(
                "chain name {name:?} must match [a-z][a-z0-9-]* and be at most 32 characters"
            )));
        }
        self.adapters.insert(name, adapter);
        Ok(())
    }

    /// Registered chain names, sorted.
    pub fn chains(&self) -> Vec<String> {
        self.adapters.keys().cloned().collect()
    }

    /// Adapter for `chain`.
    pub fn get(&self, chain: &str) -> Option<&dyn ChainAdapter> {
        self.adapters.get(chain).map(|a| a.as_ref())
    }

    /// Mutable adapter for `chain`.
    pub fn get_mut(&mut self, chain: &str) -> Option<&mut (dyn ChainAdapter + 'static)> {
        self.adapters.get_mut(chain).map(|a| a.as_mut())
    }
}

impl fmt::Debug for Registry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registry").field("chains", &self.chains()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integration_level_ids_are_stable() {
        assert_eq!(IntegrationLevel::ApplicationLevel.as_str(), "application-level");
        assert_eq!(IntegrationLevel::RequiresConsensusChange.as_str(), "requires-consensus-change");
        assert_eq!(serde_json::to_string(&IntegrationLevel::ApplicationLevel).unwrap(), "\"application-level\"");
        assert_eq!(
            serde_json::from_str::<IntegrationLevel>("\"requires-consensus-change\"").unwrap(),
            IntegrationLevel::RequiresConsensusChange
        );
    }

    #[test]
    fn every_adapter_declares_application_level_and_no_implemented_consensus_rows() {
        for (level, caps) in [
            (bitcoin::INTEGRATION_LEVEL, bitcoin::CAPABILITIES),
            (ethereum::INTEGRATION_LEVEL, ethereum::CAPABILITIES),
            (solana::INTEGRATION_LEVEL, solana::CAPABILITIES),
            (custody::INTEGRATION_LEVEL, custody::CAPABILITIES),
        ] {
            assert_eq!(level, IntegrationLevel::ApplicationLevel);
            assert!(caps.iter().any(|c| c.implemented && c.level == IntegrationLevel::ApplicationLevel));
            for c in caps {
                // Nothing that needs a consensus change is claimed as implemented.
                if c.level == IntegrationLevel::RequiresConsensusChange {
                    assert!(!c.implemented, "{} claims a consensus-change capability", c.name);
                }
            }
        }
    }

    #[test]
    fn builtin_registry_names() {
        let r = Registry::builtin(&EvalParams::default()).unwrap();
        assert_eq!(r.chains(), vec!["bitcoin", "custody", "ethereum", "qstate", "solana"]);
    }
}
