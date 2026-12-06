//! Blockchain transaction authorization layer, independent of any real consensus protocol.
//!
//! This is a single-chain authorization state machine, not a blockchain: no blocks are gossiped,
//! no fork choice, no fees, no scripts, and nothing here follows Bitcoin consensus rules. It shows
//! how qstate's pieces fit a ledger:
//!
//! * an **account** is controlled by a [`crate::policy::KeySet`] (`t`-of-`n` independent keys of
//!   one [`crate::SignatureSuite`], hybrid ML-DSA-87 + SLH-DSA-SHAKE-256f by default); its
//!   [`AccountId`] is fixed at genesis and survives rotations;
//! * a [`Transaction`] has a canonical, strictly decoded, length-prefixed encoding and a 64-byte
//!   SHAKE256 [`Transaction::sighash`] (domain-separated, binds `chain_id`);
//! * members authorize the sighash through the policy layer, which also binds the key set epoch and
//!   fingerprint, under the FIPS context string [`CHAIN_TX_CTX`];
//! * the [`Ledger`] enforces replay protection: exact next nonce (same transaction twice, or
//!   out-of-order nonces), `chain_id` (cross-chain replay), key set epoch (transactions signed under
//!   a key set that has since been rotated), and expiry height;
//! * a [`Payload::RotateKeySet`] transaction applies a [`crate::policy::KeySetTransition`]; it
//!   needs `t` authorizations from the **current** key set, like any other transaction.

mod codec;
mod ledger;
mod tx;

pub use ledger::{Account, Effect, Ledger, Receipt, Rejection};
pub use tx::{
    AccountId, CHAIN_TX_CTX, MAX_DATA_LEN, MAX_SIG_LEN, MAX_TX_LEN, Payload, SIGHASH_LEN, SIGNED_TX_VERSION,
    SignedTransaction, TX_VERSION, Transaction,
};

#[cfg(test)]
mod tests;
