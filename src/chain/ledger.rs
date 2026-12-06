//! Ledger state machine: accounts bound to key sets, replay rules, key set rotation.

use std::collections::BTreeMap;

use rayon::prelude::*;

use super::tx::{AccountId, CHAIN_TX_CTX, MAX_DATA_LEN, Payload, SignedTransaction, Transaction};
use crate::Error;
use crate::hash::sha3_256_ds;
use crate::parallel;
use crate::policy::{KeySet, ThresholdApproval};

/// Account state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    keyset: KeySet,
    nonce: u64,
    balance: u64,
}

impl Account {
    /// The key set currently controlling the account.
    pub fn keyset(&self) -> &KeySet {
        &self.keyset
    }

    /// Current key set epoch (transactions must carry exactly this epoch).
    pub fn epoch(&self) -> u64 {
        self.keyset.epoch()
    }

    /// Next expected nonce (transactions must carry exactly this nonce).
    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    /// Balance in base units.
    pub fn balance(&self) -> u64 {
        self.balance
    }
}

/// Why a transaction was not applied. The ledger is unchanged after any rejection.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Rejection {
    /// Transaction is for a different chain (cross-chain replay).
    #[error("wrong chain: ledger is chain {expected}, transaction is for chain {found}")]
    WrongChain {
        /// This ledger's chain id.
        expected: u64,
        /// The transaction's chain id.
        found: u64,
    },
    /// No such account.
    #[error("unknown account {0}")]
    UnknownAccount(AccountId),
    /// Ledger height is past the transaction's expiry height.
    #[error("expired: valid through height {expiry_height}, ledger is at height {height}")]
    Expired {
        /// Last valid height of the transaction.
        expiry_height: u64,
        /// Current ledger height.
        height: u64,
    },
    /// Transaction carries a key set epoch other than the account's current one (stale-epoch
    /// replay after a rotation, or a transaction for a future key set).
    #[error("key set epoch mismatch: account is at epoch {current}, transaction says {found}")]
    EpochMismatch {
        /// The account's current key set epoch.
        current: u64,
        /// The transaction's epoch.
        found: u64,
    },
    /// Nonce is not the account's next nonce (replay, or out-of-order submission).
    #[error("bad nonce: expected {expected}, found {found}")]
    BadNonce {
        /// The account's next nonce.
        expected: u64,
        /// The transaction's nonce.
        found: u64,
    },
    /// The authorizations do not satisfy the account's current key set.
    #[error("not authorized: {0}")]
    Unauthorized(Error),
    /// Balance too low for the transfer.
    #[error("insufficient balance: have {balance}, need {needed}")]
    InsufficientBalance {
        /// Current balance.
        balance: u64,
        /// Amount requested.
        needed: u64,
    },
    /// Transfer recipient does not exist.
    #[error("unknown recipient {0}")]
    UnknownRecipient(AccountId),
    /// Key set transition does not start from the account's current key set.
    #[error("invalid key set transition: {0}")]
    InvalidTransition(Error),
    /// Payload violates a structural limit.
    #[error("invalid payload: {0}")]
    InvalidPayload(&'static str),
    /// Genesis account already exists.
    #[error("account {0} already exists")]
    AccountExists(AccountId),
    /// A counter or balance would overflow.
    #[error("arithmetic overflow")]
    Overflow,
}

impl From<Rejection> for Error {
    fn from(r: Rejection) -> Self {
        Error::Ledger(r.to_string())
    }
}

/// State change made by an applied transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Effect {
    /// Units moved to another (or the same) account.
    Transferred {
        /// Recipient.
        to: AccountId,
        /// Amount moved.
        amount: u64,
    },
    /// The account's key set was replaced.
    KeySetRotated {
        /// Epoch retired.
        from_epoch: u64,
        /// Epoch entered.
        to_epoch: u64,
        /// Fingerprint of the new key set.
        #[cfg_attr(feature = "serde", serde(with = "crate::serde_hex::array32"))]
        new_fingerprint: [u8; 32],
    },
    /// Application data recorded (only the nonce changed).
    DataRecorded {
        /// Length of the data.
        len: usize,
    },
}

/// Record of an applied transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Receipt {
    /// [`Transaction::txid`].
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_hex::array32"))]
    pub txid: [u8; 32],
    /// Acting account.
    pub account: AccountId,
    /// Nonce consumed.
    pub nonce: u64,
    /// Ledger height at which it was applied.
    pub height: u64,
    /// Which members of which key set authorized it.
    pub approval: ThresholdApproval,
    /// What changed.
    pub effect: Effect,
}

/// Pre-verification result for one transaction of a block: the key set it was checked against
/// and the verdict.
type PreVerified = Option<([u8; 32], Result<ThresholdApproval, Rejection>)>;

/// A single-chain ledger: an authorization state machine, independent of any consensus protocol.
///
/// Every transaction is checked, in this order (cheap checks first, signatures last):
/// chain id, account exists, not expired (`height <= expiry_height`), epoch equals the account's
/// key set epoch, nonce equals the account's next nonce, payload rules, and finally `>= t`
/// distinct valid authorizations (every half of the key set's suite) from the account's **current**
/// key set over the sighash.
/// Application is atomic: a rejected transaction changes nothing.
#[derive(Clone, Debug)]
pub struct Ledger {
    chain_id: u64,
    height: u64,
    accounts: BTreeMap<AccountId, Account>,
}

impl Ledger {
    /// Empty ledger for `chain_id` at height 0.
    pub fn new(chain_id: u64) -> Self {
        Ledger { chain_id, height: 0, accounts: BTreeMap::new() }
    }

    /// Chain identifier.
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Current height.
    pub fn height(&self) -> u64 {
        self.height
    }

    /// Account state, if it exists.
    pub fn account(&self, id: &AccountId) -> Option<&Account> {
        self.accounts.get(id)
    }

    /// All accounts in id order.
    pub fn accounts(&self) -> impl Iterator<Item = (&AccountId, &Account)> {
        self.accounts.iter()
    }

    /// Genesis allocation: create an account controlled by `keyset` with `balance`. The id is
    /// [`AccountId::from_keyset`] and stays fixed across later rotations.
    pub fn create_account(&mut self, keyset: KeySet, balance: u64) -> Result<AccountId, Rejection> {
        let id = AccountId::from_keyset(&keyset);
        if self.accounts.contains_key(&id) {
            return Err(Rejection::AccountExists(id));
        }
        self.accounts.insert(id, Account { keyset, nonce: 0, balance });
        Ok(id)
    }

    /// Advance the height by `blocks` (simulates block production) and return the new height.
    pub fn advance_height(&mut self, blocks: u64) -> Result<u64, Rejection> {
        self.height = self.height.checked_add(blocks).ok_or(Rejection::Overflow)?;
        Ok(self.height)
    }

    /// SHA3-256 commitment to the whole state: chain id, height, and every account's id, key set
    /// fingerprint, nonce and balance in id order.
    pub fn state_root(&self) -> [u8; 32] {
        let mut records = Vec::with_capacity(self.accounts.len() * 80);
        for (id, a) in &self.accounts {
            records.extend_from_slice(&id.0);
            records.extend_from_slice(&a.keyset.fingerprint());
            records.extend_from_slice(&a.nonce.to_le_bytes());
            records.extend_from_slice(&a.balance.to_le_bytes());
        }
        sha3_256_ds(
            "chain-state-root",
            &[
                &self.chain_id.to_le_bytes(),
                &self.height.to_le_bytes(),
                &(self.accounts.len() as u64).to_le_bytes(),
                &records,
            ],
        )
    }

    /// All checks except signatures (cheap; usable by a mempool to drop junk before verifying).
    pub fn check(&self, tx: &Transaction) -> Result<&Account, Rejection> {
        if tx.chain_id != self.chain_id {
            return Err(Rejection::WrongChain { expected: self.chain_id, found: tx.chain_id });
        }
        let acct = self.accounts.get(&tx.account).ok_or(Rejection::UnknownAccount(tx.account))?;
        if self.height > tx.expiry_height {
            return Err(Rejection::Expired { expiry_height: tx.expiry_height, height: self.height });
        }
        if tx.epoch != acct.epoch() {
            return Err(Rejection::EpochMismatch { current: acct.epoch(), found: tx.epoch });
        }
        if tx.nonce != acct.nonce {
            return Err(Rejection::BadNonce { expected: acct.nonce, found: tx.nonce });
        }
        acct.nonce.checked_add(1).ok_or(Rejection::Overflow)?;
        match &tx.payload {
            Payload::Transfer { to, amount } => {
                let dst = self.accounts.get(to).ok_or(Rejection::UnknownRecipient(*to))?;
                if acct.balance < *amount {
                    return Err(Rejection::InsufficientBalance { balance: acct.balance, needed: *amount });
                }
                if *to != tx.account {
                    dst.balance.checked_add(*amount).ok_or(Rejection::Overflow)?;
                }
            }
            Payload::RotateKeySet(t) => acct.keyset.check_transition(t).map_err(Rejection::InvalidTransition)?,
            Payload::Data(d) => {
                if d.len() > MAX_DATA_LEN {
                    return Err(Rejection::InvalidPayload("data payload too long"));
                }
            }
        }
        Ok(acct)
    }

    fn verify_with(acct: &Account, stx: &SignedTransaction) -> Result<ThresholdApproval, Rejection> {
        parallel::verify_threshold(&acct.keyset, &stx.tx.sighash(), CHAIN_TX_CTX, &stx.auths)
            .map_err(Rejection::Unauthorized)
    }

    /// Full validation (all rules, including signatures) without changing state.
    pub fn validate(&self, stx: &SignedTransaction) -> Result<ThresholdApproval, Rejection> {
        let acct = self.check(&stx.tx)?;
        Self::verify_with(acct, stx)
    }

    /// Validate and apply one transaction at the current height. Member signatures are verified in
    /// parallel. On rejection the ledger is unchanged.
    pub fn apply(&mut self, stx: &SignedTransaction) -> Result<Receipt, Rejection> {
        self.apply_inner(stx, None)
    }

    fn apply_inner(&mut self, stx: &SignedTransaction, pre: PreVerified) -> Result<Receipt, Rejection> {
        let tx = &stx.tx;
        let acct = self.check(tx)?;
        let approval = match pre {
            // Pre-verified against exactly this key set (the fingerprint commits to all of it).
            Some((fp, verdict)) if fp == acct.keyset.fingerprint() => verdict?,
            _ => Self::verify_with(acct, stx)?,
        };

        // Compute every new value first, then write: application is all-or-nothing.
        let next_nonce = acct.nonce + 1; // overflow ruled out by check()
        let effect = match &tx.payload {
            Payload::Transfer { to, amount } => {
                if *to != tx.account {
                    let from_bal = acct.balance - amount; // ruled out by check()
                    let to_bal = self.accounts[to].balance + amount; // ruled out by check()
                    self.accounts.get_mut(to).expect("checked").balance = to_bal;
                    self.accounts.get_mut(&tx.account).expect("checked").balance = from_bal;
                }
                Effect::Transferred { to: *to, amount: *amount }
            }
            Payload::RotateKeySet(t) => {
                let new = t.new_keyset().clone();
                let effect = Effect::KeySetRotated {
                    from_epoch: t.from_epoch(),
                    to_epoch: t.to_epoch(),
                    new_fingerprint: new.fingerprint(),
                };
                self.accounts.get_mut(&tx.account).expect("checked").keyset = new;
                effect
            }
            Payload::Data(d) => Effect::DataRecorded { len: d.len() },
        };
        self.accounts.get_mut(&tx.account).expect("checked").nonce = next_nonce;
        Ok(Receipt { txid: tx.txid(), account: tx.account, nonce: tx.nonce, height: self.height, approval, effect })
    }

    /// Apply a block: every transaction is evaluated in order at the current height, then the
    /// height advances by one. Returns one result per transaction; rejected ones are skipped.
    ///
    /// Signatures are pre-verified for the whole block in parallel against the key sets accounts
    /// hold at block start. State changes are then applied sequentially; a pre-verified verdict is
    /// reused only if the account's key set fingerprint is unchanged at that point (otherwise, e.g.
    /// after a rotation earlier in the block, the transaction is verified again). Transactions that
    /// can never become valid in this block (wrong chain, expired, nonce or epoch already passed)
    /// are not pre-verified. The outcome is identical to applying the transactions one by one.
    pub fn apply_block(&mut self, txs: &[SignedTransaction]) -> Vec<Result<Receipt, Rejection>> {
        let pre: Vec<PreVerified> = txs
            .par_iter()
            .map(|stx| {
                let tx = &stx.tx;
                let acct = self.accounts.get(&tx.account)?;
                let viable = tx.chain_id == self.chain_id
                    && self.height <= tx.expiry_height
                    && tx.epoch == acct.epoch()
                    && tx.nonce >= acct.nonce;
                viable.then(|| (acct.keyset.fingerprint(), Self::verify_with(acct, stx)))
            })
            .collect();
        let results = txs.iter().zip(pre).map(|(stx, p)| self.apply_inner(stx, p)).collect();
        self.height = self.height.saturating_add(1);
        results
    }
}
