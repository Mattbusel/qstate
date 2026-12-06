//! Transactions: canonical encoding, sighash, and authorization by a key set.

use core::fmt;

use rand_core::TryCryptoRng;

use super::codec::{Reader, Writer};
use crate::hash::{sha3_256_ds, shake256_ds, to_hex};
use crate::hybrid::HybridSignature;
use crate::keys::HybridSecretKey;
use crate::policy::{Authorization, KeySet, KeySetTransition};
use crate::{Error, Result};

/// Version byte of the [`Transaction`] encoding.
pub const TX_VERSION: u8 = 1;
/// Version byte of the [`SignedTransaction`] encoding.
pub const SIGNED_TX_VERSION: u8 = 1;
/// FIPS context string for transaction authorizations.
pub const CHAIN_TX_CTX: &[u8] = b"qstate/v1/chain-tx";
/// Sighash length: 64 bytes of SHAKE256 (256-bit collision resistance, matching NIST category 5).
pub const SIGHASH_LEN: usize = 64;
/// Maximum length of a [`Payload::Data`] body.
pub const MAX_DATA_LEN: usize = 64 * 1024;
/// Maximum length of an encoded transaction body (fits a 255-member key set transition).
pub const MAX_TX_LEN: usize = 1 << 20;
/// Maximum length of one encoded signature inside a [`SignedTransaction`] (the largest suite,
/// ML-DSA-87 + SLH-DSA-256f, encodes to 54 485 bytes).
pub const MAX_SIG_LEN: usize = 1 << 16;

const TAG_TRANSFER: u8 = 1;
const TAG_ROTATE: u8 = 2;
const TAG_DATA: u8 = 3;

/// Account identifier: 32 bytes, fixed for the life of the account (key rotations keep it).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AccountId(pub [u8; 32]);

impl AccountId {
    /// Identifier derived from the account's genesis key set:
    /// SHA3-256(`qstate/v1/chain-account-id` ‖ key set fingerprint).
    pub fn from_keyset(keyset: &KeySet) -> Self {
        AccountId(sha3_256_ds("chain-account-id", &[&keyset.fingerprint()]))
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for AccountId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
        crate::serde_hex::array32::serialize(&self.0, s)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for AccountId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        crate::serde_hex::array32::deserialize(d).map(AccountId)
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", to_hex(&self.0[..8]))
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountId({})", to_hex(&self.0))
    }
}

/// What a transaction does.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Payload {
    /// Move `amount` units to account `to`.
    Transfer {
        /// Recipient account (must exist).
        to: AccountId,
        /// Amount in base units.
        amount: u64,
    },
    /// Replace the account's key set (epoch `e` to `e + 1`). Authorized like any transaction: by
    /// `t` members of the **current** key set, whose signatures cover the whole transition.
    RotateKeySet(KeySetTransition),
    /// Record opaque application data (at most [`MAX_DATA_LEN`] bytes); only the nonce changes.
    Data(Vec<u8>),
}

/// An unsigned transaction. Every field is covered by the sighash.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Transaction {
    /// Chain the transaction is valid on (cross-chain replay protection).
    pub chain_id: u64,
    /// Sending / acting account.
    pub account: AccountId,
    /// Must equal the account's next nonce (replay and reordering protection).
    pub nonce: u64,
    /// Must equal the account's current key set epoch (stale-epoch replay protection).
    pub epoch: u64,
    /// Last ledger height at which the transaction may be applied.
    pub expiry_height: u64,
    /// The action.
    pub payload: Payload,
}

impl Transaction {
    /// Canonical encoding: version ‖ chain_id ‖ account ‖ nonce ‖ epoch ‖ expiry ‖ payload, where
    /// payload is a tag byte followed by `to ‖ amount` (transfer), a length-prefixed
    /// [`KeySetTransition`] encoding (rotation) or length-prefixed bytes (data).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(128);
        w.u8(TX_VERSION)
            .u64(self.chain_id)
            .fixed(&self.account.0)
            .u64(self.nonce)
            .u64(self.epoch)
            .u64(self.expiry_height);
        match &self.payload {
            Payload::Transfer { to, amount } => {
                w.u8(TAG_TRANSFER).fixed(&to.0).u64(*amount);
            }
            Payload::RotateKeySet(t) => {
                w.u8(TAG_ROTATE).var(&t.to_bytes());
            }
            Payload::Data(d) => {
                w.u8(TAG_DATA).var(d);
            }
        }
        w.finish()
    }

    /// Strict decoding of [`Transaction::to_bytes`]: known version and tag, bounded lengths, no
    /// trailing bytes, and a well-formed key set transition for rotations.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_TX_LEN {
            return Err(Error::Encoding("transaction too long"));
        }
        let mut r = Reader::new(bytes);
        if r.u8()? != TX_VERSION {
            return Err(Error::Encoding("unsupported transaction version"));
        }
        let chain_id = r.u64()?;
        let account = AccountId(r.array()?);
        let nonce = r.u64()?;
        let epoch = r.u64()?;
        let expiry_height = r.u64()?;
        let payload = match r.u8()? {
            TAG_TRANSFER => Payload::Transfer { to: AccountId(r.array()?), amount: r.u64()? },
            TAG_ROTATE => Payload::RotateKeySet(KeySetTransition::from_bytes(r.var(MAX_TX_LEN)?)?),
            TAG_DATA => Payload::Data(r.var(MAX_DATA_LEN)?.to_vec()),
            _ => return Err(Error::Encoding("unknown payload tag")),
        };
        r.finish()?;
        Ok(Transaction { chain_id, account, nonce, epoch, expiry_height, payload })
    }

    /// 64-byte SHAKE256 signature hash:
    /// `SHAKE256(qstate/v1/chain-sighash ‖ 0x00 ‖ len‖LE64(chain_id) ‖ len‖encoding)`.
    ///
    /// `chain_id` is part of the encoding and is also absorbed as its own leading field, so the
    /// chain binding does not depend on the encoding layout.
    pub fn sighash(&self) -> [u8; SIGHASH_LEN] {
        let mut out = [0u8; SIGHASH_LEN];
        shake256_ds("chain-sighash", &[&self.chain_id.to_le_bytes(), &self.to_bytes()], &mut out);
        out
    }

    /// Transaction id: SHA3-256(`qstate/v1/chain-txid` ‖ encoding). Excludes signatures, so every
    /// signed variant of the transaction, valid or not, has the same `txid`: use it for replay and
    /// nonce bookkeeping, and [`SignedTransaction::wtxid`] to deduplicate signed transactions.
    pub fn txid(&self) -> [u8; 32] {
        sha3_256_ds("chain-txid", &[&self.to_bytes()])
    }

    /// Member `signer_index` of `keyset` authorizes this transaction (hedged, OS randomness). The
    /// signed message is the policy authorization message over [`Transaction::sighash`], under
    /// FIPS context [`CHAIN_TX_CTX`].
    pub fn authorize(&self, keyset: &KeySet, signer_index: u8, sk: &HybridSecretKey) -> Result<Authorization> {
        keyset.authorize(signer_index, sk, &self.sighash(), CHAIN_TX_CTX)
    }

    /// [`Transaction::authorize`] with a caller-supplied CSPRNG.
    pub fn authorize_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        keyset: &KeySet,
        signer_index: u8,
        sk: &HybridSecretKey,
        rng: &mut R,
    ) -> Result<Authorization> {
        keyset.authorize_with_rng(signer_index, sk, &self.sighash(), CHAIN_TX_CTX, rng)
    }
}

/// A transaction with its member authorizations.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedTransaction {
    /// The transaction.
    pub tx: Transaction,
    /// Authorizations from distinct members of the account's current key set.
    pub auths: Vec<Authorization>,
}

impl SignedTransaction {
    /// Bundle a transaction with its authorizations.
    pub fn new(tx: Transaction, auths: Vec<Authorization>) -> Self {
        SignedTransaction { tx, auths }
    }

    /// Have co-located members `(signer_index, key)` of `keyset` authorize `tx` in parallel
    /// (demos, tests, benchmarks; in a deployment each member signs on its own node with
    /// [`Transaction::authorize`]).
    pub fn sign(tx: Transaction, keyset: &KeySet, signers: &[(u8, &HybridSecretKey)]) -> Result<Self> {
        let auths = crate::parallel::sign_threshold(keyset, signers, &tx.sighash(), CHAIN_TX_CTX)?;
        Ok(SignedTransaction { tx, auths })
    }

    /// Encoding: version ‖ len‖tx ‖ count (u8) ‖ (signer index ‖ len‖hybrid signature)*.
    ///
    /// # Panics
    /// If `auths` holds more than 255 entries (no key set has more than 255 members, so such a
    /// value can never be valid; [`SignedTransaction::from_bytes`] cannot produce one).
    pub fn to_bytes(&self) -> Vec<u8> {
        let tx = self.tx.to_bytes();
        let count = u8::try_from(self.auths.len()).expect("at most 255 authorizations");
        let mut w = Writer::with_capacity(1 + 4 + tx.len() + 1 + self.auths_len());
        w.u8(SIGNED_TX_VERSION).var(&tx).u8(count);
        for a in &self.auths {
            w.u8(a.signer_index).var(&a.sig.to_bytes());
        }
        w.finish()
    }

    /// Strict decoding of [`SignedTransaction::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.u8()? != SIGNED_TX_VERSION {
            return Err(Error::Encoding("unsupported signed transaction version"));
        }
        let tx = Transaction::from_bytes(r.var(MAX_TX_LEN)?)?;
        let count = r.u8()? as usize;
        let mut auths = Vec::with_capacity(count);
        for _ in 0..count {
            let signer_index = r.u8()?;
            let sig = HybridSignature::from_bytes(r.var(MAX_SIG_LEN)?)?;
            auths.push(Authorization { signer_index, sig });
        }
        r.finish()?;
        Ok(SignedTransaction { tx, auths })
    }

    /// Witness transaction id: SHA3-256(`qstate/v1/chain-wtxid` ‖ [`SignedTransaction::to_bytes`]).
    /// Commits to the authorizations as well as the transaction.
    ///
    /// Relays, mempools and block builders must deduplicate by `wtxid` (or validate before treating
    /// a `txid` as seen), never by [`Transaction::txid`] alone. Threshold verification is strict
    /// (any supplied authorization that fails rejects the transaction, which keeps verdicts
    /// canonical), and authorizations are not covered by any signature, so anyone can turn a valid
    /// signed transaction into an invalid one with the same `txid`, for example by appending one junk
    /// authorization for an unused member index. A pool keyed by `txid` that keeps the first variant
    /// it sees could be made to drop the honest one. Rejecting the junk variant changes no ledger
    /// state, so the honest variant still applies afterwards.
    pub fn wtxid(&self) -> [u8; 32] {
        sha3_256_ds("chain-wtxid", &[&self.to_bytes()])
    }

    /// Bytes taken by the authorizations: per entry index (1) ‖ length (4) ‖ signature header (2) ‖
    /// ML-DSA signature ‖ SLH-DSA signature.
    fn auths_len(&self) -> usize {
        self.auths.iter().map(|a| 1 + 4 + 2 + a.sig.ml_dsa.len() + a.sig.slh_dsa.len()).sum()
    }

    /// Encoded size in bytes (same as `to_bytes().len()`).
    pub fn encoded_len(&self) -> usize {
        1 + 4 + self.tx.to_bytes().len() + 1 + self.auths_len()
    }
}
