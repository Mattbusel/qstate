//! Bitcoin adapter: an application-level co-signing policy in front of a classical signer.
//!
//! **Integration level: application-level.** What is achieved: for a (synthetic or
//! organization-supplied) transaction, this module computes the real signature hash a Bitcoin signer
//! signs, with the `bitcoin` crate (0.32): BIP-143 for P2WPKH inputs and BIP-341 for P2TR key-path
//! inputs (every sighash type). A [`CoSigner`] releases that sighash to its classical secp256k1 key
//! (ECDSA for P2WPKH, BIP-340 Schnorr with the BIP-341 tweak for P2TR) only after `t` of `n` qstate
//! members (ML-DSA / SLH-DSA) authorized exactly that sighash, and at most once. This is a policy
//! gate: it stops a compromised or coerced operator, or a minority of approvers, from getting a
//! signature out of the hot signer.
//!
//! What is **not** achieved: the spend that reaches the network is authorized on chain by ECDSA or
//! Schnorr over secp256k1, exactly as without qstate. Those are **not post-quantum**: an attacker who
//! can compute discrete logarithms on secp256k1 (for example a large quantum computer, once the
//! public key is revealed) can sign without the gate. Bitcoin nodes never see the qstate signatures.
//! Outputs whose spending *consensus rules* verify a post-quantum signature need a soft fork
//! ([`IntegrationLevel::RequiresConsensusChange`]); none exists on mainnet. For orientation only:
//! BIP-360 "Pay-to-Merkle-Root (P2MR)" (status Draft in the bitcoin/bips repository, checked
//! 2026-12-06 at commit 5fd96e9) proposes a soft-fork output type with the key-path spend removed;
//! its text states that it does not itself introduce post-quantum signature schemes. Nothing here
//! implements or depends on it.
//!
//! Conformance: [`p2wpkh_sighash`] is checked against BIP-143's "Native P2WPKH" example (sighash and
//! the deterministic ECDSA signature) and [`taproot_key_spend_sighash`] against every key-path input
//! of BIP-341's `wallet-test-vectors.json` (vendored in `tests/vectors/`). Script-path spends, legacy
//! (pre-segwit) inputs, P2WSH and P2SH-wrapped inputs are not supported by the psbt-like path.
//!
//! Every key here is synthetic (derived from a seed or the OS RNG). The secp256k1 secret key type
//! of the `secp256k1` crate is not zeroized on drop; do not reuse this module with real keys.

use std::collections::HashMap;
use std::fmt;

use ::bitcoin::absolute::LockTime;
use ::bitcoin::consensus::encode;
use ::bitcoin::hashes::Hash;
use ::bitcoin::key::{CompressedPublicKey, TapTweak, TweakedKeypair};
use ::bitcoin::secp256k1::{All, Keypair, Message, Secp256k1, SecretKey};
use ::bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use ::bitcoin::transaction::Version;
use ::bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, WPubkeyHash, Witness};
use qstate::hash::{sha3_256_ds, to_hex};
use qstate::policy::{Authorization, KeySet};
use rand_core::TryRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::eval::SignerHandle;
use crate::gate::{GateApproval, PolicyGate, SeedRoot, adapter_context, adapter_message};
use crate::workload::{Prevout, WorkloadItem, decode_hex};
use crate::{Accepted, AdapterError, Capability, ChainAdapter, IntegrationLevel, Rejected, Result};

/// Integration level of everything this module implements.
pub const INTEGRATION_LEVEL: IntegrationLevel = IntegrationLevel::ApplicationLevel;

/// What exists and what would need a consensus change.
pub const CAPABILITIES: &[Capability] = &[
    Capability {
        name: "bip143-p2wpkh-cosign-gate",
        level: IntegrationLevel::ApplicationLevel,
        implemented: true,
        description: "BIP-143 sighash of a P2WPKH input released to the classical ECDSA key only with a t-of-n qstate quorum",
    },
    Capability {
        name: "bip341-p2tr-keypath-cosign-gate",
        level: IntegrationLevel::ApplicationLevel,
        implemented: true,
        description: "BIP-341 key-path sighash (every sighash type) released to the tweaked Schnorr key only with a t-of-n qstate quorum",
    },
    Capability {
        name: "psbt-like-input",
        level: IntegrationLevel::ApplicationLevel,
        implemented: true,
        description: "organization-supplied unsigned transaction + spent outputs: sighash computed and gated; the classical signature is left to the organization's signer",
    },
    Capability {
        name: "native-pq-output-type",
        level: IntegrationLevel::RequiresConsensusChange,
        implemented: false,
        description: "outputs whose spend is verified with ML-DSA / SLH-DSA by Bitcoin consensus: needs a soft fork; none is deployed",
    },
];

/// Which BIP defines the signature hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpendKind {
    /// Segwit v0 P2WPKH, BIP-143 sighash, ECDSA.
    P2wpkh,
    /// Segwit v1 P2TR key path, BIP-341 sighash, BIP-340 Schnorr.
    P2trKeyPath,
}

impl SpendKind {
    /// Tag used in the authorized message.
    pub fn tag(self) -> &'static str {
        match self {
            SpendKind::P2wpkh => "bip143-sighash",
            SpendKind::P2trKeyPath => "bip341-keypath-sighash",
        }
    }
}

/// A sighash a classical signer would sign, as presented to the qstate quorum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SighashRequest {
    /// Spend kind (which BIP and which classical signature).
    pub kind: SpendKind,
    /// Input index.
    pub input: usize,
    /// Raw 32-byte signature hash (hash output byte order, not Bitcoin's reversed display order).
    #[serde(with = "hex32")]
    pub sighash: [u8; 32],
    /// Consensus sighash type byte (`0x00` = taproot default, `0x01` = ALL, ...).
    pub sighash_type: u8,
}

mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&qstate::hash::to_hex(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        let b = qstate::hash::from_hex(&s).ok_or_else(|| serde::de::Error::custom("bad hex"))?;
        b.try_into().map_err(|_| serde::de::Error::custom("need 32 bytes"))
    }
}

impl SighashRequest {
    /// The exact bytes the qstate key set authorizes.
    pub fn message(&self) -> Vec<u8> {
        adapter_message("bitcoin", self.kind.tag(), &self.sighash)
    }
}

/// Context string of Bitcoin adapter authorizations.
pub fn context() -> Vec<u8> {
    adapter_context("bitcoin")
}

fn invalid(e: impl fmt::Display) -> AdapterError {
    AdapterError::Invalid(e.to_string())
}

/// BIP-143 signature hash of input `input` spending a P2WPKH output (`script_pubkey`, `value`).
pub fn p2wpkh_sighash(
    tx: &Transaction,
    input: usize,
    script_pubkey: &ScriptBuf,
    value: Amount,
    ty: EcdsaSighashType,
) -> Result<[u8; 32]> {
    let h = SighashCache::new(tx).p2wpkh_signature_hash(input, script_pubkey, value, ty).map_err(invalid)?;
    Ok(h.to_byte_array())
}

/// BIP-341 key-path signature hash of input `input`; `prevouts` are all spent outputs in input order.
pub fn taproot_key_spend_sighash(
    tx: &Transaction,
    input: usize,
    prevouts: &[TxOut],
    ty: TapSighashType,
) -> Result<[u8; 32]> {
    if prevouts.len() != tx.input.len() {
        return Err(invalid(format!("need one prevout per input ({}), got {}", tx.input.len(), prevouts.len())));
    }
    let h =
        SighashCache::new(tx).taproot_key_spend_signature_hash(input, &Prevouts::All(prevouts), ty).map_err(invalid)?;
    Ok(h.to_byte_array())
}

/// Parse a sighash type name: `all`, `none`, `single`, the same with `|anyonecanpay`, or (taproot
/// only) `default`. `None` gives `all` for P2WPKH and `default` for P2TR.
pub fn parse_sighash_type(kind: SpendKind, name: Option<&str>) -> core::result::Result<u8, String> {
    let n = name.map(str::to_ascii_lowercase);
    let byte = match n.as_deref() {
        None => match kind {
            SpendKind::P2wpkh => 0x01,
            SpendKind::P2trKeyPath => 0x00,
        },
        Some("default") if kind == SpendKind::P2trKeyPath => 0x00,
        Some("default") => return Err("sighash type `default` exists only for taproot inputs".into()),
        Some("all") => 0x01,
        Some("none") => 0x02,
        Some("single") => 0x03,
        Some("all|anyonecanpay") => 0x81,
        Some("none|anyonecanpay") => 0x82,
        Some("single|anyonecanpay") => 0x83,
        Some(other) => return Err(format!("unknown sighash type {other:?}")),
    };
    Ok(byte)
}

/// Decode a consensus-encoded transaction from hex.
pub fn decode_transaction(hex: &str) -> Result<Transaction> {
    let bytes = decode_hex(hex).map_err(invalid)?;
    encode::deserialize(&bytes).map_err(|e| invalid(format!("not a consensus-encoded transaction: {e}")))
}

/// Sighash of input `input` of an organization-supplied transaction (`psbt-like` items): the spend
/// kind follows the spent output's script (P2WPKH or P2TR; anything else is unsupported).
pub fn sighash_for_input(
    tx: &Transaction,
    input: usize,
    prevouts: &[TxOut],
    sighash_type: Option<&str>,
) -> Result<SighashRequest> {
    if input >= tx.input.len() {
        return Err(invalid(format!("input {input} out of range (transaction has {} inputs)", tx.input.len())));
    }
    if prevouts.len() != tx.input.len() {
        return Err(invalid(format!("need one prevout per input ({}), got {}", tx.input.len(), prevouts.len())));
    }
    let spk = &prevouts[input].script_pubkey;
    if spk.is_p2wpkh() {
        let ty = parse_sighash_type(SpendKind::P2wpkh, sighash_type).map_err(invalid)?;
        let ety = EcdsaSighashType::from_standard(u32::from(ty)).map_err(invalid)?;
        let sighash = p2wpkh_sighash(tx, input, spk, prevouts[input].value, ety)?;
        Ok(SighashRequest { kind: SpendKind::P2wpkh, input, sighash, sighash_type: ty })
    } else if spk.is_p2tr() {
        let ty = parse_sighash_type(SpendKind::P2trKeyPath, sighash_type).map_err(invalid)?;
        let tty = TapSighashType::from_consensus_u8(ty).map_err(invalid)?;
        let sighash = taproot_key_spend_sighash(tx, input, prevouts, tty)?;
        Ok(SighashRequest { kind: SpendKind::P2trKeyPath, input, sighash, sighash_type: ty })
    } else {
        Err(invalid("only P2WPKH and P2TR (key path) inputs are supported"))
    }
}

/// Spent outputs of a `psbt-like` item.
pub fn prevouts_from_item(prevouts: &[Prevout]) -> Result<Vec<TxOut>> {
    prevouts
        .iter()
        .map(|p| {
            Ok(TxOut {
                value: Amount::from_sat(p.value),
                script_pubkey: ScriptBuf::from_bytes(decode_hex(&p.script_pubkey).map_err(invalid)?),
            })
        })
        .collect()
}

/// A classical signature produced behind the gate, with the witness it would go into (public).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassicalSignature {
    /// Spend kind.
    pub kind: SpendKind,
    /// Witness stack items, hex (signature ‖ sighash byte, then the public key for P2WPKH).
    pub witness: Vec<String>,
    /// Whether the classical signature verified against the sighash and public key.
    pub verified: bool,
}

/// Proof that a co-signer's gate released a sighash; the only way to reach [`CoSigner::sign`].
/// Cannot be constructed outside this module.
#[derive(Debug)]
pub struct Released {
    cosigner: [u8; 32],
    request: SighashRequest,
    approval: GateApproval,
}

impl Released {
    /// The released request.
    pub fn request(&self) -> &SighashRequest {
        &self.request
    }

    /// The gate's decision.
    pub fn approval(&self) -> &GateApproval {
        &self.approval
    }
}

/// The classical (secp256k1) hot signer, reachable only through a qstate [`PolicyGate`].
pub struct CoSigner {
    gate: PolicyGate,
    secp: Secp256k1<All>,
    key: SecretKey,
}

impl CoSigner {
    /// Co-signer holding `key` (synthetic keys only: see the module docs).
    pub fn new(key: SecretKey) -> Self {
        CoSigner { gate: PolicyGate::new(), secp: Secp256k1::new(), key }
    }

    /// Co-signer with a key drawn from `rng` (seeded stream or OS).
    pub fn generate<R: TryRng>(rng: &mut R) -> Result<Self> {
        loop {
            let mut b = Zeroizing::new([0u8; 32]);
            rng.try_fill_bytes(b.as_mut_slice()).map_err(|_| qstate::Error::Rng)?;
            if let Ok(key) = SecretKey::from_slice(b.as_slice()) {
                return Ok(CoSigner::new(key));
            }
        }
    }

    fn keypair(&self) -> Keypair {
        Keypair::from_secret_key(&self.secp, &self.key)
    }

    fn tweaked(&self) -> TweakedKeypair {
        self.keypair().tap_tweak(&self.secp, None)
    }

    /// Compressed public key (P2WPKH).
    pub fn public_key(&self) -> CompressedPublicKey {
        CompressedPublicKey(self.key.public_key(&self.secp))
    }

    /// `scriptPubKey` of this key's P2WPKH output.
    pub fn p2wpkh_script_pubkey(&self) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&self.public_key().wpubkey_hash())
    }

    /// `scriptPubKey` of this key's P2TR output (key path only, no script tree).
    pub fn p2tr_script_pubkey(&self) -> ScriptBuf {
        ScriptBuf::new_p2tr(&self.secp, self.keypair().x_only_public_key().0, None)
    }

    /// The gate in front of the key.
    pub fn gate(&self) -> &PolicyGate {
        &self.gate
    }

    fn id(&self) -> [u8; 32] {
        sha3_256_ds("adapters/bitcoin/cosigner-id", &[&self.public_key().to_bytes()])
    }

    /// Check the qstate quorum for `req`; if the gate releases it, return a [`Released`] token that
    /// only this co-signer accepts in [`CoSigner::sign`].
    pub fn approve(
        &mut self,
        keyset: &KeySet,
        req: &SighashRequest,
        auths: &[Authorization],
    ) -> core::result::Result<Released, Rejected> {
        let approval = self.gate.approve(keyset, &req.message(), &context(), auths)?;
        Ok(Released { cosigner: self.id(), request: req.clone(), approval })
    }

    /// Sign a released sighash with the classical key and verify the result. Refuses a token
    /// released by another co-signer's gate.
    pub fn sign(&self, released: Released) -> core::result::Result<ClassicalSignature, Rejected> {
        if released.cosigner != self.id() {
            return Err(Rejected("release token belongs to another co-signer".into()));
        }
        Ok(self.sign_released(&released.request))
    }

    /// [`CoSigner::approve`] then [`CoSigner::sign`].
    pub fn authorize_and_sign(
        &mut self,
        keyset: &KeySet,
        req: &SighashRequest,
        auths: &[Authorization],
    ) -> core::result::Result<(GateApproval, ClassicalSignature), Rejected> {
        let released = self.approve(keyset, req, auths)?;
        let approval = released.approval.clone();
        Ok((approval, self.sign(released)?))
    }

    fn sign_released(&self, req: &SighashRequest) -> ClassicalSignature {
        let msg = Message::from_digest(req.sighash);
        match req.kind {
            SpendKind::P2wpkh => {
                let sig = self.secp.sign_ecdsa(&msg, &self.key);
                let pk = self.key.public_key(&self.secp);
                let verified = self.secp.verify_ecdsa(&msg, &sig, &pk).is_ok();
                let sighash_type =
                    EcdsaSighashType::from_standard(u32::from(req.sighash_type)).unwrap_or(EcdsaSighashType::All);
                let w = Witness::p2wpkh(&::bitcoin::ecdsa::Signature { signature: sig, sighash_type }, &pk);
                ClassicalSignature { kind: req.kind, witness: w.iter().map(to_hex).collect(), verified }
            }
            SpendKind::P2trKeyPath => {
                let kp = self.tweaked().to_keypair();
                let sig = self.secp.sign_schnorr_no_aux_rand(&msg, &kp);
                let verified = self.secp.verify_schnorr(&sig, &msg, &kp.x_only_public_key().0).is_ok();
                let sighash_type =
                    TapSighashType::from_consensus_u8(req.sighash_type).unwrap_or(TapSighashType::Default);
                let w = Witness::p2tr_key_spend(&::bitcoin::taproot::Signature { signature: sig, sighash_type });
                ClassicalSignature { kind: req.kind, witness: w.iter().map(to_hex).collect(), verified }
            }
        }
    }
}

impl fmt::Debug for CoSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoSigner").field("gate", &self.gate).finish_non_exhaustive()
    }
}

/// Fee subtracted from every synthetic spend, in satoshis.
pub const SYNTHETIC_FEE_SATS: u64 = 1_000;
/// Largest synthetic amount: 21 million BTC minus the fee.
pub const MAX_SYNTHETIC_SATS: u64 = 2_100_000_000_000_000 - SYNTHETIC_FEE_SATS;

/// A synthetic one-input, one-output spend of an output owned by `cosigner`.
#[derive(Clone, Debug)]
pub struct SyntheticSpend {
    /// Unsigned transaction (version 2, no lock time).
    pub tx: Transaction,
    /// The output it spends.
    pub prevout: TxOut,
    /// The sighash request for input 0.
    pub request: SighashRequest,
}

/// Build a synthetic spend of `amount` sats (plus [`SYNTHETIC_FEE_SATS`] fee) from a P2WPKH or P2TR
/// output of `cosigner` to a synthetic P2WPKH recipient. `label` makes the previous outpoint and
/// recipient unique and reproducible.
pub fn synthetic_spend(cosigner: &CoSigner, kind: SpendKind, amount: u64, label: &[u8]) -> Result<SyntheticSpend> {
    if amount == 0 || amount > MAX_SYNTHETIC_SATS {
        return Err(invalid(format!("amount must be 1..={MAX_SYNTHETIC_SATS} sats")));
    }
    let prev_txid = Txid::from_byte_array(sha3_256_ds("adapters/bitcoin/synthetic-prevout", &[label]));
    let recipient: [u8; 20] =
        sha3_256_ds("adapters/bitcoin/synthetic-recipient", &[label])[..20].try_into().expect("20");
    let script_pubkey = match kind {
        SpendKind::P2wpkh => cosigner.p2wpkh_script_pubkey(),
        SpendKind::P2trKeyPath => cosigner.p2tr_script_pubkey(),
    };
    let prevout = TxOut { value: Amount::from_sat(amount + SYNTHETIC_FEE_SATS), script_pubkey };
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: prev_txid, vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(amount),
            script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(recipient)),
        }],
    };
    let request = sighash_for_input(&tx, 0, std::slice::from_ref(&prevout), None)?;
    Ok(SyntheticSpend { tx, prevout, request })
}

// ---------------------------------------------------------------------------------------------
// Evaluation adapter
// ---------------------------------------------------------------------------------------------

/// Evaluation adapter for `chain = "bitcoin"` items: `p2wpkh` and `p2tr` (synthetic spends of the
/// adapter's co-signer, classical signature produced and verified behind the gate), `psbt-like`
/// (organization-supplied transaction; gate only) and `raw-sighash` (32-byte sighash; gate only).
pub struct BitcoinAdapter {
    cosigner: CoSigner,
    history: HashMap<String, (SighashRequest, Vec<Authorization>)>,
}

impl BitcoinAdapter {
    /// Adapter whose co-signer key comes from `seed` (reproducible) or the OS RNG.
    pub fn new(seed: Option<u64>) -> Result<Self> {
        let mut rng = SeedRoot::new(seed).stream("bitcoin-cosigner-key", &[]);
        Ok(BitcoinAdapter { cosigner: CoSigner::generate(&mut rng)?, history: HashMap::new() })
    }

    /// The adapter's co-signer.
    pub fn cosigner(&self) -> &CoSigner {
        &self.cosigner
    }

    fn request(&self, item: &WorkloadItem, label: &[u8]) -> Result<(SighashRequest, bool)> {
        match item.kind.as_str() {
            "p2wpkh" | "p2tr" => {
                let kind = if item.kind == "p2wpkh" { SpendKind::P2wpkh } else { SpendKind::P2trKeyPath };
                let amount = item.amount.ok_or_else(|| invalid("missing `amount`"))?;
                let mut spend = synthetic_spend(&self.cosigner, kind, amount, label)?;
                if item.sighash_type.is_some() {
                    let prev = [spend.prevout.clone()];
                    spend.request = sighash_for_input(&spend.tx, 0, &prev, item.sighash_type.as_deref())?;
                }
                Ok((spend.request, true))
            }
            "psbt-like" => {
                let tx = decode_transaction(item.hex.as_deref().ok_or_else(|| invalid("missing `hex`"))?)?;
                let prevouts = prevouts_from_item(item.prevouts.as_deref().unwrap_or(&[]))?;
                let input = item.input.ok_or_else(|| invalid("missing `input`"))? as usize;
                Ok((sighash_for_input(&tx, input, &prevouts, item.sighash_type.as_deref())?, false))
            }
            "raw-sighash" => {
                let b = item.hex_bytes().map_err(invalid)?.ok_or_else(|| invalid("missing `hex`"))?;
                let sighash: [u8; 32] = b.as_slice().try_into().map_err(|_| invalid("`hex` must be 32 bytes"))?;
                // A bare sighash says nothing about the spend kind; label it as segwit v0.
                Ok((SighashRequest { kind: SpendKind::P2wpkh, input: 0, sighash, sighash_type: 0x01 }, false))
            }
            other => Err(invalid(format!("unknown bitcoin type {other:?}"))),
        }
    }
}

impl fmt::Debug for BitcoinAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitcoinAdapter").field("cosigner", &self.cosigner).finish_non_exhaustive()
    }
}

impl ChainAdapter for BitcoinAdapter {
    fn chain(&self) -> &str {
        "bitcoin"
    }

    fn integration_level(&self) -> IntegrationLevel {
        INTEGRATION_LEVEL
    }

    fn item_types(&self) -> Vec<&'static str> {
        vec!["p2wpkh", "p2tr", "psbt-like", "raw-sighash"]
    }

    fn validate(&self, item: &WorkloadItem) -> core::result::Result<(), String> {
        item.forbid(&[
            ("bytes", item.bytes.is_some()),
            ("typed_data", item.typed_data.is_some()),
            ("message", item.message.is_some()),
            ("wait_s", item.wait_s.is_some()),
            ("asset", item.asset.is_some()),
        ])?;
        if item.replay_of.is_some() {
            return Ok(());
        }
        match item.kind.as_str() {
            "p2wpkh" | "p2tr" => {
                item.require(&[("amount", item.amount.is_some())])?;
                item.forbid(&[
                    ("hex", item.hex.is_some()),
                    ("prevouts", item.prevouts.is_some()),
                    ("input", item.input.is_some()),
                ])?;
                let amount = item.amount.unwrap_or(0);
                if amount == 0 || amount > MAX_SYNTHETIC_SATS {
                    return Err(format!("`amount` must be 1..={MAX_SYNTHETIC_SATS} sats"));
                }
                let kind = if item.kind == "p2wpkh" { SpendKind::P2wpkh } else { SpendKind::P2trKeyPath };
                parse_sighash_type(kind, item.sighash_type.as_deref()).map(|_| ())
            }
            "psbt-like" => {
                item.require(&[
                    ("hex", item.hex.is_some()),
                    ("input", item.input.is_some()),
                    ("prevouts", item.prevouts.is_some()),
                ])?;
                item.forbid(&[("amount", item.amount.is_some())])?;
                self.request(item, b"validate").map(|_| ()).map_err(|e| e.to_string())
            }
            "raw-sighash" => {
                item.require(&[("hex", item.hex.is_some())])?;
                item.forbid(&[
                    ("amount", item.amount.is_some()),
                    ("prevouts", item.prevouts.is_some()),
                    ("input", item.input.is_some()),
                    ("sighash_type", item.sighash_type.is_some()),
                ])?;
                match item.hex_bytes()? {
                    Some(b) if b.len() == 32 => Ok(()),
                    Some(b) => Err(format!("`hex` must be a 32-byte sighash, got {} bytes", b.len())),
                    None => Err("missing `hex`".into()),
                }
            }
            other => Err(format!("unknown bitcoin type {other:?}")),
        }
    }

    fn evaluate(
        &mut self,
        item: &WorkloadItem,
        signer: &mut SignerHandle<'_>,
    ) -> Result<core::result::Result<Accepted, Rejected>> {
        let ctx = context();
        if let Some(target) = &item.replay_of {
            let (req, auths) = self
                .history
                .get(target)
                .cloned()
                .ok_or_else(|| invalid(format!("replay target {target:?} was not kept")))?;
            let cos = &mut self.cosigner;
            let verdict = signer.verify(|ks| cos.approve(ks, &req, &auths));
            return Ok(verdict.map(|_| Accepted { digest_hex: Some(to_hex(&req.sighash)), detail: None }));
        }
        let label = signer.label().to_vec();
        let (req, synthetic) = self.request(item, &label)?;
        let auths = signer.authorize(&req.message(), &ctx)?;
        let cos = &mut self.cosigner;
        let verdict = signer.verify(|ks| cos.approve(ks, &req, &auths));
        if signer.keep_for_replay() {
            self.history.insert(item.label(), (req.clone(), auths));
        }
        // Classical signing happens after (and outside the timing of) the gate decision.
        let verdict = verdict.and_then(|released| self.cosigner.sign(released));
        Ok(match verdict {
            Ok(classical) => {
                let detail = if synthetic {
                    if !classical.verified {
                        return Err(invalid("classical signature failed to verify (bug)"));
                    }
                    format!(
                        "{} sighash released; classical signature verified (on-chain check is still secp256k1)",
                        req.kind.tag()
                    )
                } else {
                    format!("{} sighash released to the organization's classical signer", req.kind.tag())
                };
                Ok(Accepted { digest_hex: Some(to_hex(&req.sighash)), detail: Some(detail) })
            }
            Err(r) => Err(r),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::SigningCommittee;
    use qstate::{MlDsaLevel, SignatureSuite};

    const FAST: SignatureSuite = SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa44);

    /// BIP-143 "Native P2WPKH" example (bitcoin/bips, bip-0143.mediawiki).
    const BIP143_TX: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";

    #[test]
    fn bip143_native_p2wpkh_sighash_and_signature() {
        let tx = decode_transaction(BIP143_TX).unwrap();
        let spk = ScriptBuf::from_bytes(decode_hex("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1").unwrap());
        let h = p2wpkh_sighash(&tx, 1, &spk, Amount::from_sat(600_000_000), EcdsaSighashType::All).unwrap();
        assert_eq!(to_hex(&h), "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670");

        // The example's signature is deterministic (RFC 6979 nonces), so the co-signer reproduces it
        // once the gate has released the sighash.
        let key = SecretKey::from_slice(
            &decode_hex("619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9").unwrap(),
        )
        .unwrap();
        let mut cos = CoSigner::new(key);
        assert_eq!(
            to_hex(&cos.public_key().to_bytes()),
            "025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357"
        );
        let prevouts = vec![
            TxOut {
                value: Amount::from_sat(625_000_000),
                script_pubkey: ScriptBuf::from_bytes(
                    decode_hex("2103c9f4836b9a4f77fc0d81f7bcb01b7f1b35916864b9476c241ce9fc198bd25432ac").unwrap(),
                ),
            },
            TxOut { value: Amount::from_sat(600_000_000), script_pubkey: spk },
        ];
        let req = sighash_for_input(&tx, 1, &prevouts, None).unwrap();
        assert_eq!(req.sighash, h);
        // Input 0 is a legacy P2PK output: refused (not supported), never guessed.
        assert!(sighash_for_input(&tx, 0, &prevouts, None).is_err());

        let committee = SigningCommittee::generate(3, 2, FAST, Some(1)).unwrap();
        let one = committee.authorize(&[0], &req.message(), &context(), b"x").unwrap();
        assert!(cos.authorize_and_sign(committee.keyset(), &req, &one).is_err(), "1 of 2 must not release");
        let two = committee.authorize(&[0, 2], &req.message(), &context(), b"y").unwrap();
        let (_, sig) = cos.authorize_and_sign(committee.keyset(), &req, &two).unwrap();
        assert!(sig.verified);
        assert_eq!(
            sig.witness[0],
            "304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee01"
        );
        assert_eq!(sig.witness[1], "025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357");
        // Released once only.
        assert!(cos.authorize_and_sign(committee.keyset(), &req, &two).unwrap_err().0.starts_with("replay"));
    }

    #[test]
    fn synthetic_spends_sign_and_verify_behind_the_gate() {
        let committee = SigningCommittee::generate(4, 3, FAST, Some(2)).unwrap();
        let mut rng = SeedRoot::new(Some(2)).stream("k", &[]);
        let mut cos = CoSigner::generate(&mut rng).unwrap();
        for kind in [SpendKind::P2wpkh, SpendKind::P2trKeyPath] {
            let spend = synthetic_spend(&cos, kind, 150_000, b"s1").unwrap();
            assert_eq!(spend.prevout.value.to_sat(), 151_000);
            let auths = committee.authorize(&[1, 2, 3], &spend.request.message(), &context(), b"a").unwrap();
            let (approval, sig) = cos.authorize_and_sign(committee.keyset(), &spend.request, &auths).unwrap();
            assert_eq!(approval.approval.signers, vec![1, 2, 3]);
            assert!(sig.verified);
            match kind {
                SpendKind::P2wpkh => assert_eq!(sig.witness.len(), 2),
                SpendKind::P2trKeyPath => assert_eq!(sig.witness[0].len(), 128, "64-byte default-type schnorr sig"),
            }
        }
        assert!(synthetic_spend(&cos, SpendKind::P2wpkh, 0, b"z").is_err());
    }

    #[test]
    fn sighash_type_names() {
        assert_eq!(parse_sighash_type(SpendKind::P2wpkh, None), Ok(1));
        assert_eq!(parse_sighash_type(SpendKind::P2trKeyPath, None), Ok(0));
        assert_eq!(parse_sighash_type(SpendKind::P2trKeyPath, Some("SINGLE|ANYONECANPAY")), Ok(0x83));
        assert!(parse_sighash_type(SpendKind::P2wpkh, Some("default")).is_err());
        assert!(parse_sighash_type(SpendKind::P2wpkh, Some("everything")).is_err());
    }
}
