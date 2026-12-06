//! Solana adapter: the serialized message an Ed25519 signer signs, authorized off chain by a qstate
//! key set first.
//!
//! **Integration level: application-level.** What is achieved: a legacy Solana message (header,
//! compact-u16 array of account keys, recent blockhash, compact-u16 array of compiled
//! instructions) is serialized here without `solana-sdk`, or supplied as raw bytes, and its exact
//! bytes must be approved by `t` of `n` qstate members (ML-DSA / SLH-DSA) before the existing
//! Ed25519 signer is allowed to sign it. On Solana the fee payer and every signer account sign
//! the message bytes themselves (no pre-hash), so the gate authorizes the full message.
//!
//! What is **not** achieved: the runtime still checks only the Ed25519 signatures in the
//! transaction, which are **not post-quantum**. Verifying ML-DSA or SLH-DSA on chain is
//! [`IntegrationLevel::RequiresConsensusChange`] in practice, for limits we checked in Solana's own
//! source crates on 2026-12-06:
//!
//! * a transaction is at most [`PACKET_DATA_SIZE`] = 1232 bytes (`solana-packet` 4.5.0:
//!   `1280 - 40 - 8`, the IPv6 minimum MTU minus the IPv6 and fragment headers). The smallest
//!   signature qstate supports (ML-DSA-44, 2,420 bytes) is larger than a whole transaction, so a
//!   program would have to receive signature and key in pieces across several transactions into an
//!   account before verifying (see [`fits_in_one_transaction`]);
//! * a transaction may request at most [`MAX_COMPUTE_UNIT_LIMIT`] = 1,400,000 compute units, and an
//!   instruction gets [`DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT`] = 200,000 by default
//!   (`solana-program-runtime` 4.4.2, `execution_budget`). We did not measure how many compute units
//!   an ML-DSA or SLH-DSA verification would need and claim no figure; there is no ML-DSA / SLH-DSA
//!   verification precompile or syscall in those crates.
//!
//! Conformance: the layout follows `solana-message` 6.0.0 (`legacy::Message`, `MessageHeader`,
//! `CompiledInstruction`, compact-u16 via `solana-short-vec` 3.3.0, whose own encoding vectors are
//! the unit tests of [`encode_short_u16`]); the System Program transfer instruction follows
//! `solana-system-interface` 3.3.0 (`SystemInstruction::Transfer` is variant 2, accounts
//! `[from (signer, writable), to (writable)]`). Versioned messages (first byte with the `0x80` bit
//! set) are accepted as opaque bytes and not parsed. Synthetic account keys are random-looking
//! 32-byte strings, not necessarily valid Ed25519 public keys.

use std::fmt;

use qstate::hash::sha3_256_ds;
use serde::{Deserialize, Serialize};

use crate::ethereum::{GateHistory, GateRequest, gate_evaluate};
use crate::eval::SignerHandle;
use crate::gate::{PolicyGate, adapter_context};
use crate::workload::{WorkloadItem, sha256_hex};
use crate::{Accepted, AdapterError, Capability, ChainAdapter, IntegrationLevel, Rejected, Result};

/// Integration level of everything this module implements.
pub const INTEGRATION_LEVEL: IntegrationLevel = IntegrationLevel::ApplicationLevel;

/// What exists and what would need a consensus change.
pub const CAPABILITIES: &[Capability] = &[
    Capability {
        name: "legacy-message-gate",
        level: IntegrationLevel::ApplicationLevel,
        implemented: true,
        description: "serialized legacy message (built here or supplied raw) released to the Ed25519 signer only with a t-of-n qstate quorum",
    },
    Capability {
        name: "versioned-message-gate",
        level: IntegrationLevel::ApplicationLevel,
        implemented: true,
        description: "versioned (0x80-prefixed) message bytes gated as opaque bytes (not parsed)",
    },
    Capability {
        name: "onchain-pq-verification",
        level: IntegrationLevel::RequiresConsensusChange,
        implemented: false,
        description: "no ML-DSA / SLH-DSA precompile or syscall; every such signature exceeds the 1232-byte transaction limit; compute cost not measured",
    },
];

/// Largest serialized transaction, in bytes (`solana-packet` 4.5.0 `PACKET_DATA_SIZE`).
pub const PACKET_DATA_SIZE: usize = 1280 - 40 - 8;
/// Most compute units one transaction may request (`solana-program-runtime` 4.4.2).
pub const MAX_COMPUTE_UNIT_LIMIT: u32 = 1_400_000;
/// Default compute units per instruction (`solana-program-runtime` 4.4.2).
pub const DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT: u32 = 200_000;
/// Ed25519 signature length.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// The System Program id (all-zero 32 bytes, base58 `11111111111111111111111111111111`).
pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
/// Prefix bit of versioned messages.
pub const MESSAGE_VERSION_PREFIX: u8 = 0x80;

/// Compact-u16 ("short_vec" length) encoding: 7 bits per byte, little-endian, high bit = continue.
pub fn encode_short_u16(mut v: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(3);
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return out;
        }
        b |= 0x80;
        out.push(b);
    }
}

/// Strict compact-u16 decoding: returns (value, bytes read). Rejects truncated, overlong
/// (alias) and out-of-range encodings.
pub fn decode_short_u16(bytes: &[u8]) -> core::result::Result<(u16, usize), String> {
    let mut v: u32 = 0;
    for i in 0..3 {
        let b = *bytes.get(i).ok_or("truncated compact-u16")?;
        if i > 0 && b == 0 {
            return Err("non-canonical compact-u16 (zero continuation byte)".into());
        }
        if i == 2 && b > 0x03 {
            return Err("compact-u16 out of range".into());
        }
        v |= u32::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Ok((v as u16, i + 1));
        }
    }
    Err("compact-u16 longer than 3 bytes".into())
}

/// Legacy message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageHeader {
    /// Signatures required; the signers are the first this many account keys.
    pub num_required_signatures: u8,
    /// The last this many signer keys are read-only.
    pub num_readonly_signed_accounts: u8,
    /// The last this many non-signer keys are read-only.
    pub num_readonly_unsigned_accounts: u8,
}

/// One compiled instruction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledInstruction {
    /// Index of the program id in the account keys.
    pub program_id_index: u8,
    /// Indices of the instruction's accounts.
    pub accounts: Vec<u8>,
    /// Instruction data.
    pub data: Vec<u8>,
}

/// A legacy (unversioned) Solana message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyMessage {
    /// Header.
    pub header: MessageHeader,
    /// Account keys: writable signers, read-only signers, writable non-signers, read-only non-signers.
    pub account_keys: Vec<[u8; 32]>,
    /// Recent blockhash.
    pub recent_blockhash: [u8; 32],
    /// Instructions.
    pub instructions: Vec<CompiledInstruction>,
}

fn push_vec_len(out: &mut Vec<u8>, len: usize) -> Result<()> {
    let n = u16::try_from(len).map_err(|_| AdapterError::Invalid(format!("array of {len} elements exceeds u16")))?;
    out.extend_from_slice(&encode_short_u16(n));
    Ok(())
}

impl LegacyMessage {
    /// Wire serialization (the bytes every signer signs).
    pub fn serialize(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut out = vec![
            self.header.num_required_signatures,
            self.header.num_readonly_signed_accounts,
            self.header.num_readonly_unsigned_accounts,
        ];
        push_vec_len(&mut out, self.account_keys.len())?;
        for k in &self.account_keys {
            out.extend_from_slice(k);
        }
        out.extend_from_slice(&self.recent_blockhash);
        push_vec_len(&mut out, self.instructions.len())?;
        for ix in &self.instructions {
            out.push(ix.program_id_index);
            push_vec_len(&mut out, ix.accounts.len())?;
            out.extend_from_slice(&ix.accounts);
            push_vec_len(&mut out, ix.data.len())?;
            out.extend_from_slice(&ix.data);
        }
        Ok(out)
    }

    /// Strict parse of [`LegacyMessage::serialize`] output (no trailing bytes, indices in range).
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let bad = |m: &str| AdapterError::Invalid(format!("solana message: {m}"));
        let mut r = Reader { b: bytes, pos: 0 };
        let first = r.u8().map_err(|e| bad(&e))?;
        if first & MESSAGE_VERSION_PREFIX != 0 {
            return Err(bad("versioned message (0x80 prefix), not a legacy message"));
        }
        let header = MessageHeader {
            num_required_signatures: first,
            num_readonly_signed_accounts: r.u8().map_err(|e| bad(&e))?,
            num_readonly_unsigned_accounts: r.u8().map_err(|e| bad(&e))?,
        };
        let nkeys = r.len().map_err(|e| bad(&e))?;
        let mut account_keys = Vec::with_capacity(nkeys.min(64));
        for _ in 0..nkeys {
            account_keys.push(r.arr32().map_err(|e| bad(&e))?);
        }
        let recent_blockhash = r.arr32().map_err(|e| bad(&e))?;
        let nix = r.len().map_err(|e| bad(&e))?;
        let mut instructions = Vec::with_capacity(nix.min(64));
        for _ in 0..nix {
            let program_id_index = r.u8().map_err(|e| bad(&e))?;
            let na = r.len().map_err(|e| bad(&e))?;
            let accounts = r.take(na).map_err(|e| bad(&e))?.to_vec();
            let nd = r.len().map_err(|e| bad(&e))?;
            let data = r.take(nd).map_err(|e| bad(&e))?.to_vec();
            instructions.push(CompiledInstruction { program_id_index, accounts, data });
        }
        if r.pos != bytes.len() {
            return Err(bad("trailing bytes"));
        }
        let m = LegacyMessage { header, account_keys, recent_blockhash, instructions };
        m.check()?;
        Ok(m)
    }

    fn check(&self) -> Result<()> {
        let bad = |m: String| AdapterError::Invalid(format!("solana message: {m}"));
        let n = self.account_keys.len();
        let h = self.header;
        if h.num_required_signatures == 0 {
            return Err(bad("needs at least one signer (the fee payer)".into()));
        }
        if usize::from(h.num_required_signatures) > n
            || h.num_readonly_signed_accounts >= h.num_required_signatures
            || usize::from(h.num_required_signatures) + usize::from(h.num_readonly_unsigned_accounts) > n
        {
            return Err(bad(format!("header {h:?} inconsistent with {n} account keys")));
        }
        for (i, ix) in self.instructions.iter().enumerate() {
            if usize::from(ix.program_id_index) >= n || ix.accounts.iter().any(|&a| usize::from(a) >= n) {
                return Err(bad(format!("instruction {i} references an account index >= {n}")));
            }
        }
        Ok(())
    }
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> core::result::Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.b.len()).ok_or("truncated")?;
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> core::result::Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn arr32(&mut self) -> core::result::Result<[u8; 32], String> {
        Ok(self.take(32)?.try_into().expect("32"))
    }

    fn len(&mut self) -> core::result::Result<usize, String> {
        let (v, used) = decode_short_u16(&self.b[self.pos..])?;
        self.pos += used;
        Ok(usize::from(v))
    }
}

/// A one-instruction System Program transfer of `lamports` from `from` (fee payer, signer) to `to`.
pub fn system_transfer(from: [u8; 32], to: [u8; 32], lamports: u64, recent_blockhash: [u8; 32]) -> LegacyMessage {
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&2u32.to_le_bytes()); // SystemInstruction::Transfer
    data.extend_from_slice(&lamports.to_le_bytes());
    LegacyMessage {
        header: MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        },
        account_keys: vec![from, to, SYSTEM_PROGRAM_ID],
        recent_blockhash,
        instructions: vec![CompiledInstruction { program_id_index: 2, accounts: vec![0, 1], data }],
    }
}

/// Serialized transaction size: compact-u16 signature count, the signatures, the message.
pub fn transaction_size(message_len: usize, num_signatures: u16, signature_len: usize) -> usize {
    encode_short_u16(num_signatures).len() + usize::from(num_signatures) * signature_len + message_len
}

/// Whether a transaction carrying one signature of `signature_len` bytes plus a message of
/// `message_len` bytes fits in [`PACKET_DATA_SIZE`].
pub fn fits_in_one_transaction(message_len: usize, signature_len: usize) -> bool {
    transaction_size(message_len, 1, signature_len) <= PACKET_DATA_SIZE
}

/// Context string of Solana adapter authorizations.
pub fn context() -> Vec<u8> {
    adapter_context("solana")
}

/// Evaluation adapter for `chain = "solana"` items: `transfer` (synthetic System Program transfer)
/// and `message` (raw message bytes, legacy parsed and checked, versioned opaque).
pub struct SolanaAdapter {
    gate: PolicyGate,
    history: GateHistory,
    fee_payer: [u8; 32],
}

impl SolanaAdapter {
    /// Adapter with a synthetic fee payer from `seed` (or a fixed label when unseeded: the payer is
    /// a public synthetic address, not a key).
    pub fn new(seed: Option<u64>) -> Self {
        let tag = seed.unwrap_or(0).to_le_bytes();
        SolanaAdapter {
            gate: PolicyGate::new(),
            history: GateHistory::new(),
            fee_payer: sha3_256_ds("adapters/solana/synthetic-fee-payer", &[&tag, &[u8::from(seed.is_some())]]),
        }
    }

    fn request(&self, item: &WorkloadItem, label: &[u8]) -> Result<(GateRequest, String)> {
        let (bytes, kind, detail) = match item.kind.as_str() {
            "transfer" => {
                let lamports = item.amount.ok_or_else(|| AdapterError::Invalid("missing `amount`".into()))?;
                let to = sha3_256_ds("adapters/solana/synthetic-recipient", &[label]);
                let blockhash = sha3_256_ds("adapters/solana/synthetic-blockhash", &[label]);
                let m = system_transfer(self.fee_payer, to, lamports, blockhash).serialize()?;
                (m, "legacy-message", "legacy System Program transfer")
            }
            "message" => {
                let b = item
                    .hex_bytes()
                    .map_err(AdapterError::Invalid)?
                    .ok_or_else(|| AdapterError::Invalid("missing `hex`".into()))?;
                if b.first().is_some_and(|f| f & MESSAGE_VERSION_PREFIX != 0) {
                    (b, "versioned-message", "versioned message (opaque bytes)")
                } else {
                    LegacyMessage::parse(&b)?;
                    (b, "legacy-message", "legacy message (parsed)")
                }
            }
            other => return Err(AdapterError::Invalid(format!("unknown solana type {other:?}"))),
        };
        let size = transaction_size(bytes.len(), 1, ED25519_SIGNATURE_LEN);
        let digest: [u8; 32] = qstate::hash::from_hex(&sha256_hex(&bytes)).expect("hex").try_into().expect("32");
        let detail = format!(
            "{detail}, {} message bytes, {size}-byte single-Ed25519 transaction (limit {PACKET_DATA_SIZE}); digest shown = SHA-256 of the message",
            bytes.len()
        );
        Ok((GateRequest { payload: bytes, kind, display_digest: digest }, detail))
    }
}

impl fmt::Debug for SolanaAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SolanaAdapter").field("gate", &self.gate).finish_non_exhaustive()
    }
}

impl ChainAdapter for SolanaAdapter {
    fn chain(&self) -> &str {
        "solana"
    }

    fn integration_level(&self) -> IntegrationLevel {
        INTEGRATION_LEVEL
    }

    fn item_types(&self) -> Vec<&'static str> {
        vec!["transfer", "message"]
    }

    fn validate(&self, item: &WorkloadItem) -> core::result::Result<(), String> {
        item.forbid(&[
            ("bytes", item.bytes.is_some()),
            ("typed_data", item.typed_data.is_some()),
            ("message", item.message.is_some()),
            ("prevouts", item.prevouts.is_some()),
            ("input", item.input.is_some()),
            ("sighash_type", item.sighash_type.is_some()),
            ("wait_s", item.wait_s.is_some()),
            ("asset", item.asset.is_some()),
        ])?;
        if item.replay_of.is_some() {
            return Ok(());
        }
        match item.kind.as_str() {
            "transfer" => {
                item.require(&[("amount", item.amount.is_some())])?;
                item.forbid(&[("hex", item.hex.is_some())])
            }
            "message" => {
                item.require(&[("hex", item.hex.is_some())])?;
                item.forbid(&[("amount", item.amount.is_some())])?;
                let b = item.hex_bytes()?.unwrap_or_default();
                if b.is_empty() || b.len() > PACKET_DATA_SIZE {
                    return Err(format!("`hex` must be 1..={PACKET_DATA_SIZE} message bytes, got {}", b.len()));
                }
                self.request(item, b"validate").map(|_| ()).map_err(|e| e.to_string())
            }
            other => Err(format!("unknown solana type {other:?}")),
        }
    }

    fn evaluate(
        &mut self,
        item: &WorkloadItem,
        signer: &mut SignerHandle<'_>,
    ) -> Result<core::result::Result<Accepted, Rejected>> {
        let (request, detail) = if item.replay_of.is_some() {
            (None, None)
        } else {
            let label = signer.label().to_vec();
            let (r, d) = self.request(item, &label)?;
            (Some(r), Some(d))
        };
        gate_evaluate("solana", &mut self.gate, &mut self.history, item, signer, request, || detail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qstate::{MlDsaLevel, SlhDsaParams};

    #[test]
    fn short_u16_matches_solana_short_vec_vectors() {
        // solana-short-vec 3.3.0, test_short_vec_encode_len.
        for (v, bytes) in [
            (0x0u16, &[0x00][..]),
            (0x7f, &[0x7f]),
            (0x80, &[0x80, 0x01]),
            (0xff, &[0xff, 0x01]),
            (0x100, &[0x80, 0x02]),
            (0x7fff, &[0xff, 0xff, 0x01]),
            (0xffff, &[0xff, 0xff, 0x03]),
        ] {
            assert_eq!(encode_short_u16(v), bytes, "{v:#x}");
            assert_eq!(decode_short_u16(bytes).unwrap(), (v, bytes.len()));
        }
        for bad in [&[0x80, 0x00][..], &[0x80], &[0xff, 0xff, 0x04], &[0x80, 0x80, 0x00], &[]] {
            assert!(decode_short_u16(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn system_transfer_layout() {
        let from = [1u8; 32];
        let to = [2u8; 32];
        let bh = [3u8; 32];
        let m = system_transfer(from, to, 1_000_000_000, bh);
        let b = m.serialize().unwrap();
        // header(3) + len(1) + 3 keys(96) + blockhash(32) + len(1) + ix: program(1) + len(1) + 2 + len(1) + 12
        assert_eq!(b.len(), 3 + 1 + 96 + 32 + 1 + 1 + 1 + 2 + 1 + 12);
        assert_eq!(&b[..4], &[1, 0, 1, 3]);
        assert_eq!(&b[4..36], &from);
        assert_eq!(&b[36..68], &to);
        assert_eq!(&b[68..100], &SYSTEM_PROGRAM_ID);
        assert_eq!(&b[100..132], &bh);
        assert_eq!(&b[132..137], &[1, 2, 2, 0, 1]);
        assert_eq!(b[137], 12);
        assert_eq!(&b[138..142], &2u32.to_le_bytes());
        assert_eq!(&b[142..150], &1_000_000_000u64.to_le_bytes());
        assert_eq!(LegacyMessage::parse(&b).unwrap(), m);
        assert_eq!(transaction_size(b.len(), 1, ED25519_SIGNATURE_LEN), 1 + 64 + 150);
    }

    #[test]
    fn parse_is_strict() {
        let b = system_transfer([1; 32], [2; 32], 5, [3; 32]).serialize().unwrap();
        let mut trailing = b.clone();
        trailing.push(0);
        assert!(LegacyMessage::parse(&trailing).is_err());
        assert!(LegacyMessage::parse(&b[..b.len() - 1]).is_err());
        let mut bad_index = b.clone();
        bad_index[133] = 9; // program id index out of range
        assert!(LegacyMessage::parse(&bad_index).is_err());
        let mut no_signer = b.clone();
        no_signer[0] = 0;
        assert!(LegacyMessage::parse(&no_signer).is_err());
        let mut versioned = b;
        versioned[0] = 0x80;
        assert!(LegacyMessage::parse(&versioned).is_err());
    }

    #[test]
    fn no_supported_pq_signature_fits_in_one_transaction() {
        // Sizes from the qstate library's FIPS 204 / 205 tables.
        let smallest_ml = MlDsaLevel::MlDsa44.signature_len();
        let smallest_slh = SlhDsaParams::Shake128s.signature_len();
        assert_eq!((smallest_ml, smallest_slh), (2420, 7856));
        assert!(smallest_ml > PACKET_DATA_SIZE && smallest_slh > PACKET_DATA_SIZE);
        assert!(!fits_in_one_transaction(0, smallest_ml));
        assert!(fits_in_one_transaction(150, ED25519_SIGNATURE_LEN));
        assert_eq!(PACKET_DATA_SIZE, 1232);
    }
}
