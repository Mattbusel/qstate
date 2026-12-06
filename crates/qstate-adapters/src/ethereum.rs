//! Ethereum adapter: EIP-191 and EIP-712 digests authorized off chain by a qstate key set.
//!
//! **Integration level: application-level.** What is achieved: the exact 32-byte digest an
//! Ethereum signer would sign (EIP-712 typed structured data, `0x19 0x01 ‖ domainSeparator ‖
//! hashStruct(message)`, or an EIP-191 `personal_sign` / version `0x00` message) is computed here
//! and must be approved by `t` of `n` qstate members (ML-DSA / SLH-DSA, see `qstate::SignatureSuite`)
//! before it is released to the existing signer. The application-level paths this supports:
//!
//! * **Off-chain policy gate** in front of an EOA or MPC signer: the gate ([`crate::gate::PolicyGate`])
//!   refuses to hand the digest to the ECDSA signer without a qstate quorum.
//! * **Smart account validated by an off-chain service** (ERC-4337-style flow): a co-signing
//!   service checks the qstate quorum off chain and only then adds the ECDSA co-signature the
//!   account's on-chain validation logic requires.
//!
//! What is **not** achieved: the chain still verifies only secp256k1 ECDSA (or whatever the smart
//! account's contract checks); nothing here is verified on chain, so the on-chain authorization is not
//! post-quantum. Verifying ML-DSA or SLH-DSA *on chain* is
//! [`IntegrationLevel::RequiresConsensusChange`]: there is no ML-DSA or SLH-DSA precompile on
//! Ethereum mainnet, and implementing verification in EVM bytecode would have to process
//! signatures of 2,420 bytes (ML-DSA-44) up to 49,856 bytes (SLH-DSA-SHAKE-256f) per signer; we
//! measured no gas figure for that and claim none. Precompile proposals exist as drafts: EIP-8051
//! "Precompile for ML-DSA signature verification" (status Draft, created 2025-10-15) and EIP-8355
//! "Precompiles for ML-DSA Verification" (status Draft, created 2026-07-30), both checked in the
//! `ethereum/EIPs` repository on 2026-12-06. Neither is scheduled or deployed.
//!
//! Conformance: [`keccak256`] is the original Keccak-256 (`sha3::Keccak256`, padding `0x01`), NOT
//! FIPS 202 SHA3-256. The EIP-712 encoder is checked against the "Mail" example in the EIP's
//! reference `assets/eip-712/Example.js` (encodeType, typeHash, encodeData, hashStruct, domain
//! separator and final digest `0xbe609aee…57bd2`), and EIP-191 hashing against values published in
//! the ethers v6.17.0 documentation. Arrays follow the specification text (keccak256 of the
//! concatenated element encodings; the reference script does not implement arrays).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use qstate::hash::to_hex;
use qstate::policy::Authorization;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha3::{Digest, Keccak256};

use crate::eval::SignerHandle;
use crate::gate::{PolicyGate, adapter_context, adapter_message};
use crate::workload::{WorkloadItem, decode_hex};
use crate::{Accepted, AdapterError, Capability, ChainAdapter, IntegrationLevel, Rejected, Result};

/// Integration level of everything this module implements.
pub const INTEGRATION_LEVEL: IntegrationLevel = IntegrationLevel::ApplicationLevel;

/// What exists and what would need a consensus change.
pub const CAPABILITIES: &[Capability] = &[
    Capability {
        name: "eip712-digest-gate",
        level: IntegrationLevel::ApplicationLevel,
        implemented: true,
        description: "EIP-712 typed-data digest computed here and released to the existing ECDSA signer only with a t-of-n qstate quorum",
    },
    Capability {
        name: "eip191-digest-gate",
        level: IntegrationLevel::ApplicationLevel,
        implemented: true,
        description: "EIP-191 personal_sign (0x45) and intended-validator (0x00) digests, same gate",
    },
    Capability {
        name: "smart-account-offchain-cosigner",
        level: IntegrationLevel::ApplicationLevel,
        implemented: true,
        description: "pattern: an off-chain service checks the qstate quorum before adding the ECDSA co-signature a smart account requires (the gate is the implemented part; no contract is shipped)",
    },
    Capability {
        name: "onchain-ml-dsa-verification",
        level: IntegrationLevel::RequiresConsensusChange,
        implemented: false,
        description: "needs an ML-DSA precompile (draft proposals EIP-8051, EIP-8355) or EVM-bytecode verification whose gas cost is not measured here",
    },
    Capability {
        name: "onchain-slh-dsa-verification",
        level: IntegrationLevel::RequiresConsensusChange,
        implemented: false,
        description: "needs protocol support; no deployed precompile; signatures are 7,856 to 49,856 bytes",
    },
];

/// Keccak-256 (Ethereum's hash; not FIPS 202 SHA3-256).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// EIP-191 version `0x45` (`personal_sign`): `keccak256("\x19Ethereum Signed Message:\n" ‖
/// decimal byte length ‖ message)`.
pub fn personal_message_hash(message: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(b"\x19Ethereum Signed Message:\n");
    h.update(message.len().to_string().as_bytes());
    h.update(message);
    h.finalize().into()
}

/// EIP-191 version `0x00` (data with intended validator): `keccak256(0x19 ‖ 0x00 ‖ validator ‖ data)`.
pub fn intended_validator_hash(validator: &[u8; 20], data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update([0x19, 0x00]);
    h.update(validator);
    h.update(data);
    h.finalize().into()
}

// ---------------------------------------------------------------------------------------------
// EIP-712
// ---------------------------------------------------------------------------------------------

/// One member of an EIP-712 struct type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Eip712Field {
    /// Member name.
    pub name: String,
    /// Member type (`uint256`, `address`, `Person`, `Person[]`, `bytes32[3]`, ...).
    #[serde(rename = "type")]
    pub ty: String,
}

/// EIP-712 typed data in the standard JSON-RPC form (`eth_signTypedData`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TypedData {
    /// Struct type definitions. `EIP712Domain` may be omitted; it is then inferred from the domain's
    /// keys (`name`, `version`, `chainId`, `verifyingContract`, `salt`, in that order).
    pub types: BTreeMap<String, Vec<Eip712Field>>,
    /// Type of `message`.
    pub primary_type: String,
    /// Domain values.
    pub domain: Value,
    /// Message values.
    pub message: Value,
}

/// Errors from EIP-712 encoding.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("EIP-712: {0}")]
pub struct Eip712Error(pub String);

fn err<T>(msg: impl Into<String>) -> core::result::Result<T, Eip712Error> {
    Err(Eip712Error(msg.into()))
}

const MAX_DEPTH: usize = 64;

impl TypedData {
    /// Parse from a JSON value.
    pub fn from_value(v: &Value) -> core::result::Result<Self, Eip712Error> {
        serde_json::from_value(v.clone()).map_err(|e| Eip712Error(format!("not typed data: {e}")))
    }

    fn types_with_domain(&self) -> core::result::Result<BTreeMap<String, Vec<Eip712Field>>, Eip712Error> {
        let mut types = self.types.clone();
        if !types.contains_key("EIP712Domain") {
            let obj = self.domain.as_object().ok_or_else(|| Eip712Error("domain must be an object".into()))?;
            let mut fields = Vec::new();
            for (name, ty) in [
                ("name", "string"),
                ("version", "string"),
                ("chainId", "uint256"),
                ("verifyingContract", "address"),
                ("salt", "bytes32"),
            ] {
                if obj.contains_key(name) {
                    fields.push(Eip712Field { name: name.into(), ty: ty.into() });
                }
            }
            types.insert("EIP712Domain".into(), fields);
        }
        Ok(types)
    }

    /// `hashStruct(domain)`.
    pub fn domain_separator(&self) -> core::result::Result<[u8; 32], Eip712Error> {
        let types = self.types_with_domain()?;
        Encoder { types: &types }.hash_struct("EIP712Domain", &self.domain, 0)
    }

    /// `hashStruct(message)` for the primary type.
    pub fn message_hash(&self) -> core::result::Result<[u8; 32], Eip712Error> {
        let types = self.types_with_domain()?;
        Encoder { types: &types }.hash_struct(&self.primary_type, &self.message, 0)
    }

    /// The signing digest `keccak256(0x19 ‖ 0x01 ‖ domainSeparator ‖ hashStruct(message))`.
    pub fn digest(&self) -> core::result::Result<[u8; 32], Eip712Error> {
        if self.primary_type == "EIP712Domain" {
            return err("primaryType EIP712Domain (domain-only signing) is not supported");
        }
        let mut pre = Vec::with_capacity(66);
        pre.extend_from_slice(&[0x19, 0x01]);
        pre.extend_from_slice(&self.domain_separator()?);
        pre.extend_from_slice(&self.message_hash()?);
        Ok(keccak256(&pre))
    }

    /// `encodeType(t)`: `t` first, then every referenced struct type sorted by name.
    pub fn encode_type(&self, t: &str) -> core::result::Result<String, Eip712Error> {
        let types = self.types_with_domain()?;
        Encoder { types: &types }.encode_type(t)
    }

    /// `encodeData(t, value)` (type hash followed by the 32-byte member encodings).
    pub fn encode_data(&self, t: &str, value: &Value) -> core::result::Result<Vec<u8>, Eip712Error> {
        let types = self.types_with_domain()?;
        Encoder { types: &types }.encode_data(t, value, 0)
    }
}

struct Encoder<'a> {
    types: &'a BTreeMap<String, Vec<Eip712Field>>,
}

/// `Person[3][]` -> `Person`.
fn base_type(ty: &str) -> &str {
    ty.find('[').map_or(ty, |i| &ty[..i])
}

impl Encoder<'_> {
    fn collect(&self, t: &str, found: &mut BTreeSet<String>) {
        let t = base_type(t);
        if found.contains(t) {
            return;
        }
        if let Some(fields) = self.types.get(t) {
            found.insert(t.to_string());
            for f in fields {
                self.collect(&f.ty, found);
            }
        }
    }

    fn encode_type(&self, t: &str) -> core::result::Result<String, Eip712Error> {
        if !self.types.contains_key(t) {
            return err(format!("unknown struct type {t:?}"));
        }
        let mut deps = BTreeSet::new();
        self.collect(t, &mut deps);
        deps.remove(t);
        let mut out = String::new();
        for name in std::iter::once(t.to_string()).chain(deps) {
            let fields = &self.types[&name];
            out.push_str(&name);
            out.push('(');
            let members: Vec<String> = fields.iter().map(|f| format!("{} {}", f.ty, f.name)).collect();
            out.push_str(&members.join(","));
            out.push(')');
        }
        Ok(out)
    }

    fn type_hash(&self, t: &str) -> core::result::Result<[u8; 32], Eip712Error> {
        Ok(keccak256(self.encode_type(t)?.as_bytes()))
    }

    fn encode_data(&self, t: &str, v: &Value, depth: usize) -> core::result::Result<Vec<u8>, Eip712Error> {
        if depth > MAX_DEPTH {
            return err("nesting deeper than 64 levels");
        }
        let fields = self.types.get(t).ok_or_else(|| Eip712Error(format!("unknown struct type {t:?}")))?;
        let obj = v.as_object().ok_or_else(|| Eip712Error(format!("value of struct type {t} must be an object")))?;
        for k in obj.keys() {
            if !fields.iter().any(|f| &f.name == k) {
                return err(format!("{t} has no member {k:?}"));
            }
        }
        let mut out = Vec::with_capacity(32 * (1 + fields.len()));
        out.extend_from_slice(&self.type_hash(t)?);
        for f in fields {
            let val = obj.get(&f.name).ok_or_else(|| Eip712Error(format!("{t}.{} is missing", f.name)))?;
            let enc = self
                .encode_field(&f.ty, val, depth + 1)
                .map_err(|e| Eip712Error(format!("{t}.{}: {}", f.name, e.0)))?;
            out.extend_from_slice(&enc);
        }
        Ok(out)
    }

    fn hash_struct(&self, t: &str, v: &Value, depth: usize) -> core::result::Result<[u8; 32], Eip712Error> {
        Ok(keccak256(&self.encode_data(t, v, depth)?))
    }

    fn encode_field(&self, ty: &str, v: &Value, depth: usize) -> core::result::Result<[u8; 32], Eip712Error> {
        if depth > MAX_DEPTH {
            return err("nesting deeper than 64 levels");
        }
        if let Some(open) = ty.rfind('[') {
            // Array: keccak256 of the concatenated element encodings.
            if !ty.ends_with(']') {
                return err(format!("malformed array type {ty:?}"));
            }
            let inner = &ty[..open];
            let len_spec = &ty[open + 1..ty.len() - 1];
            let arr = v.as_array().ok_or_else(|| Eip712Error(format!("{ty} value must be an array")))?;
            if !len_spec.is_empty() {
                let n: usize = len_spec.parse().map_err(|_| Eip712Error(format!("bad array length in {ty:?}")))?;
                if arr.len() != n {
                    return err(format!("{ty} needs {n} elements, got {}", arr.len()));
                }
            }
            let mut cat = Vec::with_capacity(32 * arr.len());
            for el in arr {
                cat.extend_from_slice(&self.encode_field(inner, el, depth + 1)?);
            }
            return Ok(keccak256(&cat));
        }
        if self.types.contains_key(ty) {
            return self.hash_struct(ty, v, depth + 1);
        }
        match ty {
            "string" => {
                let s = v.as_str().ok_or_else(|| Eip712Error("string value must be a JSON string".into()))?;
                Ok(keccak256(s.as_bytes()))
            }
            "bytes" => Ok(keccak256(&hex_value(v)?)),
            "bool" => match v {
                Value::Bool(b) => {
                    let mut w = [0u8; 32];
                    w[31] = u8::from(*b);
                    Ok(w)
                }
                _ => err("bool value must be true or false"),
            },
            "address" => {
                let b = hex_value(v)?;
                if b.len() != 20 {
                    return err(format!("address must be 20 bytes, got {}", b.len()));
                }
                let mut w = [0u8; 32];
                w[12..].copy_from_slice(&b);
                Ok(w)
            }
            _ => {
                if let Some(n) = ty.strip_prefix("bytes") {
                    let n: usize = n.parse().map_err(|_| Eip712Error(format!("unknown type {ty:?}")))?;
                    if !(1..=32).contains(&n) {
                        return err(format!("unknown type {ty:?}"));
                    }
                    let b = hex_value(v)?;
                    if b.len() != n {
                        return err(format!("{ty} value must be {n} bytes, got {}", b.len()));
                    }
                    let mut w = [0u8; 32];
                    w[..n].copy_from_slice(&b);
                    return Ok(w);
                }
                let (signed, bits) = if let Some(b) = ty.strip_prefix("uint") {
                    (false, b)
                } else if let Some(b) = ty.strip_prefix("int") {
                    (true, b)
                } else {
                    return err(format!("unknown type {ty:?}"));
                };
                let bits: u32 = bits.parse().map_err(|_| Eip712Error(format!("unknown type {ty:?}")))?;
                if bits == 0 || bits > 256 || !bits.is_multiple_of(8) {
                    return err(format!("unknown type {ty:?}"));
                }
                encode_int(v, signed, bits)
            }
        }
    }
}

fn hex_value(v: &Value) -> core::result::Result<Vec<u8>, Eip712Error> {
    let s = v.as_str().ok_or_else(|| Eip712Error("expected a 0x-prefixed hex string".into()))?;
    if !s.starts_with("0x") && !s.starts_with("0X") {
        return err("expected a 0x-prefixed hex string");
    }
    decode_hex(s).map_err(Eip712Error)
}

/// 256-bit big-endian magnitude from a JSON integer or a decimal / `0x` hex string; returns
/// (negative, magnitude).
fn parse_int(v: &Value) -> core::result::Result<(bool, [u8; 32]), Eip712Error> {
    let mut m = [0u8; 32];
    match v {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                m[24..].copy_from_slice(&u.to_be_bytes());
                Ok((false, m))
            } else if let Some(i) = n.as_i64() {
                m[24..].copy_from_slice(&i.unsigned_abs().to_be_bytes());
                Ok((i < 0, m))
            } else {
                err("integer too large for a JSON number or not an integer: use a decimal string")
            }
        }
        Value::String(s) => {
            let (neg, body) = match s.strip_prefix('-') {
                Some(rest) => (true, rest),
                None => (false, s.as_str()),
            };
            if let Some(h) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
                if h.is_empty() || h.len() > 64 {
                    return err("hex integer must have 1 to 64 digits");
                }
                let padded = format!("{h:0>64}");
                let b = decode_hex(&padded).map_err(Eip712Error)?;
                m.copy_from_slice(&b);
            } else {
                if body.is_empty() || !body.bytes().all(|c| c.is_ascii_digit()) {
                    return err(format!("{s:?} is not an integer"));
                }
                for d in body.bytes() {
                    // m = m * 10 + d, with overflow detection.
                    let mut carry = u32::from(d - b'0');
                    for byte in m.iter_mut().rev() {
                        let x = u32::from(*byte) * 10 + carry;
                        *byte = x as u8;
                        carry = x >> 8;
                    }
                    if carry != 0 {
                        return err(format!("{s:?} does not fit in 256 bits"));
                    }
                }
            }
            Ok((neg && m != [0u8; 32], m))
        }
        _ => err("integer value must be a JSON number or a string"),
    }
}

fn pow2(bits: u32) -> [u8; 32] {
    // 2^bits for bits < 256.
    let mut p = [0u8; 32];
    let byte = 31 - (bits / 8) as usize;
    p[byte] = 1 << (bits % 8);
    p
}

fn encode_int(v: &Value, signed: bool, bits: u32) -> core::result::Result<[u8; 32], Eip712Error> {
    let (neg, m) = parse_int(v)?;
    if !signed {
        if neg {
            return err("negative value for an unsigned type");
        }
        if bits < 256 && m >= pow2(bits) {
            return err(format!("value does not fit in uint{bits}"));
        }
        return Ok(m);
    }
    // Signed: -2^(bits-1) <= v <= 2^(bits-1) - 1, encoded as 256-bit two's complement.
    let limit = pow2(bits - 1);
    if (!neg && m >= limit) || (neg && m > limit) {
        return err(format!("value does not fit in int{bits}"));
    }
    if !neg {
        return Ok(m);
    }
    let mut out = [0u8; 32];
    let mut carry = 1u16;
    for i in (0..32).rev() {
        let x = u16::from(!m[i]) + carry;
        out[i] = x as u8;
        carry = x >> 8;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Adapter
// ---------------------------------------------------------------------------------------------

/// Context string of Ethereum adapter authorizations.
pub fn context() -> Vec<u8> {
    adapter_context("ethereum")
}

/// The digest an Ethereum item asks qstate to authorize, and its kind tag.
pub fn item_digest(item: &WorkloadItem) -> core::result::Result<([u8; 32], &'static str), String> {
    match item.kind.as_str() {
        "eip712" => {
            let v = item.typed_data.as_ref().ok_or("type `eip712` needs `typed_data`")?;
            let td = TypedData::from_value(v).map_err(|e| e.to_string())?;
            Ok((td.digest().map_err(|e| e.to_string())?, "eip712-digest"))
        }
        "eip191" => {
            let bytes = match (&item.message, item.hex_bytes()?) {
                (Some(m), None) => m.as_bytes().to_vec(),
                (None, Some(b)) => b,
                _ => return Err("type `eip191` needs exactly one of `message` (text) or `hex` (bytes)".into()),
            };
            Ok((personal_message_hash(&bytes), "eip191-personal-digest"))
        }
        "raw-digest" => {
            let b = item.hex_bytes()?.ok_or("type `raw-digest` needs `hex` (32 bytes)")?;
            let d: [u8; 32] =
                b.as_slice().try_into().map_err(|_| format!("`hex` must be 32 bytes, got {}", b.len()))?;
            Ok((d, "raw-digest"))
        }
        other => Err(format!("unknown ethereum type {other:?}")),
    }
}

/// Evaluation adapter for `chain = "ethereum"` items (`eip712`, `eip191`, `raw-digest`).
#[derive(Default)]
pub struct EthereumAdapter {
    gate: PolicyGate,
    history: GateHistory,
}

impl EthereumAdapter {
    /// New adapter with an empty gate.
    pub fn new() -> Self {
        EthereumAdapter::default()
    }
}

impl fmt::Debug for EthereumAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EthereumAdapter").field("gate", &self.gate).finish_non_exhaustive()
    }
}

/// What a gate-only adapter asks the quorum to authorize: the payload bytes (a digest, or a whole
/// message), the kind tag for domain separation, and a 32-byte digest shown in reports.
pub(crate) struct GateRequest {
    pub payload: Vec<u8>,
    pub kind: &'static str,
    pub display_digest: [u8; 32],
}

/// Replay history of a gate-only adapter: (authorized message, authorizations, display digest).
pub(crate) type GateHistory = HashMap<String, (Vec<u8>, Vec<Authorization>, [u8; 32])>;

/// Shared "payload -> quorum -> gate" evaluation used by the gate-only adapters.
pub(crate) fn gate_evaluate(
    chain: &str,
    gate: &mut PolicyGate,
    history: &mut GateHistory,
    item: &WorkloadItem,
    signer: &mut SignerHandle<'_>,
    request: Option<GateRequest>,
    detail: impl FnOnce() -> Option<String>,
) -> Result<core::result::Result<Accepted, Rejected>> {
    let ctx = adapter_context(chain);
    if let Some(target) = &item.replay_of {
        let (msg, auths, digest) = history
            .get(target)
            .cloned()
            .ok_or_else(|| AdapterError::Invalid(format!("replay target {target:?} was not kept")))?;
        let verdict = signer.verify(|ks| gate.approve(ks, &msg, &ctx, &auths));
        return Ok(verdict.map(|_| Accepted { digest_hex: Some(to_hex(&digest)), detail: None }));
    }
    let req = request.ok_or_else(|| AdapterError::Invalid("no request".into()))?;
    let msg = adapter_message(chain, req.kind, &req.payload);
    let auths = signer.authorize(&msg, &ctx)?;
    let verdict = signer.verify(|ks| gate.approve(ks, &msg, &ctx, &auths));
    if signer.keep_for_replay() {
        history.insert(item.label(), (msg, auths, req.display_digest));
    }
    Ok(verdict.map(|_| Accepted { digest_hex: Some(to_hex(&req.display_digest)), detail: detail() }))
}

impl ChainAdapter for EthereumAdapter {
    fn chain(&self) -> &str {
        "ethereum"
    }

    fn integration_level(&self) -> IntegrationLevel {
        INTEGRATION_LEVEL
    }

    fn item_types(&self) -> Vec<&'static str> {
        vec!["eip712", "eip191", "raw-digest"]
    }

    fn validate(&self, item: &WorkloadItem) -> core::result::Result<(), String> {
        item.forbid(&[
            ("amount", item.amount.is_some()),
            ("bytes", item.bytes.is_some()),
            ("prevouts", item.prevouts.is_some()),
            ("input", item.input.is_some()),
            ("sighash_type", item.sighash_type.is_some()),
            ("wait_s", item.wait_s.is_some()),
        ])?;
        if item.replay_of.is_some() {
            return Ok(());
        }
        if item.kind != "eip712" && item.typed_data.is_some() {
            return Err("`typed_data` is only used by type `eip712`".into());
        }
        if item.kind != "eip191" && item.message.is_some() {
            return Err("`message` is only used by type `eip191`".into());
        }
        item_digest(item).map(|_| ())
    }

    fn evaluate(
        &mut self,
        item: &WorkloadItem,
        signer: &mut SignerHandle<'_>,
    ) -> Result<core::result::Result<Accepted, Rejected>> {
        let request = if item.replay_of.is_some() {
            None
        } else {
            let (digest, kind) = item_digest(item).map_err(AdapterError::Invalid)?;
            Some(GateRequest { payload: digest.to_vec(), kind, display_digest: digest })
        };
        gate_evaluate("ethereum", &mut self.gate, &mut self.history, item, signer, request, || {
            Some("digest released to the existing ECDSA signer (on-chain check unchanged)".into())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn h(b: &[u8]) -> String {
        to_hex(b)
    }

    /// The "Mail" example of EIP-712 (assets/eip-712/Example.js in ethereum/EIPs).
    pub(crate) fn mail() -> Value {
        json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"}
                ],
                "Person": [{"name": "name", "type": "string"}, {"name": "wallet", "type": "address"}],
                "Mail": [
                    {"name": "from", "type": "Person"},
                    {"name": "to", "type": "Person"},
                    {"name": "contents", "type": "string"}
                ]
            },
            "primaryType": "Mail",
            "domain": {
                "name": "Ether Mail",
                "version": "1",
                "chainId": 1,
                "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"
            },
            "message": {
                "from": {"name": "Cow", "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
                "to": {"name": "Bob", "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},
                "contents": "Hello, Bob!"
            }
        })
    }

    #[test]
    fn eip712_mail_example_matches_reference_values() {
        let td = TypedData::from_value(&mail()).unwrap();
        assert_eq!(
            td.encode_type("Mail").unwrap(),
            "Mail(Person from,Person to,string contents)Person(string name,address wallet)"
        );
        assert_eq!(
            h(&keccak256(td.encode_type("Mail").unwrap().as_bytes())),
            "a0cedeb2dc280ba39b857546d74f5549c3a1d7bdc2dd96bf881f76108e23dac2"
        );
        assert_eq!(
            h(&td.encode_data("Mail", &td.message).unwrap()),
            "a0cedeb2dc280ba39b857546d74f5549c3a1d7bdc2dd96bf881f76108e23dac2fc71e5fa27ff56c350aa531bc129ebdf613b772b6604664f5d8dbe21b85eb0c8cd54f074a4af31b4411ff6a60c9719dbd559c221c8ac3492d9d872b041d703d1b5aadf3154a261abdd9086fc627b61efca26ae5702701d05cd2305f7c52a2fc8"
        );
        assert_eq!(h(&td.message_hash().unwrap()), "c52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e");
        assert_eq!(
            h(&td.domain_separator().unwrap()),
            "f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f"
        );
        assert_eq!(h(&td.digest().unwrap()), "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
    }

    #[test]
    fn domain_type_is_inferred_when_omitted() {
        let mut v = mail();
        v["types"].as_object_mut().unwrap().remove("EIP712Domain");
        let td = TypedData::from_value(&v).unwrap();
        assert_eq!(h(&td.digest().unwrap()), "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
    }

    #[test]
    fn eip191_and_keccak_match_published_values() {
        // ethers v6.17.0 documentation (docs.ethers.org/v6/api/hashing): id("hello world"),
        // hashMessage("Hello World") and hashMessage(new Uint8Array([0x42, 0x43])).
        assert_eq!(h(&keccak256(b"hello world")), "47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad");
        assert_eq!(
            h(&personal_message_hash(b"Hello World")),
            "a1de988600a42c4b4ab089b619297c17d53cffae5d5120d82d8a92d0bb3b78f2"
        );
        assert_eq!(
            h(&personal_message_hash(&[0x42, 0x43])),
            "0d3abc18ec299cf9b42ba439ac6f7e3e6ec9f5c048943704e30fc2d9c7981438"
        );
        // Keccak-256 of the empty string (differs from FIPS 202 SHA3-256's a7ffc6f8...).
        assert_eq!(h(&keccak256(b"")), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
        let v = intended_validator_hash(&[0x11; 20], b"x");
        let mut pre = vec![0x19, 0x00];
        pre.extend_from_slice(&[0x11; 20]);
        pre.push(b'x');
        assert_eq!(v, keccak256(&pre));
    }

    #[test]
    fn integers_are_range_checked_and_sign_extended() {
        let enc = |ty: &str, v: Value| {
            let types = BTreeMap::new();
            Encoder { types: &types }.encode_field(ty, &v, 0)
        };
        let mut minus_one = [0xffu8; 32];
        assert_eq!(enc("int8", json!(-1)).unwrap(), minus_one);
        assert_eq!(enc("int256", json!("-1")).unwrap(), minus_one);
        minus_one = [0u8; 32];
        minus_one[31] = 0x7f;
        assert_eq!(enc("int8", json!(127)).unwrap(), minus_one);
        assert!(enc("int8", json!(128)).is_err());
        assert!(enc("int8", json!(-129)).is_err());
        let mut min8 = [0xffu8; 32];
        min8[31] = 0x80;
        assert_eq!(enc("int8", json!(-128)).unwrap(), min8);
        assert!(enc("uint8", json!(256)).is_err());
        assert!(enc("uint8", json!(-1)).is_err());
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(enc("uint256", json!(max)).unwrap(), [0xff; 32]);
        assert!(
            enc("uint256", json!("115792089237316195423570985008687907853269984665640564039457584007913129639936"))
                .is_err()
        );
        assert_eq!(enc("uint256", json!("0xff")).unwrap()[31], 0xff);
        assert!(enc("uint7", json!(1)).is_err());
        assert!(enc("uint", json!(1)).is_err(), "no `uint` alias in EIP-712");
        let mut b2 = [0u8; 32];
        b2[0] = 0xab;
        b2[1] = 0xcd;
        assert_eq!(enc("bytes2", json!("0xabcd")).unwrap(), b2);
        assert!(enc("bytes2", json!("0xab")).is_err());
        assert!(enc("bool", json!(1)).is_err());
        assert_eq!(enc("bool", json!(true)).unwrap()[31], 1);
        assert!(enc("address", json!("0x1234")).is_err());
    }

    #[test]
    fn arrays_hash_concatenated_element_encodings() {
        let v = json!({
            "types": {
                "EIP712Domain": [{"name": "name", "type": "string"}],
                "Batch": [{"name": "amounts", "type": "uint256[]"}, {"name": "pair", "type": "address[2]"}]
            },
            "primaryType": "Batch",
            "domain": {"name": "t"},
            "message": {"amounts": [1, 2], "pair": ["0x0000000000000000000000000000000000000001", "0x0000000000000000000000000000000000000002"]}
        });
        let td = TypedData::from_value(&v).unwrap();
        let enc = td.encode_data("Batch", &td.message).unwrap();
        let mut one = [0u8; 32];
        one[31] = 1;
        let mut two = [0u8; 32];
        two[31] = 2;
        let cat = [one, two].concat();
        assert_eq!(&enc[32..64], &keccak256(&cat));
        assert_eq!(&enc[64..96], &keccak256(&cat));
        // Wrong fixed length, unknown member, missing member.
        let mut bad = v.clone();
        bad["message"]["pair"] = json!(["0x0000000000000000000000000000000000000001"]);
        assert!(TypedData::from_value(&bad).unwrap().digest().is_err());
        let mut bad = v.clone();
        bad["message"]["extra"] = json!(1);
        assert!(TypedData::from_value(&bad).unwrap().digest().is_err());
        let mut bad = v;
        bad["message"].as_object_mut().unwrap().remove("amounts");
        assert!(TypedData::from_value(&bad).unwrap().digest().is_err());
    }

    #[test]
    fn recursive_types_encode_once() {
        let v = json!({
            "types": {
                "EIP712Domain": [{"name": "name", "type": "string"}],
                "Node": [{"name": "value", "type": "uint256"}, {"name": "children", "type": "Node[]"}]
            },
            "primaryType": "Node",
            "domain": {"name": "t"},
            "message": {"value": 1, "children": [{"value": 2, "children": []}]}
        });
        let td = TypedData::from_value(&v).unwrap();
        assert_eq!(td.encode_type("Node").unwrap(), "Node(uint256 value,Node[] children)");
        assert!(td.digest().is_ok());
    }

    #[test]
    fn item_digests() {
        let mut item = WorkloadItem::new("ethereum", "eip712");
        item.typed_data = Some(mail());
        assert_eq!(
            h(&item_digest(&item).unwrap().0),
            "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2"
        );
        let mut item = WorkloadItem::new("ethereum", "eip191");
        item.message = Some("Hello World".into());
        assert_eq!(
            h(&item_digest(&item).unwrap().0),
            "a1de988600a42c4b4ab089b619297c17d53cffae5d5120d82d8a92d0bb3b78f2"
        );
        item.hex = Some("0x4243".into());
        assert!(item_digest(&item).is_err(), "message and hex together");
        let mut item = WorkloadItem::new("ethereum", "raw-digest");
        item.hex = Some("00".repeat(31));
        assert!(item_digest(&item).is_err());
    }
}
