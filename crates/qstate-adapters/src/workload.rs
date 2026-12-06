//! Synthetic transaction workloads: JSON Lines, one transaction per line, schema in
//! `workloads/schema.json` (also [`SCHEMA_JSON`]).
//!
//! Each non-blank line not starting with `#` is one JSON object:
//!
//! ```text
//! {"id":"pay-001","chain":"qstate","type":"transfer","amount":250,"expect":"authorized"}
//! {"id":"btc-1","chain":"bitcoin","type":"p2wpkh","amount":150000}
//! {"id":"mail","chain":"ethereum","type":"eip712","typed_data":{...}}
//! {"id":"wd-9","chain":"custody","type":"withdrawal","asset":"BTC","amount":2500000,"to":"cold-storage-1","wait_s":3600}
//! ```
//!
//! `chain` defaults to `qstate` (the library's native ledger) and `type` is required, so the lines
//! `qstate-node` accepts on `POST /api/v1/workload/upload` (`{"type":"transfer","amount":5}`,
//! `{"type":"data","bytes":256}`, `{"type":"data","hex":"00ff"}`) are valid here too.
//!
//! Field reference (every field optional unless the chain/type needs it; unknown fields are errors):
//!
//! | field | meaning |
//! |---|---|
//! | `id` | label used in reports and by `replay_of`; default `line-<n>`; `[A-Za-z0-9._:-]{1,64}`, unique |
//! | `chain` | `qstate`, `bitcoin`, `ethereum`, `solana`, `custody`, or a registered custom chain |
//! | `type` | chain-specific kind (see the adapters and `docs/ADAPTERS.md`) |
//! | `amount` | units: ledger units, satoshis, lamports, or custody base units |
//! | `bytes` / `hex` | synthetic payload size, or exact raw bytes (hex, optional `0x`) |
//! | `to`, `asset` | recipient label / asset code (custody) |
//! | `signers` | how many members authorize (default: the threshold, or the custody tier's quorum) |
//! | `tamper` | members sign a different message than the one presented (must be rejected) |
//! | `replay_of` | resubmit the signed artifact of an earlier item with this id (must be rejected) |
//! | `wait_s` | custody: seconds between approval and the execution attempt (time locks) |
//! | `typed_data` | ethereum `eip712`: standard `{types, primaryType, domain, message}` object |
//! | `message` | ethereum `eip191`: UTF-8 text for `personal_sign` |
//! | `input`, `prevouts`, `sighash_type` | bitcoin `psbt-like`: input index, every spent output, sighash type |
//! | `expect` | `authorized` or `rejected`; the evaluation reports mismatches |
//! | `expect_digest` | hex digest the adapter must compute for an authorized item (conformance check) |
//! | `note` | free text, ignored |
//!
//! Everything in a workload is public, synthetic data. Never put real keys or customer data in one.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;

use ::bitcoin::hashes::{Hash, sha256};
use serde::{Deserialize, Serialize};

use crate::{AdapterError, Registry, Result};

/// `workloads/schema.json` (JSON Schema draft 2020-12), embedded at build time.
pub const SCHEMA_JSON: &str = include_str!("../../../workloads/schema.json");

/// Most items one workload may contain.
pub const MAX_ITEMS: usize = 100_000;
/// Largest workload file accepted, in bytes.
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Largest single line accepted, in bytes.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;
/// At most this many problems are reported per workload (the rest are counted).
pub const MAX_REPORTED_ERRORS: usize = 100;

/// Expected or observed outcome of one item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// Approved by the policy (gate released / ledger applied / withdrawal executed).
    Authorized,
    /// Refused by the policy.
    Rejected,
}

impl Outcome {
    /// `authorized` or `rejected`.
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Authorized => "authorized",
            Outcome::Rejected => "rejected",
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One spent output of a `psbt-like` Bitcoin item (the `witness_utxo` of a PSBT input).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prevout {
    /// Value in satoshis.
    pub value: u64,
    /// `scriptPubKey`, hex.
    pub script_pubkey: String,
}

/// One workload line. See the module documentation for the field reference.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadItem {
    /// Label (default `line-<n>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Chain / workflow name (default `qstate`).
    #[serde(default = "default_chain")]
    pub chain: String,
    /// Chain-specific kind.
    #[serde(rename = "type")]
    pub kind: String,
    /// Amount in the chain's base unit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<u64>,
    /// Synthetic payload size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// Exact raw bytes, hex (optional `0x` prefix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    /// Recipient / destination label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// Asset code (custody).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
    /// Number of authorizing members.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signers: Option<u8>,
    /// Custody: seconds between approval and execution attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_s: Option<u64>,
    /// Resubmit the signed artifact of an earlier item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_of: Option<String>,
    /// Members sign a different message than the one presented.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tamper: Option<bool>,
    /// EIP-712 typed data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typed_data: Option<serde_json::Value>,
    /// EIP-191 personal message text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Bitcoin `psbt-like`: input index being signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<u32>,
    /// Bitcoin `psbt-like`: every spent output, in input order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prevouts: Option<Vec<Prevout>>,
    /// Bitcoin sighash type (`all`, `none`, `single`, `...|anyonecanpay`, `default` for taproot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sighash_type: Option<String>,
    /// Expected outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<Outcome>,
    /// Expected digest of an authorized item (hex): turns a workload line into a conformance check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_digest: Option<String>,
    /// Free text, ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// 1-based line number in the source file (0 for items built in code).
    #[serde(skip)]
    pub line: usize,
}

fn default_chain() -> String {
    "qstate".to_string()
}

impl WorkloadItem {
    /// An item of `chain` / `kind` with every other field unset (for items built in code).
    pub fn new(chain: &str, kind: &str) -> Self {
        WorkloadItem {
            id: None,
            chain: chain.to_string(),
            kind: kind.to_string(),
            amount: None,
            bytes: None,
            hex: None,
            to: None,
            asset: None,
            signers: None,
            wait_s: None,
            replay_of: None,
            tamper: None,
            typed_data: None,
            message: None,
            input: None,
            prevouts: None,
            sighash_type: None,
            expect: None,
            expect_digest: None,
            note: None,
            line: 0,
        }
    }

    /// The item's label: `id`, or `line-<n>`.
    pub fn label(&self) -> String {
        match &self.id {
            Some(id) => id.clone(),
            None => format!("line-{}", self.line),
        }
    }

    /// `tamper`, defaulting to false.
    pub fn tampered(&self) -> bool {
        self.tamper.unwrap_or(false)
    }

    /// Decoded `hex` field (`None` if absent).
    pub fn hex_bytes(&self) -> core::result::Result<Option<Vec<u8>>, String> {
        self.hex.as_deref().map(decode_hex).transpose()
    }

    /// Fields that must be present, as a validation helper for adapters.
    pub fn require(&self, present: &[(&str, bool)]) -> core::result::Result<(), String> {
        let missing: Vec<&str> = present.iter().filter(|(_, p)| !p).map(|(n, _)| *n).collect();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "chain `{}` type `{}` needs field(s) {}",
                self.chain,
                self.kind,
                missing.iter().map(|m| format!("`{m}`")).collect::<Vec<_>>().join(", ")
            ))
        }
    }

    /// Fields that must be absent for this chain/type.
    pub fn forbid(&self, present: &[(&str, bool)]) -> core::result::Result<(), String> {
        let extra: Vec<&str> = present.iter().filter(|(_, p)| *p).map(|(n, _)| *n).collect();
        if extra.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "chain `{}` type `{}` does not use field(s) {}",
                self.chain,
                self.kind,
                extra.iter().map(|m| format!("`{m}`")).collect::<Vec<_>>().join(", ")
            ))
        }
    }
}

/// Decode hex with an optional `0x` prefix (upper or lower case).
pub fn decode_hex(s: &str) -> core::result::Result<Vec<u8>, String> {
    let body = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if !body.len().is_multiple_of(2) {
        return Err(format!("hex string has odd length {}", body.len()));
    }
    qstate::hash::from_hex(&body.to_ascii_lowercase()).ok_or_else(|| "not a hex string".to_string())
}

/// Valid chain names: `[a-z][a-z0-9-]*`, at most 32 characters.
pub fn is_valid_chain_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn is_valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

/// One problem found in a workload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadError {
    /// 1-based line number (0 = the file as a whole).
    pub line: usize,
    /// Item id, if known.
    pub id: Option<String>,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for WorkloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "workload: {}", self.message)
        } else if let Some(id) = &self.id {
            write!(f, "line {} (id {id}): {}", self.line, self.message)
        } else {
            write!(f, "line {}: {}", self.line, self.message)
        }
    }
}

/// Multi-line description of a list of workload errors.
pub fn format_errors(errors: &[WorkloadError]) -> String {
    let mut s = format!("workload invalid ({} problem{}):", errors.len(), if errors.len() == 1 { "" } else { "s" });
    for e in errors {
        s.push_str("\n  ");
        s.push_str(&e.to_string());
    }
    s
}

/// A parsed workload.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Workload {
    /// Where it came from (file path or caller label).
    pub source: String,
    /// SHA-256 of the exact source bytes, hex (lets a report pin the workload it ran).
    pub sha256: String,
    /// Items in file order.
    pub items: Vec<WorkloadItem>,
}

struct Collector {
    errors: Vec<WorkloadError>,
    dropped: usize,
}

impl Collector {
    fn push(&mut self, line: usize, id: Option<&str>, message: String) {
        if self.errors.len() < MAX_REPORTED_ERRORS {
            self.errors.push(WorkloadError { line, id: id.map(str::to_string), message });
        } else {
            self.dropped += 1;
        }
    }

    fn finish(mut self) -> Result<()> {
        if self.dropped > 0 {
            self.errors.push(WorkloadError {
                line: 0,
                id: None,
                message: format!("{} more problem(s) not shown", self.dropped),
            });
        }
        if self.errors.is_empty() { Ok(()) } else { Err(AdapterError::Workload(self.errors)) }
    }
}

/// Parse JSON Lines text (syntax and chain-independent checks; see [`Workload::validate`] for the
/// per-chain rules). Every problem is reported with its line number, not just the first.
pub fn parse_workload(text: &str, source: &str) -> Result<Workload> {
    let mut c = Collector { errors: Vec::new(), dropped: 0 };
    let mut items = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if raw.len() > MAX_LINE_BYTES {
            c.push(line, None, format!("line is {} bytes; the limit is {MAX_LINE_BYTES}", raw.len()));
            continue;
        }
        if items.len() >= MAX_ITEMS {
            c.push(line, None, format!("more than {MAX_ITEMS} items"));
            break;
        }
        match serde_json::from_str::<WorkloadItem>(l) {
            Ok(mut item) => {
                item.line = line;
                items.push(item);
            }
            Err(e) => c.push(line, None, format!("not a valid workload item: {e}")),
        }
    }
    if items.is_empty() && c.errors.is_empty() {
        c.push(0, None, "no items (every line is blank or a # comment)".into());
    }

    // Chain-independent rules.
    let mut seen: HashMap<String, (usize, String)> = HashMap::new();
    for item in &items {
        let id = item.id.as_deref();
        if let Some(i) = id
            && !is_valid_id(i)
        {
            c.push(item.line, id, "`id` must be 1-64 characters of [A-Za-z0-9._:-]".into());
        }
        if !is_valid_chain_name(&item.chain) {
            c.push(
                item.line,
                id,
                format!("`chain` {:?} must match [a-z][a-z0-9-]* (at most 32 characters)", item.chain),
            );
        }
        if item.kind.is_empty() {
            c.push(item.line, id, "`type` must not be empty".into());
        }
        if let Err(e) = item.hex_bytes() {
            c.push(item.line, id, format!("field `hex`: {e}"));
        }
        if let Some(d) = &item.expect_digest
            && let Err(e) = decode_hex(d)
        {
            c.push(item.line, id, format!("field `expect_digest`: {e}"));
        }
        if item.signers == Some(0) {
            c.push(item.line, id, "`signers` must be at least 1".into());
        }
        if let Some(r) = &item.replay_of {
            match seen.get(r) {
                None => c.push(item.line, id, format!("`replay_of` {r:?} does not name an earlier item")),
                Some((_, chain)) if *chain != item.chain => c.push(
                    item.line,
                    id,
                    format!("`replay_of` {r:?} names an item of chain `{chain}`, not `{}`", item.chain),
                ),
                _ => {}
            }
        }
        let label = item.label();
        if let Some((first, _)) = seen.get(&label) {
            c.push(item.line, id, format!("duplicate id {label:?} (first used on line {first})"));
        } else {
            seen.insert(label, (item.line, item.chain.clone()));
        }
    }
    c.finish()?;
    Ok(Workload { source: source.to_string(), sha256: sha256_hex(text.as_bytes()), items })
}

/// Read and parse a workload file (see [`parse_workload`]).
pub fn load_workload(path: impl AsRef<Path>) -> Result<Workload> {
    let path = path.as_ref();
    let io = |e: std::io::Error| AdapterError::Io { path: path.display().to_string(), message: e.to_string() };
    let len = std::fs::metadata(path).map_err(io)?.len();
    if len > MAX_FILE_BYTES {
        return Err(AdapterError::Invalid(format!(
            "workload {} is {len} bytes; the limit is {MAX_FILE_BYTES}",
            path.display()
        )));
    }
    let text = std::fs::read_to_string(path).map_err(io)?;
    parse_workload(&text, &path.display().to_string())
}

impl Workload {
    /// Per-chain validation through each item's adapter in `registry` (unknown chains are errors).
    pub fn validate(&self, registry: &Registry) -> Result<()> {
        let mut c = Collector { errors: Vec::new(), dropped: 0 };
        for item in &self.items {
            let id = item.id.as_deref();
            match registry.get(&item.chain) {
                None => c.push(
                    item.line,
                    id,
                    format!("unknown chain `{}` (registered: {})", item.chain, registry.chains().join(", ")),
                ),
                Some(adapter) => {
                    let types = adapter.item_types();
                    if !types.contains(&item.kind.as_str()) {
                        c.push(
                            item.line,
                            id,
                            format!("chain `{}` has no type `{}` (types: {})", item.chain, item.kind, types.join(", ")),
                        );
                    } else if let Err(e) = adapter.validate(item) {
                        c.push(item.line, id, e);
                    }
                }
            }
        }
        c.finish()
    }

    /// Number of items.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// True if there are no items.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// SHA-256 of `bytes`, hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    qstate::hash::to_hex(&sha256::Hash::hash(bytes).to_byte_array())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn errors(r: Result<Workload>) -> Vec<WorkloadError> {
        match r {
            Err(AdapterError::Workload(e)) => e,
            other => panic!("expected workload errors, got {other:?}"),
        }
    }

    #[test]
    fn qstate_node_upload_lines_are_valid() {
        let w = parse_workload(
            "{\"type\":\"transfer\",\"amount\":5}\n{\"type\":\"data\",\"bytes\":256}\n\n# c\n{\"type\":\"data\",\"hex\":\"00ff\"}\n",
            "t",
        )
        .unwrap();
        assert_eq!(w.len(), 3);
        assert!(w.items.iter().all(|i| i.chain == "qstate"));
        assert_eq!(w.items[2].line, 5);
        assert_eq!(w.items[2].label(), "line-5");
        assert_eq!(w.items[2].hex_bytes().unwrap(), Some(vec![0, 0xff]));
    }

    #[test]
    fn every_problem_is_reported_with_its_line() {
        let text = "{\"type\":\"transfer\",\"amount\":1,\"colour\":\"red\"}\n\
                    not json\n\
                    {\"id\":\"a\",\"type\":\"data\",\"hex\":\"abc\"}\n\
                    {\"id\":\"a\",\"type\":\"data\",\"bytes\":1}\n\
                    {\"id\":\"b\",\"type\":\"transfer\",\"amount\":1,\"replay_of\":\"zzz\"}\n\
                    {\"id\":\"c d\",\"chain\":\"Bad\",\"type\":\"x\",\"signers\":0}\n";
        let e = errors(parse_workload(text, "t"));
        let lines: Vec<usize> = e.iter().map(|e| e.line).collect();
        assert_eq!(lines, vec![1, 2, 3, 4, 5, 6, 6, 6]);
        assert!(e[0].message.contains("unknown field `colour`"), "{}", e[0]);
        assert!(e[2].message.contains("odd length"));
        assert!(e[3].message.contains("duplicate id \"a\" (first used on line 3)"));
        assert!(e[4].message.contains("replay_of"));
        let text = format_errors(&e);
        assert!(text.starts_with("workload invalid (8 problems):"), "{text}");
    }

    #[test]
    fn empty_workload_is_an_error() {
        let e = errors(parse_workload("\n# only comments\n", "t"));
        assert_eq!(e[0].line, 0);
    }

    #[test]
    fn hex_accepts_prefix_and_case() {
        assert_eq!(decode_hex("0xABcd").unwrap(), vec![0xab, 0xcd]);
        assert!(decode_hex("0xzz").is_err());
        assert!(decode_hex("abc").is_err());
    }

    #[test]
    fn chain_names() {
        for ok in ["qstate", "acme-ledger", "a1"] {
            assert!(is_valid_chain_name(ok));
        }
        for bad in ["", "Acme", "1abc", "a_b", &"a".repeat(33)] {
            assert!(!is_valid_chain_name(bad), "{bad}");
        }
    }

    #[test]
    fn items_round_trip_through_json() {
        let w = parse_workload("{\"id\":\"x\",\"chain\":\"custody\",\"type\":\"withdrawal\",\"amount\":3,\"asset\":\"BTC\",\"to\":\"cold\",\"expect\":\"rejected\"}", "t").unwrap();
        let back: WorkloadItem = serde_json::from_str(&serde_json::to_string(&w.items[0]).unwrap()).unwrap();
        assert_eq!(back.expect, Some(Outcome::Rejected));
        assert_eq!(back.kind, "withdrawal");
    }
}
