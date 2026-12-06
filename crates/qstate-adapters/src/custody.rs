//! Institutional custody workflow, entirely at application level.
//!
//! **Integration level: application-level.** Nothing here touches a chain: it is the approval and
//! record-keeping layer a custodian runs *before* a withdrawal is handed to a chain adapter (for
//! example the Bitcoin [`crate::bitcoin::CoSigner`]). What is achieved:
//!
//! * **Policy** ([`CustodyPolicy`]): amount tiers, each with its own number of approvals (a
//!   different `t` per tier), required approver roles and a time lock; a destination allowlist; an
//!   optional request lifetime and a rolling 24-hour limit. The policy has a fingerprint that every
//!   request commits to.
//! * **Approval quorum with roles**: each approver is one member of a qstate [`KeySet`]
//!   (`t`-of-`n` independent ML-DSA / SLH-DSA keys) with a [`Role`]. An approval is a qstate policy
//!   authorization over the request id (bound to the key set fingerprint and epoch), verified with
//!   `KeySet::verify_authorization` under the context [`APPROVAL_CTX`].
//! * **Withdrawal lifecycle** ([`Vault`]): `request` -> `approve` (per approver) -> quorum ->
//!   time lock -> `execute`, or refusal / cancellation / expiry. Replay protection: strictly
//!   sequential per-vault nonces, request ids bound to vault, policy and key set, and executed or
//!   known ids are refused when resubmitted ([`Vault::submit_signed`]).
//! * **Audit log** ([`AuditLog`]): append-only, hash-chained (each entry commits to the previous
//!   entry's hash), every entry signed with a qstate key ([`AUDIT_CTX`]). [`AuditLog::verify`]
//!   detects modified, reordered, inserted or deleted entries; truncation of the newest entries is
//!   only detectable against an externally anchored head ([`AuditLog::head`]).
//! * **Key ceremony and node recovery** ([`key_ceremony`], [`recover_node`]): `n` node keys, the key
//!   set, and a `t`-of-`n` proactive Shamir custody sharing of every node seed
//!   (`qstate::Committee`), with a public transcript.
//!
//! What is **not** achieved: on-chain enforcement (the chain still sees only its own classical
//! signature), authenticated transport between approvers, secure hardware, and protection against
//! the operator of the process holding every key in this in-process model. `qstate::Committee` holds
//! all `n` shares of a sharing in one process: a stand-in for `n` custodians (see
//! `crates/qstate-node` for the networked version). Refresh is not verifiable (no post-quantum VSS:
//! gap G2), so dealers are assumed honest.
//!
//! # Node recovery runbook (what [`recover_node`] implements, step by step)
//!
//! 1. A node is lost (crash, hardware loss). Its approvals stop; the vault keeps working while at
//!    least the tier quorum of other approvers remains.
//! 2. Pick `t` helper custodians. Each checks its current share against the published commitment
//!    (`Committee::verify_integrity` in this in-process model).
//! 3. The replacement machine reconstructs the lost seed from the `t` current-epoch shares only,
//!    derives the node key at its key epoch, and checks that its fingerprint equals the key set
//!    member. A mismatch aborts; the seed is zeroized either way after use.
//! 4. The audit log records `node-recovered` with public data only (member, fingerprint, custody
//!    epoch).
//! 5. Custody of the recovered seed is re-dealt (new sharing, next custody epoch) so the shares used
//!    for recovery stop being sufficient; if compromise rather than loss is suspected, rotate the
//!    key set instead (every member evolves with fresh entropy; [`Vault::apply_transition`]).
//!
//! Recovery authorization (who may ask the helpers for their shares) is a single point of trust in
//! this model, exactly as in `examples/distributed_demo.rs` (DESIGN.md, "Demo trust model").

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use qstate::hash::{ds_message, sha3_256_ds, to_hex};
use qstate::policy::{Authorization, KeySet, KeySetTransition};
use qstate::ratchet::NodeKeyState;
use qstate::{HybridPublicKey, HybridSecretKey, HybridSignature, MasterSeed, Params, SignatureSuite};
use rand_core::TryCryptoRng;
use serde::{Deserialize, Serialize};

use crate::eval::SignerHandle;
use crate::{Accepted, AdapterError, Capability, ChainAdapter, IntegrationLevel, Rejected};

/// Integration level of everything this module implements.
pub const INTEGRATION_LEVEL: IntegrationLevel = IntegrationLevel::ApplicationLevel;

/// What exists and what would need a consensus change.
pub const CAPABILITIES: &[Capability] = &[
    Capability {
        name: "tiered-role-quorum-policy",
        level: IntegrationLevel::ApplicationLevel,
        implemented: true,
        description: "amount tiers with per-tier approvals, required roles and time locks; allowlist; request lifetime; rolling 24 h limit",
    },
    Capability {
        name: "withdrawal-lifecycle",
        level: IntegrationLevel::ApplicationLevel,
        implemented: true,
        description: "request, approve, quorum, time lock, execute / refuse / cancel / expire, with nonce and id replay protection",
    },
    Capability {
        name: "signed-hash-chained-audit-log",
        level: IntegrationLevel::ApplicationLevel,
        implemented: true,
        description: "append-only log, each entry hash-chained and signed with a qstate key; verification finds edits, reorders, insertions, deletions",
    },
    Capability {
        name: "key-ceremony-and-recovery",
        level: IntegrationLevel::ApplicationLevel,
        implemented: true,
        description: "n node keys + key set + t-of-n proactive Shamir custody of each seed; recovery checked against the key set",
    },
    Capability {
        name: "onchain-policy-enforcement",
        level: IntegrationLevel::RequiresConsensusChange,
        implemented: false,
        description: "a chain enforcing this policy with post-quantum signatures itself; today the chain only checks its own classical signature",
    },
];

/// FIPS context string of withdrawal approvals.
pub const APPROVAL_CTX: &[u8] = b"qstate/adapters/v1/custody-approval";
/// FIPS context string of audit log signatures.
pub const AUDIT_CTX: &[u8] = b"qstate/adapters/v1/custody-audit";
/// Rolling window of the daily limit, in seconds.
pub const DAY_S: u64 = 86_400;

/// Approver role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// Initiates and co-approves routine operations.
    Operator,
    /// Risk management.
    Risk,
    /// Compliance.
    Compliance,
    /// Executive sign-off.
    Executive,
}

impl Role {
    /// Kebab-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Operator => "operator",
            Role::Risk => "risk",
            Role::Compliance => "compliance",
            Role::Executive => "executive",
        }
    }

    /// Role of member `i` in the default rotation operator, risk, compliance, executive, ...
    pub fn cycle(i: u8) -> Role {
        [Role::Operator, Role::Risk, Role::Compliance, Role::Executive][usize::from(i) % 4]
    }
}

/// One approver: a key set member with a role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approver {
    /// Member index in the key set.
    pub member: u8,
    /// Display name (public).
    pub name: String,
    /// Role.
    pub role: Role,
}

/// Default approvers for an `n`-member key set: member `i` gets [`Role::cycle`]`(i)`.
pub fn default_approvers(n: u8) -> Vec<Approver> {
    (0..n)
        .map(|i| Approver { member: i, name: format!("{}-{}", Role::cycle(i).as_str(), i), role: Role::cycle(i) })
        .collect()
}

/// One amount tier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tier {
    /// Name (public).
    pub name: String,
    /// Largest amount (inclusive) this tier covers.
    pub max_amount: u64,
    /// Distinct valid approvals required (this tier's `t`).
    pub approvals: u8,
    /// Roles that must be among the approvers.
    #[serde(default)]
    pub required_roles: Vec<Role>,
    /// Seconds between quorum and earliest execution.
    #[serde(default)]
    pub time_lock_s: u64,
}

/// Custody policy. Load your own from JSON with [`CustodyPolicy::from_json_file`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyPolicy {
    /// Tiers in ascending `max_amount`; an amount above the last tier is refused.
    pub tiers: Vec<Tier>,
    /// Allowed destinations (exact match).
    pub allowlist: Vec<String>,
    /// Seconds a request stays valid after creation (0 = no expiry).
    #[serde(default)]
    pub request_ttl_s: u64,
    /// Largest total executed within any rolling 24 hours (`None` = no limit).
    #[serde(default)]
    pub daily_limit: Option<u64>,
}

impl CustodyPolicy {
    /// The example policy used when an evaluation supplies none (all numbers are illustrative):
    ///
    /// | tier | amount | approvals | roles | time lock |
    /// |---|---|---|---|---|
    /// | `small` | <= 10,000 | `t` | - | 0 |
    /// | `medium` | <= 1,000,000 | `min(t + 1, n)` | risk (if `n >= 2`) | 1 h |
    /// | `large` | <= 100,000,000 | `n` | risk, compliance (if `n >= 3`) | 24 h |
    ///
    /// Allowlist `cold-storage-1`, `exchange-settlement-1`, `treasury-ops-2`; requests expire after
    /// 7 days; rolling 24-hour limit 150,000,000.
    pub fn example(n: u8, t: u8) -> Self {
        let mut medium_roles = Vec::new();
        let mut large_roles = Vec::new();
        if n >= 2 {
            medium_roles.push(Role::Risk);
            large_roles.push(Role::Risk);
        }
        if n >= 3 {
            large_roles.push(Role::Compliance);
        }
        CustodyPolicy {
            tiers: vec![
                Tier { name: "small".into(), max_amount: 10_000, approvals: t, required_roles: vec![], time_lock_s: 0 },
                Tier {
                    name: "medium".into(),
                    max_amount: 1_000_000,
                    approvals: t.saturating_add(1).min(n),
                    required_roles: medium_roles,
                    time_lock_s: 3_600,
                },
                Tier {
                    name: "large".into(),
                    max_amount: 100_000_000,
                    approvals: n,
                    required_roles: large_roles,
                    time_lock_s: DAY_S,
                },
            ],
            allowlist: vec!["cold-storage-1".into(), "exchange-settlement-1".into(), "treasury-ops-2".into()],
            request_ttl_s: 7 * DAY_S,
            daily_limit: Some(150_000_000),
        }
    }

    /// Read a policy from a JSON file.
    pub fn from_json_file(path: impl AsRef<Path>) -> crate::Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)
            .map_err(|e| AdapterError::Io { path: path.display().to_string(), message: e.to_string() })?;
        serde_json::from_str(&text)
            .map_err(|e| AdapterError::Invalid(format!("custody policy {}: {e}", path.display())))
    }

    /// Check the policy against a key set of `n` members and its approvers: tiers ascending,
    /// approvals in `1..=n`, every required role held by enough distinct approvers.
    pub fn validate(&self, n: u8, approvers: &[Approver]) -> Result<(), CustodyError> {
        let bad = |m: String| Err(CustodyError::Policy(m));
        if self.tiers.is_empty() {
            return bad("policy has no tiers".into());
        }
        for w in self.tiers.windows(2) {
            if w[0].max_amount >= w[1].max_amount {
                return bad(format!("tiers must have ascending max_amount ({} then {})", w[0].name, w[1].name));
            }
        }
        for tier in &self.tiers {
            if tier.approvals == 0 || tier.approvals > n {
                return bad(format!(
                    "tier {} needs {} approvals but the key set has {n} members",
                    tier.name, tier.approvals
                ));
            }
            let mut roles = tier.required_roles.clone();
            roles.sort();
            roles.dedup();
            if roles.len() > usize::from(tier.approvals) {
                return bad(format!(
                    "tier {} requires {} roles with only {} approvals",
                    tier.name,
                    roles.len(),
                    tier.approvals
                ));
            }
            for r in roles {
                if !approvers.iter().any(|a| a.role == r) {
                    return bad(format!("tier {} requires role {} but no approver has it", tier.name, r.as_str()));
                }
            }
        }
        Ok(())
    }

    /// Tier covering `amount`.
    pub fn tier_for(&self, amount: u64) -> Option<&Tier> {
        self.tiers.iter().find(|t| amount <= t.max_amount)
    }

    /// SHA3-256 fingerprint of the policy (its JSON encoding, field order fixed by the type).
    pub fn fingerprint(&self) -> [u8; 32] {
        let json = serde_json::to_vec(self).expect("policy serializes");
        sha3_256_ds("adapters/custody/policy", &[&json])
    }
}

/// Custody refusals and errors (public data only).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CustodyError {
    /// Destination not on the allowlist.
    #[error("destination {0:?} is not on the allowlist")]
    NotAllowlisted(String),
    /// Amount zero or above every tier.
    #[error("amount {0} is zero or above the largest tier")]
    NoTier(u64),
    /// No request with this id.
    #[error("unknown request {0}")]
    UnknownRequest(String),
    /// The request is not in a state that allows this action.
    #[error("request {id} is {status}")]
    WrongState {
        /// Request id (hex prefix).
        id: String,
        /// Current status.
        status: String,
    },
    /// Signer is not an approver of this vault.
    #[error("member {0} is not an approver")]
    NotApprover(u8),
    /// The same approver approved twice.
    #[error("member {0} already approved this request")]
    DuplicateApproval(u8),
    /// The approval signature does not verify.
    #[error("approval by member {0} does not verify")]
    InvalidApproval(u8),
    /// Quorum (count or roles) not reached.
    #[error("quorum not reached: {0}")]
    QuorumNotMet(String),
    /// Time lock still running.
    #[error("time-locked until t = {until} s (now {now} s)")]
    TimeLocked {
        /// Earliest execution time.
        until: u64,
        /// Current time.
        now: u64,
    },
    /// The request expired.
    #[error("request expired at t = {0} s")]
    Expired(u64),
    /// Rolling 24-hour limit exceeded.
    #[error("rolling 24 h limit {limit} exceeded ({used} already executed, {amount} requested)")]
    DailyLimit {
        /// Limit.
        limit: u64,
        /// Executed in the window.
        used: u64,
        /// This request.
        amount: u64,
    },
    /// Replay: known id, executed request, or stale nonce.
    #[error("replay: {0}")]
    Replay(String),
    /// Policy or vault configuration problem, or a request bound to another vault / policy / key set.
    #[error("policy: {0}")]
    Policy(String),
    /// Library error.
    #[error("qstate: {0}")]
    Qstate(String),
}

impl From<qstate::Error> for CustodyError {
    fn from(e: qstate::Error) -> Self {
        CustodyError::Qstate(e.to_string())
    }
}

/// A withdrawal request. Every field is public and committed to by [`WithdrawalRequest::id`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalRequest {
    /// Vault name.
    pub vault: String,
    /// Per-vault sequential nonce.
    pub nonce: u64,
    /// Asset code.
    pub asset: String,
    /// Amount in base units.
    pub amount: u64,
    /// Destination (must be allowlisted).
    pub destination: String,
    /// Creation time, seconds.
    pub created_at: u64,
    /// Expiry time, seconds (0 = none).
    pub expires_at: u64,
    /// Policy fingerprint, hex.
    pub policy: String,
    /// Key set fingerprint, hex.
    pub keyset: String,
    /// Key set epoch.
    pub keyset_epoch: u64,
}

impl WithdrawalRequest {
    /// Request id: SHA3-256 over every field (domain-separated, length-prefixed).
    pub fn id(&self) -> [u8; 32] {
        sha3_256_ds(
            "adapters/custody/withdrawal",
            &[
                self.vault.as_bytes(),
                &self.nonce.to_le_bytes(),
                self.asset.as_bytes(),
                &self.amount.to_le_bytes(),
                self.destination.as_bytes(),
                &self.created_at.to_le_bytes(),
                &self.expires_at.to_le_bytes(),
                self.policy.as_bytes(),
                self.keyset.as_bytes(),
                &self.keyset_epoch.to_le_bytes(),
            ],
        )
    }

    /// What each approver authorizes (with the key set's binding to fingerprint and epoch on top).
    pub fn approval_message(&self) -> Vec<u8> {
        ds_message("adapters/custody/withdrawal-approval", &[&self.id()])
    }
}

/// Where a request is in its lifecycle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum Status {
    /// Waiting for approvals.
    Pending,
    /// Quorum reached at `at`; executable after the tier's time lock.
    Approved {
        /// Quorum time.
        at: u64,
    },
    /// Executed at `at`.
    Executed {
        /// Execution time.
        at: u64,
    },
    /// Cancelled at `at`.
    Cancelled {
        /// Cancellation time.
        at: u64,
    },
    /// Invalidated (key set rotated, expired, ...).
    Void {
        /// Why.
        reason: String,
    },
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Status::Pending => f.write_str("pending"),
            Status::Approved { at } => write!(f, "approved at {at}"),
            Status::Executed { at } => write!(f, "executed at {at}"),
            Status::Cancelled { at } => write!(f, "cancelled at {at}"),
            Status::Void { reason } => write!(f, "void ({reason})"),
        }
    }
}

/// Result of an execution (public).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Execution {
    /// Request id, hex.
    pub id: String,
    /// Approving members, ascending.
    pub approvers: Vec<u8>,
    /// Execution time.
    pub at: u64,
    /// Tier name.
    pub tier: String,
}

// ---------------------------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------------------------

/// Something that happened, as recorded in the audit log (public data only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum AuditEvent {
    /// Vault created.
    VaultCreated {
        /// Vault name.
        vault: String,
        /// Key set fingerprint, hex.
        keyset: String,
        /// Key set epoch.
        keyset_epoch: u64,
        /// Members.
        n: u8,
        /// Key set threshold.
        threshold: u8,
        /// Suite ids of the members (one entry if uniform).
        suite: String,
        /// Policy fingerprint, hex.
        policy: String,
        /// Approvers and roles.
        approvers: Vec<Approver>,
    },
    /// Key ceremony transcript recorded.
    KeyCeremony {
        /// Transcript.
        transcript: CeremonyTranscript,
    },
    /// Withdrawal requested.
    Requested {
        /// Request id, hex.
        id: String,
        /// Nonce.
        nonce: u64,
        /// Asset.
        asset: String,
        /// Amount.
        amount: u64,
        /// Destination.
        destination: String,
        /// Tier.
        tier: String,
    },
    /// One approval accepted.
    Approved {
        /// Request id, hex.
        id: String,
        /// Member.
        member: u8,
        /// Role.
        role: Role,
    },
    /// Quorum reached.
    QuorumReached {
        /// Request id, hex.
        id: String,
        /// Approving members.
        approvers: Vec<u8>,
    },
    /// Executed.
    Executed {
        /// Request id, hex.
        id: String,
        /// Amount.
        amount: u64,
    },
    /// An action was refused.
    Refused {
        /// Request id, hex, if any.
        id: Option<String>,
        /// Reason.
        reason: String,
    },
    /// Cancelled.
    Cancelled {
        /// Request id, hex.
        id: String,
    },
    /// Key set rotated.
    KeySetRotated {
        /// Old epoch.
        from_epoch: u64,
        /// New key set fingerprint, hex.
        keyset: String,
        /// Pending requests voided.
        voided: usize,
    },
    /// A node key was recovered from custody shares.
    NodeRecovered {
        /// Member.
        member: u8,
        /// Recovered key fingerprint, hex (equals the key set member's).
        fingerprint: String,
        /// Custody epoch of the shares used.
        custody_epoch: u64,
    },
}

/// One audit entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Sequence number, from 0.
    pub seq: u64,
    /// Time, seconds.
    pub time: u64,
    /// Previous entry's hash, hex (all zeros for entry 0).
    pub prev: String,
    /// Event.
    pub event: AuditEvent,
    /// This entry's hash, hex.
    pub hash: String,
    /// Signature over the hash by the audit key.
    pub signature: HybridSignature,
}

/// Why an audit log failed verification.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("audit log entry {seq}: {reason}")]
pub struct AuditError {
    /// First bad entry (or the log length for a head mismatch).
    pub seq: u64,
    /// What is wrong.
    pub reason: String,
}

fn entry_hash(seq: u64, time: u64, prev: &[u8; 32], event: &AuditEvent) -> [u8; 32] {
    let json = serde_json::to_vec(event).expect("audit events serialize");
    sha3_256_ds("adapters/custody/audit-entry", &[&seq.to_le_bytes(), &time.to_le_bytes(), prev, &json])
}

fn audit_message(hash: &[u8; 32]) -> Vec<u8> {
    ds_message("adapters/custody/audit-signature", &[hash])
}

/// Append-only, hash-chained, signed audit log.
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    key: HybridSecretKey,
}

impl AuditLog {
    /// Empty log signed with `key`.
    pub fn new(key: HybridSecretKey) -> Self {
        AuditLog { entries: Vec::new(), key }
    }

    /// Public key that verifies the log.
    pub fn public_key(&self) -> &HybridPublicKey {
        self.key.public_key()
    }

    /// Entries, oldest first.
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Hash of the newest entry (all zeros when empty): anchor it externally to detect truncation.
    pub fn head(&self) -> [u8; 32] {
        self.entries.last().map_or([0u8; 32], |e| parse32(&e.hash).unwrap_or([0u8; 32]))
    }

    /// Append and sign an event. Time must not go backwards (the vault's clock is monotonic).
    pub fn append(&mut self, time: u64, event: AuditEvent) -> Result<&AuditEntry, CustodyError> {
        if let Some(last) = self.entries.last()
            && time < last.time
        {
            return Err(CustodyError::Policy(format!(
                "clock went backwards: t = {time} s after an entry at t = {} s",
                last.time
            )));
        }
        let seq = self.entries.len() as u64;
        let prev = self.head();
        let hash = entry_hash(seq, time, &prev, &event);
        let signature = self.key.sign(&audit_message(&hash), AUDIT_CTX)?;
        self.entries.push(AuditEntry { seq, time, prev: to_hex(&prev), event, hash: to_hex(&hash), signature });
        Ok(self.entries.last().expect("just pushed"))
    }

    /// Verify a log: contiguous sequence numbers, hash chain, every hash recomputed, every signature
    /// valid under `pk`, non-decreasing time, and (if given) the newest hash equal to an external
    /// anchor.
    pub fn verify(
        entries: &[AuditEntry],
        pk: &HybridPublicKey,
        anchored_head: Option<[u8; 32]>,
    ) -> Result<(), AuditError> {
        let mut prev = [0u8; 32];
        let mut last_time = 0;
        for (i, e) in entries.iter().enumerate() {
            let fail = |reason: &str| Err(AuditError { seq: i as u64, reason: reason.to_string() });
            if e.seq != i as u64 {
                return fail("sequence number out of order (entry inserted, deleted or reordered)");
            }
            if parse32(&e.prev) != Some(prev) {
                return fail("previous-hash link broken");
            }
            if e.time < last_time {
                return fail("time went backwards");
            }
            let h = entry_hash(e.seq, e.time, &prev, &e.event);
            if parse32(&e.hash) != Some(h) {
                return fail("entry hash does not match its content (entry modified)");
            }
            if !pk.verify(&audit_message(&h), AUDIT_CTX, &e.signature) {
                return fail("signature does not verify");
            }
            prev = h;
            last_time = e.time;
        }
        if let Some(anchor) = anchored_head
            && anchor != prev
        {
            return Err(AuditError {
                seq: entries.len() as u64,
                reason: "head does not match the anchored head (truncated or forked)".into(),
            });
        }
        Ok(())
    }
}

fn parse32(hex: &str) -> Option<[u8; 32]> {
    qstate::hash::from_hex(hex)?.try_into().ok()
}

impl fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditLog").field("entries", &self.entries.len()).finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------------------
// Vault
// ---------------------------------------------------------------------------------------------

struct RequestState {
    req: WithdrawalRequest,
    tier: Tier,
    status: Status,
    approvals: BTreeMap<u8, Authorization>,
}

/// A custody vault: policy, approvers, requests and audit log.
pub struct Vault {
    name: String,
    keyset: KeySet,
    approvers: BTreeMap<u8, Approver>,
    policy: CustodyPolicy,
    policy_fp: [u8; 32],
    next_nonce: u64,
    requests: BTreeMap<[u8; 32], RequestState>,
    executed: Vec<(u64, u64)>,
    audit: AuditLog,
}

fn short(id: &[u8; 32]) -> String {
    to_hex(&id[..8])
}

impl Vault {
    /// Create a vault; the first audit entry records key set, policy and approvers.
    pub fn new(
        name: &str,
        keyset: KeySet,
        approvers: Vec<Approver>,
        policy: CustodyPolicy,
        audit_key: HybridSecretKey,
        now: u64,
    ) -> Result<Self, CustodyError> {
        let n = keyset.len() as u8;
        let mut map = BTreeMap::new();
        for a in approvers {
            if a.member >= n {
                return Err(CustodyError::Policy(format!("approver {} is not a key set member", a.member)));
            }
            if map.insert(a.member, a.clone()).is_some() {
                return Err(CustodyError::Policy(format!("member {} listed twice", a.member)));
            }
        }
        let list: Vec<Approver> = map.values().cloned().collect();
        policy.validate(n, &list)?;
        let policy_fp = policy.fingerprint();
        let suite = keyset.suite().map_or_else(|| "mixed".to_string(), |s| s.id());
        let mut audit = AuditLog::new(audit_key);
        audit.append(
            now,
            AuditEvent::VaultCreated {
                vault: name.to_string(),
                keyset: to_hex(&keyset.fingerprint()),
                keyset_epoch: keyset.epoch(),
                n,
                threshold: keyset.threshold(),
                suite,
                policy: to_hex(&policy_fp),
                approvers: list,
            },
        )?;
        Ok(Vault {
            name: name.to_string(),
            keyset,
            approvers: map,
            policy,
            policy_fp,
            next_nonce: 0,
            requests: BTreeMap::new(),
            executed: Vec::new(),
            audit,
        })
    }

    /// Vault name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Current key set.
    pub fn keyset(&self) -> &KeySet {
        &self.keyset
    }

    /// Policy.
    pub fn policy(&self) -> &CustodyPolicy {
        &self.policy
    }

    /// Approver of member `i`.
    pub fn approver(&self, i: u8) -> Option<&Approver> {
        self.approvers.get(&i)
    }

    /// Audit log.
    pub fn audit(&self) -> &AuditLog {
        &self.audit
    }

    /// Record an externally produced event (for example a key ceremony transcript or a recovery).
    pub fn record(&mut self, now: u64, event: AuditEvent) -> Result<(), CustodyError> {
        self.check_clock(now)?;
        self.audit.append(now, event).map(|_| ())
    }

    /// Every mutating call checks this first, so a stale clock changes nothing. After it, audit
    /// entries are written before the state change they describe.
    fn check_clock(&self, now: u64) -> Result<(), CustodyError> {
        match self.audit.entries().last() {
            Some(last) if now < last.time => Err(CustodyError::Policy(format!(
                "clock went backwards: t = {now} s after an entry at t = {} s",
                last.time
            ))),
            _ => Ok(()),
        }
    }

    /// Status of a request.
    pub fn status(&self, id: &[u8; 32]) -> Option<&Status> {
        self.requests.get(id).map(|r| &r.status)
    }

    /// Members that approved a request.
    pub fn approvals(&self, id: &[u8; 32]) -> Vec<u8> {
        self.requests.get(id).map(|r| r.approvals.keys().copied().collect()).unwrap_or_default()
    }

    fn refuse<T>(&mut self, now: u64, id: Option<&[u8; 32]>, e: CustodyError) -> Result<T, CustodyError> {
        self.audit.append(now, AuditEvent::Refused { id: id.map(|i| to_hex(i.as_slice())), reason: e.to_string() })?;
        Err(e)
    }

    fn check_new(&self, asset: &str, amount: u64, destination: &str) -> Result<Tier, CustodyError> {
        if asset.is_empty() {
            return Err(CustodyError::Policy("empty asset code".into()));
        }
        if !self.policy.allowlist.iter().any(|d| d == destination) {
            return Err(CustodyError::NotAllowlisted(destination.to_string()));
        }
        match self.policy.tier_for(amount) {
            Some(t) if amount > 0 => Ok(t.clone()),
            _ => Err(CustodyError::NoTier(amount)),
        }
    }

    /// Open a withdrawal request (checks allowlist and tier; takes the next nonce).
    pub fn request(
        &mut self,
        asset: &str,
        amount: u64,
        destination: &str,
        now: u64,
    ) -> Result<WithdrawalRequest, CustodyError> {
        self.check_clock(now)?;
        let tier = match self.check_new(asset, amount, destination) {
            Ok(t) => t,
            Err(e) => return self.refuse(now, None, e),
        };
        let req = WithdrawalRequest {
            vault: self.name.clone(),
            nonce: self.next_nonce,
            asset: asset.to_string(),
            amount,
            destination: destination.to_string(),
            created_at: now,
            expires_at: if self.policy.request_ttl_s == 0 { 0 } else { now.saturating_add(self.policy.request_ttl_s) },
            policy: to_hex(&self.policy_fp),
            keyset: to_hex(&self.keyset.fingerprint()),
            keyset_epoch: self.keyset.epoch(),
        };
        self.insert(req.clone(), tier, now)?;
        Ok(req)
    }

    fn insert(&mut self, req: WithdrawalRequest, tier: Tier, now: u64) -> Result<(), CustodyError> {
        let id = req.id();
        self.audit.append(
            now,
            AuditEvent::Requested {
                id: to_hex(&id),
                nonce: req.nonce,
                asset: req.asset.clone(),
                amount: req.amount,
                destination: req.destination.clone(),
                tier: tier.name.clone(),
            },
        )?;
        self.next_nonce += 1;
        self.requests.insert(id, RequestState { req, tier, status: Status::Pending, approvals: BTreeMap::new() });
        Ok(())
    }

    /// Import a request produced elsewhere together with its approvals (the path a resubmitted or
    /// relayed bundle takes). Refuses known ids, stale or future nonces, and requests bound to another
    /// vault, policy or key set; then applies every approval.
    pub fn submit_signed(
        &mut self,
        req: WithdrawalRequest,
        auths: &[Authorization],
        now: u64,
    ) -> Result<Status, CustodyError> {
        self.check_clock(now)?;
        let id = req.id();
        let check = || -> Result<Tier, CustodyError> {
            if let Some(known) = self.requests.get(&id) {
                return Err(CustodyError::Replay(format!(
                    "request {} is already known ({})",
                    short(&id),
                    known.status
                )));
            }
            if req.vault != self.name || req.policy != to_hex(&self.policy_fp) {
                return Err(CustodyError::Policy("request is bound to another vault or policy".into()));
            }
            if req.keyset != to_hex(&self.keyset.fingerprint()) || req.keyset_epoch != self.keyset.epoch() {
                return Err(CustodyError::Policy("request is bound to another key set or epoch".into()));
            }
            if req.nonce != self.next_nonce {
                return Err(CustodyError::Replay(format!(
                    "nonce {} is not the next nonce {}",
                    req.nonce, self.next_nonce
                )));
            }
            self.check_new(&req.asset, req.amount, &req.destination)
        };
        let tier = match check() {
            Ok(t) => t,
            Err(e) => return self.refuse(now, Some(&id), e),
        };
        self.insert(req, tier, now)?;
        let mut status = Status::Pending;
        for a in auths {
            status = self.approve(&id, a, now)?;
        }
        Ok(status)
    }

    /// Accept one approval; reaching the tier's quorum (count and roles) moves the request to
    /// `Approved` and starts its time lock.
    pub fn approve(&mut self, id: &[u8; 32], auth: &Authorization, now: u64) -> Result<Status, CustodyError> {
        self.check_clock(now)?;
        let verdict = (|| {
            let st = self.requests.get(id).ok_or_else(|| CustodyError::UnknownRequest(short(id)))?;
            if st.status != Status::Pending {
                return Err(CustodyError::WrongState { id: short(id), status: st.status.to_string() });
            }
            if st.req.expires_at != 0 && now > st.req.expires_at {
                return Err(CustodyError::Expired(st.req.expires_at));
            }
            let approver =
                self.approvers.get(&auth.signer_index).ok_or(CustodyError::NotApprover(auth.signer_index))?;
            if st.approvals.contains_key(&auth.signer_index) {
                return Err(CustodyError::DuplicateApproval(auth.signer_index));
            }
            if !self.keyset.verify_authorization(&st.req.approval_message(), APPROVAL_CTX, auth) {
                return Err(CustodyError::InvalidApproval(auth.signer_index));
            }
            Ok(approver.role)
        })();
        let role = match verdict {
            Ok(r) => r,
            Err(e) => return self.refuse(now, Some(id), e),
        };
        let reached = self.quorum_gap_with(id, Some(auth.signer_index)).is_none();
        self.audit.append(now, AuditEvent::Approved { id: to_hex(id), member: auth.signer_index, role })?;
        if reached {
            let mut approvers: Vec<u8> = self.approvals(id);
            approvers.push(auth.signer_index);
            approvers.sort_unstable();
            self.audit.append(now, AuditEvent::QuorumReached { id: to_hex(id), approvers })?;
        }
        let st = self.requests.get_mut(id).expect("checked");
        st.approvals.insert(auth.signer_index, auth.clone());
        if reached {
            st.status = Status::Approved { at: now };
        }
        Ok(st.status.clone())
    }

    /// What is missing for quorum, or `None` if reached.
    fn quorum_gap(&self, id: &[u8; 32]) -> Option<String> {
        self.quorum_gap_with(id, None)
    }

    /// [`Vault::quorum_gap`] as if member `extra` had also approved.
    fn quorum_gap_with(&self, id: &[u8; 32], extra: Option<u8>) -> Option<String> {
        let st = self.requests.get(id)?;
        let members: Vec<u8> =
            st.approvals.keys().copied().chain(extra.filter(|e| !st.approvals.contains_key(e))).collect();
        let have = members.len();
        let need = usize::from(st.tier.approvals);
        let missing_roles: Vec<&str> = st
            .tier
            .required_roles
            .iter()
            .filter(|r| !members.iter().any(|m| self.approvers.get(m).is_some_and(|a| a.role == **r)))
            .map(|r| r.as_str())
            .collect();
        if have >= need && missing_roles.is_empty() {
            None
        } else {
            Some(format!(
                "tier {} has {have} of {need} approvals{}",
                st.tier.name,
                if missing_roles.is_empty() {
                    String::new()
                } else {
                    format!(", missing role(s) {}", missing_roles.join(", "))
                }
            ))
        }
    }

    /// Execute an approved request once its time lock has passed (refused if expired, over the
    /// rolling limit, or already executed).
    pub fn execute(&mut self, id: &[u8; 32], now: u64) -> Result<Execution, CustodyError> {
        self.check_clock(now)?;
        let verdict = (|| {
            let st = self.requests.get(id).ok_or_else(|| CustodyError::UnknownRequest(short(id)))?;
            let approved_at = match &st.status {
                Status::Approved { at } => *at,
                Status::Executed { .. } => {
                    return Err(CustodyError::Replay(format!("request {} was already executed", short(id))));
                }
                Status::Pending => {
                    return Err(CustodyError::QuorumNotMet(self.quorum_gap(id).unwrap_or_default()));
                }
                other => return Err(CustodyError::WrongState { id: short(id), status: other.to_string() }),
            };
            if st.req.expires_at != 0 && now > st.req.expires_at {
                return Err(CustodyError::Expired(st.req.expires_at));
            }
            let until = approved_at.saturating_add(st.tier.time_lock_s);
            if now < until {
                return Err(CustodyError::TimeLocked { until, now });
            }
            if let Some(limit) = self.policy.daily_limit {
                let used: u64 = self
                    .executed
                    .iter()
                    .filter(|(t, _)| now.saturating_sub(*t) < DAY_S)
                    .map(|(_, a)| *a)
                    .fold(0u64, u64::saturating_add);
                if used.saturating_add(st.req.amount) > limit {
                    return Err(CustodyError::DailyLimit { limit, used, amount: st.req.amount });
                }
            }
            Ok(())
        })();
        if let Err(e) = verdict {
            return self.refuse(now, Some(id), e);
        }
        let amount = self.requests[id].req.amount;
        self.audit.append(now, AuditEvent::Executed { id: to_hex(id), amount })?;
        let st = self.requests.get_mut(id).expect("checked");
        st.status = Status::Executed { at: now };
        let exec = Execution {
            id: to_hex(id),
            approvers: st.approvals.keys().copied().collect(),
            at: now,
            tier: st.tier.name.clone(),
        };
        self.executed.push((now, amount));
        Ok(exec)
    }

    /// Cancel a pending or approved request.
    pub fn cancel(&mut self, id: &[u8; 32], now: u64) -> Result<(), CustodyError> {
        self.check_clock(now)?;
        let status = match self.requests.get(id) {
            Some(st) => st.status.clone(),
            None => return self.refuse(now, Some(id), CustodyError::UnknownRequest(short(id))),
        };
        if !matches!(status, Status::Pending | Status::Approved { .. }) {
            let e = CustodyError::WrongState { id: short(id), status: status.to_string() };
            return self.refuse(now, Some(id), e);
        }
        self.audit.append(now, AuditEvent::Cancelled { id: to_hex(id) })?;
        self.requests.get_mut(id).expect("checked").status = Status::Cancelled { at: now };
        Ok(())
    }

    /// Rotate the vault's key set with `t` authorizations from the current one
    /// (`KeySet::apply_transition`). Pending and approved requests are voided: their approvals are
    /// bound to the old key set.
    pub fn apply_transition(
        &mut self,
        transition: &KeySetTransition,
        auths: &[Authorization],
        now: u64,
    ) -> Result<(), CustodyError> {
        self.check_clock(now)?;
        let next = match self.keyset.apply_transition(transition, auths) {
            Ok(k) => k,
            Err(e) => return self.refuse(now, None, e.into()),
        };
        if next.len() != self.keyset.len() {
            return self.refuse(now, None, CustodyError::Policy("membership change needs a new approver list".into()));
        }
        let from_epoch = self.keyset.epoch();
        let open = |st: &RequestState| matches!(st.status, Status::Pending | Status::Approved { .. });
        let voided = self.requests.values().filter(|st| open(st)).count();
        self.audit
            .append(now, AuditEvent::KeySetRotated { from_epoch, keyset: to_hex(&next.fingerprint()), voided })?;
        for st in self.requests.values_mut().filter(|st| open(st)) {
            st.status = Status::Void { reason: format!("key set rotated from epoch {from_epoch}") };
        }
        self.keyset = next;
        Ok(())
    }
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("name", &self.name)
            .field("keyset_epoch", &self.keyset.epoch())
            .field("requests", &self.requests.len())
            .field("audit", &self.audit)
            .finish_non_exhaustive()
    }
}

/// Members to ask for approval of a request in `tier`: one approver per required role first
/// (lowest index), then the lowest remaining indices, `count` in total (default: the tier's quorum).
pub fn pick_approvers(approvers: &[Approver], tier: &Tier, count: Option<u8>) -> Vec<u8> {
    let want = usize::from(count.unwrap_or(tier.approvals));
    let mut picked: Vec<u8> = Vec::new();
    for r in &tier.required_roles {
        if picked.len() >= want {
            break;
        }
        if let Some(a) = approvers.iter().find(|a| a.role == *r && !picked.contains(&a.member)) {
            picked.push(a.member);
        }
    }
    for a in approvers {
        if picked.len() >= want {
            break;
        }
        if !picked.contains(&a.member) {
            picked.push(a.member);
        }
    }
    picked.sort_unstable();
    picked
}

// ---------------------------------------------------------------------------------------------
// Key ceremony and recovery
// ---------------------------------------------------------------------------------------------

/// Public record of a key ceremony.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeremonyTranscript {
    /// Suite id.
    pub suite: String,
    /// Members.
    pub n: u8,
    /// Threshold (key set and custody).
    pub t: u8,
    /// Key set fingerprint, hex.
    pub keyset: String,
    /// Member key fingerprints, hex.
    pub members: Vec<String>,
    /// Custody epoch of the sharings.
    pub custody_epoch: u64,
    /// Per node `i`, the salted commitments of the `n` shares of node `i`'s seed, hex.
    pub share_commitments: Vec<Vec<String>>,
}

/// Output of [`key_ceremony`]. `nodes` and `custody` hold secrets: in a deployment each node key
/// goes to its own machine and each share to its own custodian.
pub struct Ceremony {
    /// Node key states (secret).
    pub nodes: Vec<NodeKeyState>,
    /// The `t`-of-`n` key set of the node keys.
    pub keyset: KeySet,
    /// Per node `i`, the proactive Shamir sharing of node `i`'s seed (secret shares; in-process
    /// stand-in for `n` custodians).
    pub custody: Vec<qstate::Committee>,
    /// Public transcript.
    pub transcript: CeremonyTranscript,
}

impl fmt::Debug for Ceremony {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ceremony").field("transcript", &self.transcript).finish_non_exhaustive()
    }
}

fn transcript_for(suite: SignatureSuite, keyset: &KeySet, custody: &[qstate::Committee]) -> CeremonyTranscript {
    CeremonyTranscript {
        suite: suite.id(),
        n: keyset.len() as u8,
        t: keyset.threshold(),
        keyset: to_hex(&keyset.fingerprint()),
        members: keyset.members().iter().map(|m| to_hex(&m.fingerprint())).collect(),
        custody_epoch: custody.first().map_or(0, |c| c.epoch()),
        share_commitments: custody
            .iter()
            .map(|c| c.commitments().iter().map(|x| to_hex(x.as_bytes())).collect())
            .collect(),
    }
}

/// Generate `n` node keys of `suite` (epoch 0), their `t`-of-`n` key set, and a `t`-of-`n` proactive
/// Shamir sharing of every node seed among the `n` custodians.
pub fn key_ceremony<R: TryCryptoRng + ?Sized>(
    n: u8,
    t: u8,
    suite: SignatureSuite,
    rng: &mut R,
) -> crate::Result<Ceremony> {
    let params = Params::new(t, n)?;
    let mut nodes = Vec::with_capacity(usize::from(n));
    let mut custody = Vec::with_capacity(usize::from(n));
    for _ in 0..n {
        let node = NodeKeyState::new(MasterSeed::from_rng(rng)?, 0, suite);
        custody.push(qstate::Committee::deal(node.seed().expose_secret(), params, rng)?);
        nodes.push(node);
    }
    let keyset = KeySet::new(0, t, nodes.iter().map(|s| s.public_key().clone()).collect())?;
    let transcript = transcript_for(suite, &keyset, &custody);
    Ok(Ceremony { nodes, keyset, custody, transcript })
}

impl Ceremony {
    /// One proactive refresh round of every sharing (new shares, same seeds, next custody epoch).
    /// Returns the new custody epoch.
    pub fn refresh_custody(&mut self) -> crate::Result<u64> {
        let mut epoch = 0;
        for c in &mut self.custody {
            epoch = c.refresh_round()?;
        }
        self.transcript = transcript_for(self.nodes[0].suite(), &self.keyset, &self.custody);
        Ok(epoch)
    }

    /// Re-deal custody of node `member`'s current seed (after a recovery or a key rotation), at the
    /// next custody epoch. The old shares are dropped (zeroized).
    pub fn redeal<R: TryCryptoRng + ?Sized>(&mut self, member: u8, rng: &mut R) -> crate::Result<()> {
        let i = usize::from(member);
        let node = self.nodes.get(i).ok_or_else(|| AdapterError::Invalid(format!("no member {member}")))?;
        let params = Params::new(self.keyset.threshold(), self.keyset.len() as u8)?;
        let epoch = self.custody[i].epoch() + 1;
        let shares = qstate::shamir::split_at_epoch(node.seed().expose_secret(), &params, epoch, rng)?;
        self.custody[i] = qstate::Committee::from_shares_with_rng(shares, rng)?;
        Ok(())
    }
}

/// Recover member `member`'s node key from the current custody shares of the custodians `helpers`
/// (member indices, at least `t`), at key epoch `key_epoch`; succeeds only if the derived key equals
/// the key set member (runbook step 3). The reconstructed seed is zeroized when dropped.
pub fn recover_node(
    custody: &qstate::Committee,
    helpers: &[u8],
    keyset: &KeySet,
    member: u8,
    key_epoch: u64,
) -> crate::Result<NodeKeyState> {
    if !custody.verify_integrity() {
        return Err(AdapterError::Invalid("custody shares do not match their published commitments".into()));
    }
    let expected = keyset.member(member).ok_or_else(|| AdapterError::Invalid(format!("no member {member}")))?;
    let share_indices: Vec<u8> = helpers.iter().map(|&h| h + 1).collect();
    let secret = custody.reconstruct(&share_indices)?;
    let node = NodeKeyState::new(MasterSeed::from_slice(&secret)?, key_epoch, expected.suite());
    if node.public_key() != expected {
        return Err(AdapterError::Invalid(format!("recovered key does not match key set member {member}")));
    }
    Ok(node)
}

// ---------------------------------------------------------------------------------------------
// Evaluation adapter
// ---------------------------------------------------------------------------------------------

/// Seconds the evaluation clock advances per custody item (plus the item's `wait_s`).
pub const EVAL_TICK_S: u64 = 60;

/// Evaluation adapter for `chain = "custody"` items (`withdrawal`): one vault over the committee's
/// key set, default approver roles ([`default_approvers`]), the supplied policy or
/// [`CustodyPolicy::example`], and a logical clock.
pub struct CustodyAdapter {
    policy: Option<CustodyPolicy>,
    vault: Option<Vault>,
    approvers: Vec<Approver>,
    now: u64,
    history: BTreeMap<String, (WithdrawalRequest, Vec<Authorization>)>,
}

impl CustodyAdapter {
    /// Adapter with `policy` (`None` = the example policy for the committee's `n` and `t`).
    pub fn new(policy: Option<CustodyPolicy>) -> Self {
        CustodyAdapter { policy, vault: None, approvers: Vec::new(), now: 0, history: BTreeMap::new() }
    }

    /// The vault, once the first item created it.
    pub fn vault(&self) -> Option<&Vault> {
        self.vault.as_ref()
    }

    fn vault_for(&mut self, signer: &SignerHandle<'_>) -> crate::Result<&mut Vault> {
        if self.vault.is_none() {
            let ks = signer.keyset().clone();
            let n = ks.len() as u8;
            let policy = self.policy.clone().unwrap_or_else(|| CustodyPolicy::example(n, ks.threshold()));
            self.approvers = default_approvers(n);
            let mut rng = signer.committee().seed_root().stream("custody-audit-key", &[]);
            let audit_key = HybridSecretKey::from_seed(&MasterSeed::from_rng(&mut rng)?, signer.committee().suite());
            let v = Vault::new("eval-vault", ks, self.approvers.clone(), policy, audit_key, self.now)
                .map_err(|e| AdapterError::Invalid(e.to_string()))?;
            self.vault = Some(v);
        }
        Ok(self.vault.as_mut().expect("just created"))
    }
}

impl fmt::Debug for CustodyAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustodyAdapter").field("vault", &self.vault).field("now", &self.now).finish_non_exhaustive()
    }
}

impl ChainAdapter for CustodyAdapter {
    fn chain(&self) -> &str {
        "custody"
    }

    fn integration_level(&self) -> IntegrationLevel {
        INTEGRATION_LEVEL
    }

    fn item_types(&self) -> Vec<&'static str> {
        vec!["withdrawal"]
    }

    fn validate(&self, item: &crate::WorkloadItem) -> Result<(), String> {
        item.forbid(&[
            ("bytes", item.bytes.is_some()),
            ("hex", item.hex.is_some()),
            ("typed_data", item.typed_data.is_some()),
            ("message", item.message.is_some()),
            ("prevouts", item.prevouts.is_some()),
            ("input", item.input.is_some()),
            ("sighash_type", item.sighash_type.is_some()),
        ])?;
        if item.replay_of.is_some() {
            return Ok(());
        }
        item.require(&[("amount", item.amount.is_some()), ("asset", item.asset.is_some()), ("to", item.to.is_some())])
    }

    fn evaluate(
        &mut self,
        item: &crate::WorkloadItem,
        signer: &mut SignerHandle<'_>,
    ) -> crate::Result<Result<Accepted, Rejected>> {
        self.now += EVAL_TICK_S;
        let now = self.now;
        self.vault_for(signer)?;
        // Follow key set rotations made elsewhere in the run (for example a `rotate` item on the
        // qstate ledger), with the t old-key authorizations the committee recorded.
        {
            let vault = self.vault.as_mut().expect("created");
            for (transition, proof) in signer.committee().rotations() {
                if transition.from_epoch() == vault.keyset().epoch() {
                    vault
                        .apply_transition(transition, proof, now)
                        .map_err(|e| AdapterError::Invalid(format!("custody vault could not follow rotation: {e}")))?;
                }
            }
        }
        if let Some(target) = &item.replay_of {
            let (req, auths) = self
                .history
                .get(target)
                .cloned()
                .ok_or_else(|| AdapterError::Invalid(format!("replay target {target:?} was not kept")))?;
            let vault = self.vault.as_mut().expect("created");
            let verdict = signer.verify(|_| vault.submit_signed(req.clone(), &auths, now));
            return Ok(match verdict {
                Ok(_) => Ok(Accepted {
                    digest_hex: Some(to_hex(&req.id())),
                    detail: Some("resubmitted bundle accepted".into()),
                }),
                Err(e) => Err(Rejected(e.to_string())),
            });
        }
        let vault = self.vault.as_mut().expect("created");
        let amount = item.amount.unwrap_or(0);
        let asset = item.asset.clone().unwrap_or_default();
        let to = item.to.clone().unwrap_or_default();
        let req = match vault.request(&asset, amount, &to, now) {
            Ok(r) => r,
            Err(e) => return Ok(Err(Rejected(e.to_string()))),
        };
        let id = req.id();
        let tier = vault.policy().tier_for(amount).cloned().expect("request() checked the tier");
        let members = pick_approvers(&self.approvers, &tier, item.signers);
        let auths = signer.authorize_with(&members, &req.approval_message(), APPROVAL_CTX)?;
        let approved = signer.verify(|_| -> Result<(), CustodyError> {
            for a in &auths {
                vault.approve(&id, a, now)?;
            }
            Ok(())
        });
        if signer.keep_for_replay() {
            self.history.insert(item.label(), (req.clone(), auths));
        }
        if let Err(e) = approved {
            return Ok(Err(Rejected(e.to_string())));
        }
        self.now += item.wait_s.unwrap_or(0);
        let at = self.now;
        Ok(match vault.execute(&id, at) {
            Ok(x) => Ok(Accepted {
                digest_hex: Some(x.id),
                detail: Some(format!("tier {} executed with approvers {:?} at t = {} s", x.tier, x.approvers, x.at)),
            }),
            Err(e) => Err(Rejected(e.to_string())),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::{SeedRoot, SigningCommittee};
    use qstate::MlDsaLevel;

    const FAST: SignatureSuite = SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa44);

    fn setup(n: u8, t: u8) -> (SigningCommittee, Vault) {
        let c = SigningCommittee::generate(n, t, FAST, Some(11)).unwrap();
        let key = HybridSecretKey::from_seed(
            &MasterSeed::from_rng(&mut SeedRoot::new(Some(11)).stream("audit", &[])).unwrap(),
            FAST,
        );
        let v =
            Vault::new("v1", c.keyset().clone(), default_approvers(n), CustodyPolicy::example(n, t), key, 0).unwrap();
        (c, v)
    }

    fn sign(c: &SigningCommittee, req: &WithdrawalRequest, who: &[u8]) -> Vec<Authorization> {
        c.authorize(who, &req.approval_message(), APPROVAL_CTX, &req.id()).unwrap()
    }

    #[test]
    fn small_tier_executes_with_t_approvals() {
        let (c, mut v) = setup(5, 3);
        let req = v.request("BTC", 5_000, "cold-storage-1", 10).unwrap();
        let id = req.id();
        for a in sign(&c, &req, &[0, 1]) {
            assert_eq!(v.approve(&id, &a, 11).unwrap(), Status::Pending);
        }
        assert!(matches!(v.execute(&id, 12), Err(CustodyError::QuorumNotMet(_))));
        let third = sign(&c, &req, &[4]);
        assert_eq!(v.approve(&id, &third[0], 13).unwrap(), Status::Approved { at: 13 });
        let x = v.execute(&id, 13).unwrap();
        assert_eq!(x.approvers, vec![0, 1, 4]);
        assert!(matches!(v.execute(&id, 14), Err(CustodyError::Replay(_))));
        AuditLog::verify(v.audit().entries(), v.audit().public_key(), Some(v.audit().head())).unwrap();
    }

    #[test]
    fn tiers_roles_time_locks_allowlist_and_limits() {
        let (c, mut v) = setup(5, 3);
        // Not allowlisted / above every tier.
        assert!(matches!(v.request("BTC", 5, "attacker", 0), Err(CustodyError::NotAllowlisted(_))));
        assert!(matches!(v.request("BTC", 100_000_001, "cold-storage-1", 0), Err(CustodyError::NoTier(_))));
        // Medium tier: 4 approvals incl. risk (member 1), 1 h lock.
        let req = v.request("BTC", 500_000, "cold-storage-1", 100).unwrap();
        let id = req.id();
        for a in sign(&c, &req, &[0, 2, 3, 4]) {
            v.approve(&id, &a, 100).unwrap();
        }
        let gap = v.execute(&id, 100).unwrap_err();
        assert!(gap.to_string().contains("missing role(s) risk"), "{gap}");
        v.approve(&id, &sign(&c, &req, &[1])[0], 200).unwrap();
        assert!(matches!(v.execute(&id, 200 + 3_599), Err(CustodyError::TimeLocked { .. })));
        v.execute(&id, 200 + 3_600).unwrap();
        // Pick approvers puts the required role first.
        let tier = v.policy().tier_for(500_000).unwrap().clone();
        assert_eq!(pick_approvers(&default_approvers(5), &tier, None), vec![0, 1, 2, 3]);
        assert_eq!(pick_approvers(&default_approvers(5), &tier, Some(2)), vec![0, 1]);
        // Daily limit: two large withdrawals of 80M within 24 h exceed 150M.
        let mut ids = Vec::new();
        for k in 0..2 {
            let r = v.request("BTC", 80_000_000, "treasury-ops-2", 10_000 + k).unwrap();
            for a in sign(&c, &r, &[0, 1, 2, 3, 4]) {
                v.approve(&r.id(), &a, 10_000 + k).unwrap();
            }
            ids.push(r.id());
        }
        v.execute(&ids[0], 10_000 + DAY_S).unwrap();
        assert!(matches!(v.execute(&ids[1], 10_001 + DAY_S), Err(CustodyError::DailyLimit { .. })));
    }

    #[test]
    fn bad_approvals_and_replays_are_refused_and_logged() {
        let (c, mut v) = setup(4, 2);
        let req = v.request("ETH", 100, "exchange-settlement-1", 1).unwrap();
        let id = req.id();
        let good = sign(&c, &req, &[0]);
        v.approve(&id, &good[0], 2).unwrap();
        assert_eq!(v.approve(&id, &good[0], 3), Err(CustodyError::DuplicateApproval(0)));
        // An approval of another request does not count for this one.
        let other = v.request("ETH", 100, "exchange-settlement-1", 4).unwrap();
        let wrong = sign(&c, &other, &[1]);
        assert_eq!(v.approve(&id, &wrong[0], 5), Err(CustodyError::InvalidApproval(1)));
        let ok = sign(&c, &req, &[1]);
        v.approve(&id, &ok[0], 6).unwrap();
        v.execute(&id, 6).unwrap();
        // Resubmitting the executed bundle, or a stale nonce, is a replay.
        let bundle: Vec<_> = good.into_iter().chain(ok).collect();
        assert!(matches!(v.submit_signed(req.clone(), &bundle, 7), Err(CustodyError::Replay(_))));
        let mut stale = req.clone();
        stale.created_at = 99;
        assert!(matches!(v.submit_signed(stale, &bundle, 8), Err(CustodyError::Replay(_))));
        // A fresh bundle with the right nonce goes through submit_signed.
        let mut fresh = other.clone();
        fresh.nonce = 2;
        fresh.created_at = 9;
        let auths = sign(&c, &fresh, &[2, 3]);
        assert_eq!(v.submit_signed(fresh, &auths, 9).unwrap(), Status::Approved { at: 9 });
        let refused = v.audit().entries().iter().filter(|e| matches!(e.event, AuditEvent::Refused { .. })).count();
        assert_eq!(refused, 4);
    }

    #[test]
    fn audit_log_detects_tampering() {
        let (c, mut v) = setup(3, 2);
        let req = v.request("BTC", 10, "cold-storage-1", 1).unwrap();
        for a in sign(&c, &req, &[0, 2]) {
            v.approve(&req.id(), &a, 2).unwrap();
        }
        v.execute(&req.id(), 3).unwrap();
        let pk = v.audit().public_key().clone();
        let good = v.audit().entries().to_vec();
        let head = v.audit().head();
        AuditLog::verify(&good, &pk, Some(v.audit().head())).unwrap();

        let mut edited = good.clone();
        if let AuditEvent::Requested { amount, .. } = &mut edited[1].event {
            *amount = 1_000_000;
        }
        assert_eq!(AuditLog::verify(&edited, &pk, None).unwrap_err().seq, 1);
        let mut deleted = good.clone();
        deleted.remove(2);
        assert_eq!(AuditLog::verify(&deleted, &pk, None).unwrap_err().seq, 2);
        let mut swapped = good.clone();
        swapped.swap(2, 3);
        assert!(AuditLog::verify(&swapped, &pk, None).is_err());
        // Truncation is invisible without an anchor and caught with one.
        let truncated = &good[..good.len() - 1];
        assert!(AuditLog::verify(truncated, &pk, None).is_ok());
        assert!(AuditLog::verify(truncated, &pk, Some(v.audit().head())).is_err());
        // Another key does not verify the log.
        let other = HybridSecretKey::from_seed(&MasterSeed::from_slice(&[9u8; 32]).unwrap(), FAST);
        assert!(AuditLog::verify(&good, other.public_key(), None).is_err());
        // The vault refuses to record anything earlier than its last entry, and changes nothing.
        let before = v.audit().entries().len();
        assert!(matches!(v.request("BTC", 10, "cold-storage-1", 0), Err(CustodyError::Policy(_))));
        assert_eq!(v.audit().entries().len(), before);
        assert_eq!(
            v.request("BTC", 10, "cold-storage-1", 3).unwrap().nonce,
            1,
            "no nonce consumed by the refused call"
        );
        // Entries survive a JSON round trip and still verify.
        let json = serde_json::to_string(&good).unwrap();
        let back: Vec<AuditEntry> = serde_json::from_str(&json).unwrap();
        AuditLog::verify(&back, &pk, Some(head)).unwrap();
    }

    #[test]
    fn rotation_voids_pending_requests() {
        let (mut c, mut v) = setup(3, 2);
        let req = v.request("BTC", 10, "cold-storage-1", 1).unwrap();
        v.approve(&req.id(), &sign(&c, &req, &[0])[0], 1).unwrap();
        let pending = c.prepare_rotation().unwrap();
        let msg = pending.transition().signing_message();
        let auths = c.authorize(&[0, 1], &msg, qstate::policy::TRANSITION_CTX, b"rot").unwrap();
        v.apply_transition(pending.transition(), &auths, 2).unwrap();
        c.commit_rotation(pending).unwrap();
        assert!(matches!(v.status(&req.id()), Some(Status::Void { .. })));
        assert_eq!(v.keyset(), c.keyset());
        // Old-epoch approvals no longer verify; new requests work with the new keys.
        let r2 = v.request("BTC", 10, "cold-storage-1", 3).unwrap();
        for a in sign(&c, &r2, &[1, 2]) {
            v.approve(&r2.id(), &a, 3).unwrap();
        }
        v.execute(&r2.id(), 3).unwrap();
    }

    #[test]
    fn ceremony_refresh_and_recovery() {
        let mut rng = SeedRoot::new(Some(5)).stream("ceremony", &[]);
        let mut cer = key_ceremony(4, 3, FAST, &mut rng).unwrap();
        assert_eq!(cer.transcript.members.len(), 4);
        assert_eq!(cer.transcript.share_commitments[0].len(), 4);
        let e = cer.refresh_custody().unwrap();
        assert_eq!(e, 1);
        assert_eq!(cer.transcript.custody_epoch, 1);
        let lost = 2u8;
        let node = recover_node(&cer.custody[usize::from(lost)], &[0, 1, 3], &cer.keyset, lost, 0).unwrap();
        assert_eq!(node.public_key(), cer.keyset.member(lost).unwrap());
        // Two helpers are not enough; recovering against the wrong member is refused.
        assert!(recover_node(&cer.custody[usize::from(lost)], &[0, 1], &cer.keyset, lost, 0).is_err());
        assert!(recover_node(&cer.custody[usize::from(lost)], &[0, 1, 3], &cer.keyset, 1, 0).is_err());
        cer.redeal(lost, &mut rng).unwrap();
        assert_eq!(cer.custody[usize::from(lost)].epoch(), 2);
        let again = recover_node(&cer.custody[usize::from(lost)], &[1, 2, 3], &cer.keyset, lost, 0).unwrap();
        assert_eq!(again.public_key(), node.public_key());
    }

    #[test]
    fn policy_validation() {
        let ap = default_approvers(3);
        let mut p = CustodyPolicy::example(3, 2);
        p.validate(3, &ap).unwrap();
        p.tiers[1].approvals = 4;
        assert!(p.validate(3, &ap).is_err());
        let mut p = CustodyPolicy::example(3, 2);
        p.tiers[2].required_roles.push(Role::Executive);
        assert!(p.validate(3, &ap).is_err(), "no executive among 3 default approvers");
        let mut p = CustodyPolicy::example(3, 2);
        p.tiers.swap(0, 1);
        assert!(p.validate(3, &ap).is_err());
        let json = serde_json::to_string(&CustodyPolicy::example(5, 3)).unwrap();
        assert_eq!(serde_json::from_str::<CustodyPolicy>(&json).unwrap(), CustodyPolicy::example(5, 3));
    }
}
