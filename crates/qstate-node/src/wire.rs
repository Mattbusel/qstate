//! Internal API messages (JSON over HTTP on port 9000; never published to the host).
//!
//! The protocol is the one of `examples/distributed_demo.rs`, carried over HTTP: each control
//! message is a POST from the coordinator to a node; the three secret-bearing messages
//! (`CustodyShareMsg`, `RefreshContribMsg`, `RecoveryShareMsg`) go **node to node only**, never
//! through the coordinator and never through the public API.
//!
//! Lab simplification (stated, not hidden): links are plaintext HTTP and the `from` field is
//! trusted as if the link were authenticated, exactly as the demo trusted its channel's `from`.
//! A deployment needs authenticated, encrypted (post-quantum) channels, which are not provided.
//! Every message carries the coordinator's `session` (one per network setup) so stragglers from
//! a previous network are refused.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::{Capability, LatencyConfig};
use crate::secret_hex::SecretHex;

/// The coordinator's address in `from` fields. Node ids are `1..=n` (= Shamir x-coordinates).
pub const COORDINATOR: u8 = 0;

/// Error body of every non-2xx response (internal and public API).
#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Human-readable reason (public data only).
    pub error: String,
}

/// Generic success.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Ack {
    /// Always true.
    pub ok: bool,
}

impl Ack {
    /// `{"ok": true}`.
    pub fn ok() -> Self {
        Ack { ok: true }
    }
}

/// Node -> coordinator: "I exist, reach me here". Repeated as a heartbeat; idempotent.
#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterReq {
    /// Port the node's internal API listens on.
    pub listen_port: u16,
    /// Explicit base URL (`http://host:port`); default: the source IP of this request + `listen_port`.
    pub advertise: Option<String>,
}

/// Coordinator's answer to a registration.
#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterResp {
    /// The base URL the coordinator will use for this node.
    pub url: String,
    /// Registration order (0-based); the first `n` registered nodes form the network.
    pub position: usize,
}

/// Coordinator -> node: wipe all state, become node `id` of a new network, generate a key.
#[derive(Debug, Serialize, Deserialize)]
pub struct SetupReq {
    /// Sender (must be the coordinator).
    pub from: u8,
    /// New session id.
    pub session: u64,
    /// This node's id (1..=n).
    pub id: u8,
    /// Committee size.
    pub n: u8,
    /// Threshold.
    pub t: u8,
    /// Key suite id.
    pub suite: qstate::SignatureSuite,
    /// Ledger chain id (for transaction checks).
    pub chain_id: u64,
    /// Network simulation for this node's outgoing messages.
    pub latency: LatencyConfig,
}

/// Node's freshly generated public key.
#[derive(Debug, Serialize, Deserialize)]
pub struct SetupResp {
    /// Hex of the canonical public-key encoding.
    pub public_key: String,
    /// Key generation time on the node, microseconds.
    pub keygen_us: u64,
}

/// Coordinator -> node: the key set and the peer directory.
#[derive(Debug, Serialize, Deserialize)]
pub struct AnnounceReq {
    /// Sender (coordinator).
    pub from: u8,
    /// Session.
    pub session: u64,
    /// Hex of the key set encoding.
    pub keyset: String,
    /// Node id -> base URL of its internal API.
    pub peers: BTreeMap<u8, String>,
}

/// Coordinator -> node: new network simulation settings.
#[derive(Debug, Serialize, Deserialize)]
pub struct LatencyReq {
    /// Sender (coordinator).
    pub from: u8,
    /// Session.
    pub session: u64,
    /// New settings.
    pub latency: LatencyConfig,
}

/// Coordinator -> node: Shamir-share your seed for custody epoch `epoch` to `participants`.
#[derive(Debug, Serialize, Deserialize)]
pub struct DealReq {
    /// Sender (coordinator).
    pub from: u8,
    /// Session.
    pub session: u64,
    /// Custody epoch of the new sharing.
    pub epoch: u64,
    /// Recipient node ids (every node).
    pub participants: Vec<u8>,
}

/// Node -> node (SECRET): the recipient's custody share of the sender's seed.
#[derive(Debug, Serialize, Deserialize)]
pub struct CustodyShareMsg {
    /// Sender = owner of the shared seed.
    pub from: u8,
    /// Session.
    pub session: u64,
    /// Encoded `qstate::Share`.
    pub share: SecretHex,
}

/// Coordinator -> node: install the custody shares of epoch `epoch` from every participant.
#[derive(Debug, Serialize, Deserialize)]
pub struct FinalizeReq {
    /// Sender (coordinator).
    pub from: u8,
    /// Session.
    pub session: u64,
    /// Custody epoch.
    pub epoch: u64,
    /// Owners whose shares must all be present.
    pub participants: Vec<u8>,
}

/// One published share commitment (salted SHAKE256; the salt stays with the holder).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OwnerCommitment {
    /// Owner of the shared seed.
    pub owner: u8,
    /// Hex of the 32-byte commitment.
    pub commitment: String,
}

/// Node's custody state after a deal or a refresh.
#[derive(Debug, Serialize, Deserialize)]
pub struct CustodyResp {
    /// Custody epoch the node now holds.
    pub epoch: u64,
    /// One commitment per held share.
    pub commitments: Vec<OwnerCommitment>,
    /// Node-side compute time, microseconds.
    pub compute_us: u64,
}

/// Coordinator -> node: refresh round control (`deal`, `validate`, `commit`, `abort`).
#[derive(Debug, Serialize, Deserialize)]
pub struct RefreshReq {
    /// Sender (coordinator).
    pub from: u8,
    /// Session.
    pub session: u64,
    /// Round number.
    pub round: u64,
    /// Custody epoch being refreshed (shares move to `epoch + 1`).
    pub epoch: u64,
    /// Every dealer of this round (all custody-holding alive nodes).
    pub dealers: Vec<u8>,
}

/// One refresh contribution inside a `RefreshContribMsg`.
#[derive(Debug, Serialize, Deserialize)]
pub struct ContribItem {
    /// Owner of the sharing this contribution refreshes.
    pub owner: u8,
    /// Encoded `qstate::proactive::ZeroShare`.
    pub zero_share: SecretHex,
}

/// Node -> node (SECRET): the sender's zero-sharing evaluations for the recipient, one per sharing.
#[derive(Debug, Serialize, Deserialize)]
pub struct RefreshContribMsg {
    /// Sender = dealer.
    pub from: u8,
    /// Session.
    pub session: u64,
    /// Round number.
    pub round: u64,
    /// One item per sharing (owner).
    pub items: Vec<ContribItem>,
}

/// Dealer-side timing of a refresh deal.
#[derive(Debug, Serialize, Deserialize)]
pub struct ComputeResp {
    /// Node-side compute time, microseconds.
    pub compute_us: u64,
}

/// Coordinator -> node: authorize this transaction.
#[derive(Debug, Serialize, Deserialize)]
pub struct SignReq {
    /// Sender (coordinator).
    pub from: u8,
    /// Session.
    pub session: u64,
    /// Request number.
    pub req: u64,
    /// Hex of the transaction encoding.
    pub tx: String,
}

/// A node's authorization.
#[derive(Debug, Serialize, Deserialize)]
pub struct SignResp {
    /// Hex of the `policy::Authorization` encoding.
    pub authorization: String,
    /// Signing time on the node, microseconds.
    pub sign_us: u64,
}

/// Coordinator -> node: message with no payload beyond sender and session.
#[derive(Debug, Serialize, Deserialize)]
pub struct ControlReq {
    /// Sender (coordinator).
    pub from: u8,
    /// Session.
    pub session: u64,
}

/// Coordinator -> node: erase custody material.
#[derive(Debug, Serialize, Deserialize)]
pub struct CustodyDropReq {
    /// Sender (coordinator).
    pub from: u8,
    /// Session.
    pub session: u64,
    /// Also erase the current custody shares and their salts (`false`: only buffered deals and
    /// open refresh rounds, e.g. after a custody deal that failed before any node finalized).
    pub current: bool,
}

/// A prepared key evolution.
#[derive(Debug, Serialize, Deserialize)]
pub struct PrepareResp {
    /// Hex of the `RotationStatement` encoding.
    pub statement: String,
    /// Hex of the next public key.
    pub public_key: String,
    /// Ratchet + keygen time, microseconds.
    pub prepare_us: u64,
}

/// Coordinator -> node: commit to the key set that the ledger accepted.
#[derive(Debug, Serialize, Deserialize)]
pub struct RotateCommitReq {
    /// Sender (coordinator).
    pub from: u8,
    /// Session.
    pub session: u64,
    /// Hex of the new key set.
    pub keyset: String,
}

/// A committed key evolution.
#[derive(Debug, Serialize, Deserialize)]
pub struct CommittedResp {
    /// New key epoch.
    pub epoch: u64,
    /// Hex fingerprint of the new key.
    pub fingerprint: String,
    /// Commit time, microseconds.
    pub commit_us: u64,
}

/// Coordinator -> crashed node: prepare to rebuild your seed from `helpers`' custody shares.
#[derive(Debug, Serialize, Deserialize)]
pub struct RecoverBeginReq {
    /// Sender (coordinator).
    pub from: u8,
    /// Session.
    pub session: u64,
    /// Hex of the current key set (the recovered key must be in it).
    pub keyset: String,
    /// Peer directory (a crashed node lost it).
    pub peers: BTreeMap<u8, String>,
    /// Helper node ids (at least `t`).
    pub helpers: Vec<u8>,
    /// Custody epoch the helpers' shares are at.
    pub custody_epoch: u64,
    /// Helper id -> hex commitment it published for its share of this node's seed.
    pub commitments: BTreeMap<u8, String>,
    /// Identity of the node in this session, for a node that lost its memory outside the crash
    /// API (a restarted process): it no longer knows its id, session, `n`, `t`, suite or chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<NodeIdentity>,
}

/// Session parameters of one node (sent to a node that restarted with blank memory).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeIdentity {
    /// Node id.
    pub id: u8,
    /// `n`.
    pub n: u8,
    /// `t`.
    pub t: u8,
    /// Signature suite.
    pub suite: qstate::SignatureSuite,
    /// Ledger chain id.
    pub chain_id: u64,
    /// Network simulation settings.
    pub latency: LatencyConfig,
}

/// Coordinator -> helper: send your custody share of `owner`'s seed to node `to`.
#[derive(Debug, Serialize, Deserialize)]
pub struct RecoverHelpReq {
    /// Sender (coordinator).
    pub from: u8,
    /// Session.
    pub session: u64,
    /// Owner of the seed.
    pub owner: u8,
    /// Destination; helpers refuse anything but `to == owner`.
    pub to: u8,
}

/// Helper -> recovering node (SECRET): a custody share of the recipient's own seed + its salt.
#[derive(Debug, Serialize, Deserialize)]
pub struct RecoveryShareMsg {
    /// Sender = helper.
    pub from: u8,
    /// Session.
    pub session: u64,
    /// Encoded `qstate::Share`.
    pub share: SecretHex,
    /// The helper's commitment salt for that share (lets the owner check the published commitment).
    pub salt: SecretHex,
}

/// Result of a recovery.
#[derive(Debug, Serialize, Deserialize)]
pub struct RecoveredResp {
    /// Key epoch of the rebuilt key.
    pub epoch: u64,
    /// Hex fingerprint of the rebuilt key.
    pub fingerprint: String,
    /// Shares used (all helpers'; extras beyond `t` are consistency-checked).
    pub shares_used: u8,
    /// Shares whose published commitment was checked and matched.
    pub commitments_checked: u8,
    /// Reconstruct + keygen time, microseconds.
    pub compute_us: u64,
}

/// Coordinator (simulated adversary) -> node: simulated memory read.
#[derive(Debug, Serialize, Deserialize)]
pub struct CompromiseReq {
    /// Sender (coordinator).
    pub from: u8,
    /// Session.
    pub session: u64,
    /// What the adversary reads.
    pub capabilities: Vec<Capability>,
}

/// What a simulated compromise found. PUBLIC METADATA ONLY: the node never ships secret bytes off
/// the machine. In lab mode the adversary copies the secrets in-process instead.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CompromiseResp {
    /// Node id.
    pub node: u8,
    /// False if the node is crashed (its memory holds nothing).
    pub alive: bool,
    /// Key epoch of the node's current signing key (with `read-seed`).
    pub key_epoch: Option<u64>,
    /// Hex fingerprint of that key (with `read-seed`).
    pub key_fingerprint: Option<String>,
    /// Custody epoch of the shares held (with `read-shares`).
    pub custody_epoch: Option<u64>,
    /// Owners whose custody share this node holds (with `read-shares`).
    pub share_owners: Vec<u8>,
    /// Inventory of the node's memory structures (with `memory-snapshot`).
    pub memory: Option<MemoryInventory>,
}

/// Structural inventory of a node's memory: which epochs of which secrets exist right now.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct MemoryInventory {
    /// Key epochs whose seed/key is present (current, plus the prepared next one mid-rotation).
    pub key_epochs_present: Vec<u64>,
    /// Custody epochs whose shares are present (current, plus any undelivered re-deal).
    pub custody_epochs_present: Vec<u64>,
    /// Commitment salts held.
    pub salts_held: usize,
    /// Refresh rounds with buffered contributions.
    pub open_refresh_rounds: usize,
    /// True while a recovery is collecting shares.
    pub recovery_in_progress: bool,
}

/// Per-message-kind traffic counters of one process's internal client.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct KindStats {
    /// Protocol phase the kind belongs to (`tx`, `refresh`, `rotation`, `custody`, ...).
    pub category: String,
    /// Messages delivered.
    pub messages: u64,
    /// Request body bytes on the wire, including resends of dropped attempts.
    pub request_bytes: u64,
    /// Response body bytes.
    pub response_bytes: u64,
    /// Send attempts (>= messages when loss forces retries).
    pub attempts: u64,
    /// Attempts dropped by the loss simulation.
    pub dropped: u64,
    /// Messages that failed (all attempts lost, transport error, or refused).
    pub failed: u64,
}

/// Process resource usage.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ProcessStats {
    /// Process id.
    pub pid: u32,
    /// CPU time consumed by the whole process since start, milliseconds.
    pub cpu_time_ms: u64,
    /// Wall time since this process's metrics started, milliseconds.
    pub wall_ms: u64,
    /// `cpu_time / wall`: average number of busy cores since the process's metrics started (a
    /// lifetime average, not current load; see `cores_busy_recent`).
    pub cores_busy: f64,
    /// Busy cores over the interval since the previous sample of this process (at least 0.5 s
    /// ago), `None` on the first sample.
    #[serde(default)]
    pub cores_busy_recent: Option<f64>,
    /// `cores_busy / logical cores`, 0..=1.
    pub cpu_utilization: f64,
    /// Resident set size, bytes.
    pub rss_bytes: u64,
    /// Highest RSS seen by this process's samples, bytes.
    pub peak_rss_bytes_sampled: u64,
    /// Logical cores of the machine.
    pub logical_cores: usize,
}

/// Node -> coordinator: counters and public state (`GET /internal/v1/stats`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NodeStatsResp {
    /// Node id (0 if unassigned).
    pub id: u8,
    /// Session.
    pub session: u64,
    /// True if crashed.
    pub crashed: bool,
    /// Outgoing traffic by message kind.
    pub traffic: BTreeMap<String, KindStats>,
    /// Resource usage of the node's process.
    pub process: ProcessStats,
}

/// `GET /internal/v1/health` on a node.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NodeHealth {
    /// Always true when the node answers.
    pub ok: bool,
    /// Node id (0 if unassigned).
    pub id: u8,
    /// Session.
    pub session: u64,
    /// True if crashed.
    pub crashed: bool,
    /// Current key epoch, if the node holds a key.
    pub key_epoch: Option<u64>,
    /// Current custody epoch, if the node holds shares.
    pub custody_epoch: Option<u64>,
}
