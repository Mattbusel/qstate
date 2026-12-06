//! Public events: broadcast to SSE subscribers and kept in a ring for replay.
//!
//! Events carry only public data: node ids, epochs, fingerprints, counts, timings, outcomes.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use tokio::sync::broadcast;

use crate::adversary::AssessmentSummary;
use crate::util;

/// Events kept for replay.
pub const RING: usize = 2000;

/// One public event.
#[derive(Clone, Debug, Serialize)]
pub struct Event {
    /// Monotonic sequence number (per coordinator process).
    pub seq: u64,
    /// Unix time, milliseconds.
    pub ts_ms: u64,
    /// What happened.
    #[serde(flatten)]
    pub kind: EventKind,
}

impl Event {
    /// The SSE event name (`type` field).
    pub fn type_name(&self) -> &'static str {
        self.kind.type_name()
    }
}

/// Everything the coordinator reports.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
#[allow(missing_docs)]
pub enum EventKind {
    /// A node process registered (or re-registered) with the coordinator.
    NodeRegistered { url: String, registered: usize },
    /// A network finished setup.
    NetworkReady {
        session: u64,
        nodes: u8,
        threshold: u8,
        suite: String,
        keyset_fingerprint: String,
        member_fingerprints: Vec<String>,
        setup_ms: f64,
    },
    /// Setup failed.
    NetworkError { reason: String },
    /// A reset was requested.
    NetworkReset { nodes: u8, threshold: u8, suite: String },
    /// Custody (re-)deal completed.
    CustodyDealt { custody_epoch: u64, key_epoch: u64, reason: String, latency_ms: f64 },
    /// A custody refresh round completed.
    Refresh {
        round: u64,
        custody_epoch_from: u64,
        custody_epoch_to: u64,
        dealers: Vec<u8>,
        latency_ms: f64,
        max_node_compute_ms: f64,
    },
    /// A refresh tick could not run.
    RefreshSkipped { reason: String },
    /// A refresh round failed and was aborted (no share changed).
    RefreshFailed { round: u64, reason: String },
    /// A key-set rotation completed.
    Rotation {
        key_epoch_from: u64,
        key_epoch_to: u64,
        keyset_fingerprint: String,
        member_fingerprints: Vec<String>,
        signers: Vec<u8>,
        tx_bytes: usize,
        latency_ms: f64,
    },
    /// A due rotation could not run yet.
    RotationDeferred { reason: String },
    /// A rotation failed (nothing committed).
    RotationFailed { reason: String },
    /// A transaction got a verdict (`tx_seq` is the coordinator's transaction sequence number;
    /// `seq` is the event's).
    Tx {
        tx_seq: u64,
        txid: String,
        payload: String,
        outcome: String,
        reason: Option<String>,
        signers: Vec<u8>,
        key_epoch: u64,
        encoded_bytes: usize,
        latency_ms: f64,
    },
    /// A node crashed (simulated: its memory was wiped).
    Crash { node: u8, alive: Vec<u8>, can_sign: bool, can_refresh: bool },
    /// The health probe found a node that lost its memory outside the crash API (restarted
    /// process, wrong session or id): it is treated as crashed from now on.
    NodeLost { node: u8, reason: String, alive: Vec<u8>, can_sign: bool, can_refresh: bool },
    /// A custody deal (initial, re-deal after a rotation or a recovery) failed; `holders` still
    /// hold usable current custody shares and a re-deal is retried.
    CustodyDealFailed { reason: String, holders: Vec<u8>, redeal_pending: bool },
    /// Nodes told to erase custody material they must no longer hold (missed refresh commit,
    /// failed deal). `pending` lists nodes that have not confirmed yet (retried).
    CustodyDropped { nodes: Vec<u8>, pending: Vec<u8>, reason: String },
    /// A recovery attempt finished.
    Recovery {
        node: u8,
        ok: bool,
        key_epoch: Option<u64>,
        fingerprint: Option<String>,
        shares_used: Option<u8>,
        commitments_checked: Option<u8>,
        latency_ms: f64,
        reason: Option<String>,
    },
    /// The simulated adversary compromised a node.
    Compromise {
        label: &'static str,
        node: u8,
        key_epoch_captured: Option<u64>,
        key_fingerprint_captured: Option<String>,
        custody_epoch_captured: Option<u64>,
        share_owners_captured: Vec<u8>,
        assessment: AssessmentSummary,
    },
    /// The adversary gained `t` current signing keys: a signing window opened.
    WindowOpened { label: &'static str, key_epoch: u64, keys_held: Vec<u8> },
    /// A rotation closed the open signing window.
    WindowClosed { label: &'static str, key_epoch: u64, duration_ms: f64, refreshes_during: u64 },
    /// The adversary state was cleared.
    AdversaryReset,
    /// Live configuration changed.
    ConfigChanged { config: serde_json::Value },
    /// A workload started.
    WorkloadStarted { source: String, count: u64, rate_per_s: f64 },
    /// A workload ended.
    WorkloadFinished { submitted: u64, authorized: u64, rejected: u64, failed: u64, wall_ms: f64, stopped: bool },
}

impl EventKind {
    /// Kebab-case type name.
    pub fn type_name(&self) -> &'static str {
        match self {
            EventKind::NodeRegistered { .. } => "node-registered",
            EventKind::NetworkReady { .. } => "network-ready",
            EventKind::NetworkError { .. } => "network-error",
            EventKind::NetworkReset { .. } => "network-reset",
            EventKind::CustodyDealt { .. } => "custody-dealt",
            EventKind::Refresh { .. } => "refresh",
            EventKind::RefreshSkipped { .. } => "refresh-skipped",
            EventKind::RefreshFailed { .. } => "refresh-failed",
            EventKind::Rotation { .. } => "rotation",
            EventKind::RotationDeferred { .. } => "rotation-deferred",
            EventKind::RotationFailed { .. } => "rotation-failed",
            EventKind::Tx { .. } => "tx",
            EventKind::Crash { .. } => "crash",
            EventKind::NodeLost { .. } => "node-lost",
            EventKind::CustodyDealFailed { .. } => "custody-deal-failed",
            EventKind::CustodyDropped { .. } => "custody-dropped",
            EventKind::Recovery { .. } => "recovery",
            EventKind::Compromise { .. } => "compromise",
            EventKind::WindowOpened { .. } => "window-opened",
            EventKind::WindowClosed { .. } => "window-closed",
            EventKind::AdversaryReset => "adversary-reset",
            EventKind::ConfigChanged { .. } => "config-changed",
            EventKind::WorkloadStarted { .. } => "workload-started",
            EventKind::WorkloadFinished { .. } => "workload-finished",
        }
    }
}

/// Broadcast + replay ring.
pub struct EventBus {
    tx: broadcast::Sender<Event>,
    ring: Mutex<VecDeque<Event>>,
    seq: AtomicU64,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    /// Empty bus.
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(4096);
        EventBus { tx, ring: Mutex::new(VecDeque::with_capacity(RING)), seq: AtomicU64::new(0) }
    }

    /// Publish.
    pub fn emit(&self, kind: EventKind) {
        // Sequence numbers are assigned, stored and broadcast under one lock, so subscribers and
        // the replay ring always see them in order.
        let mut r = util::lock(&self.ring);
        let ev = Event { seq: self.seq.fetch_add(1, Ordering::Relaxed) + 1, ts_ms: util::now_ms(), kind };
        if r.len() == RING {
            r.pop_front();
        }
        r.push_back(ev.clone());
        let _ = self.tx.send(ev); // no subscribers is fine
    }

    /// Subscribe to live events.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }

    /// The most recent `n` events, oldest first.
    pub fn recent(&self, n: usize) -> Vec<Event> {
        let r = util::lock(&self.ring);
        r.iter().skip(r.len().saturating_sub(n)).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Variant fields are flattened next to `seq`, `ts_ms` and `type`: none may reuse those names
    /// (a duplicate JSON key is silently resolved differently by different parsers).
    #[test]
    fn flattened_events_have_unique_keys() {
        let bus = EventBus::new();
        bus.emit(EventKind::Tx {
            tx_seq: 7,
            txid: "ab".into(),
            payload: "transfer".into(),
            outcome: "authorized".into(),
            reason: None,
            signers: vec![1, 2],
            key_epoch: 0,
            encoded_bytes: 1,
            latency_ms: 1.0,
        });
        bus.emit(EventKind::Refresh {
            round: 1,
            custody_epoch_from: 0,
            custody_epoch_to: 1,
            dealers: vec![1],
            latency_ms: 0.0,
            max_node_compute_ms: 0.0,
        });
        bus.emit(EventKind::NodeRegistered { url: "http://x".into(), registered: 1 });
        for e in bus.recent(10) {
            let s = serde_json::to_string(&e).unwrap();
            for key in ["\"seq\":", "\"ts_ms\":", "\"type\":"] {
                assert_eq!(s.matches(key).count(), 1, "{key} in {s}");
            }
        }
        let v: serde_json::Value = serde_json::to_value(&bus.recent(10)[0]).unwrap();
        assert_eq!((v["seq"].as_u64(), v["tx_seq"].as_u64(), v["type"].as_str()), (Some(1), Some(7), Some("tx")));
    }
}
