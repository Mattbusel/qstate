//! The `coordinator` role: drives the protocol, owns the synthetic ledger, records metrics and
//! events, hosts the simulated adversary, and serves the public API.
//!
//! The coordinator sees only public data plus control messages: it never receives a custody
//! share, a refresh contribution, a recovery share, a seed or a signing key. (In lab mode the
//! simulated adversary, which lives here, copies node memory in-process; that copy never leaves the
//! adversary and is never serialized.)
//!
//! Concurrency: `proto` is a read/write lock over protocol state. Transactions, refresh rounds and
//! compromises take it shared (signing keys and custody shares are disjoint, so a refresh can run
//! during a transaction); setup, rotation, crash and recovery take it exclusively. Transactions are
//! serialized by `tx_lock` (the ledger needs consecutive nonces), refresh rounds by `refresh_lock`.
//! The ledger lock is always taken last.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use futures_util::StreamExt;
use futures_util::future::join_all;
use futures_util::stream::FuturesUnordered;
use qstate::SignatureSuite;
use qstate::chain::{AccountId, CHAIN_TX_CTX, Effect, Ledger, Payload, SignedTransaction, Transaction};
use qstate::hash::to_hex;
use qstate::keys::{HybridPublicKey, HybridSecretKey};
use qstate::policy::{Authorization, KeySet, KeySetTransition};
use qstate::ratchet::RotationStatement;
use serde::Serialize;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::adversary::{self, Adversary, AdversaryView, AssessmentSummary, Context, SigningProof};
use crate::config::{Capability, LabConfig, SignFanout};
use crate::events::{EventBus, EventKind};
use crate::lab::LabNodes;
use crate::log::Logger;
use crate::metrics::{Metrics, Series};
use crate::net::{Kind, Net};
use crate::util::{self, lock, unhex};
use crate::wire::*;
use crate::workload::WorkloadState;

/// Signed transactions kept for replay experiments.
const SIGNED_KEEP: usize = 64;
/// Transaction records kept.
const TX_KEEP: usize = 1000;
/// Epoch history records kept.
const HISTORY_KEEP: usize = 500;
/// A registration not renewed for this long is stale (nodes re-register every 5 s).
const REGISTRATION_TTL: Duration = Duration::from_secs(30);
/// Refresh rounds failing in a row from which refresh is reported as stalled.
const REFRESH_STALL_ROUNDS: u64 = 3;
/// Period of the node health probe.
const PROBE_PERIOD: Duration = Duration::from_secs(5);

/// Process layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Coordinator + nodes in one process.
    Lab,
    /// Nodes are separate processes (Docker).
    Distributed,
}

/// Error answer of the public API.
#[derive(Debug, Clone)]
pub struct ApiError {
    /// HTTP status.
    pub status: StatusCode,
    /// Reason (public data only).
    pub message: String,
}

impl ApiError {
    /// 400.
    pub fn bad(m: impl Into<String>) -> Self {
        ApiError { status: StatusCode::BAD_REQUEST, message: m.into() }
    }
    /// 404.
    pub fn not_found(m: impl Into<String>) -> Self {
        ApiError { status: StatusCode::NOT_FOUND, message: m.into() }
    }
    /// 409.
    pub fn conflict(m: impl Into<String>) -> Self {
        ApiError { status: StatusCode::CONFLICT, message: m.into() }
    }
    /// 503.
    pub fn unavailable(m: impl Into<String>) -> Self {
        ApiError { status: StatusCode::SERVICE_UNAVAILABLE, message: m.into() }
    }
    /// 500.
    pub fn internal(m: impl Into<String>) -> Self {
        ApiError { status: StatusCode::INTERNAL_SERVER_ERROR, message: m.into() }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.status)
    }
}

impl From<qstate::Error> for ApiError {
    fn from(e: qstate::Error) -> Self {
        ApiError::internal(e.to_string())
    }
}

/// Network lifecycle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "phase", content = "detail")]
pub enum Phase {
    /// Waiting until enough node processes registered.
    WaitingForNodes,
    /// Setup running.
    SettingUp,
    /// Serving.
    Ready,
    /// Setup failed (retried automatically in the background).
    Error(String),
}

/// Liveness of a node as the coordinator sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NodeStatus {
    /// Serving.
    Alive,
    /// Crashed (memory wiped) until recovered.
    Crashed,
}

/// Public view of one node.
#[derive(Clone, Debug, Serialize)]
pub struct NodeInfo {
    /// Node id (1..=n; Shamir x-coordinate; signer index + 1).
    pub id: u8,
    /// Internal API base URL.
    pub url: String,
    /// Alive or crashed.
    pub status: NodeStatus,
    /// Holds current custody shares (false after a crash until the next custody deal).
    pub has_custody: bool,
    /// Key epoch of its signing key.
    pub key_epoch: Option<u64>,
    /// Fingerprint of its current public key.
    pub key_fingerprint: Option<String>,
    /// Custody epoch of its shares.
    pub custody_epoch: Option<u64>,
    /// Authorizations it produced that the coordinator accepted.
    pub signatures: u64,
    /// Signing requests it refused or failed.
    pub refusals: u64,
    /// Times the simulated adversary compromised it.
    pub compromised: u64,
    /// Last error seen talking to it.
    pub last_error: Option<String>,
}

/// One transaction verdict.
#[derive(Clone, Debug, Serialize)]
pub struct TxRecord {
    /// Coordinator sequence number.
    pub seq: u64,
    /// Unix ms.
    pub ts_ms: u64,
    /// Hex `txid` (empty if never built).
    pub txid: String,
    /// `transfer`, `data` or `replay`.
    pub payload: String,
    /// `authorized`, `rejected` (ledger refused) or `failed` (fewer than `t` authorizations).
    pub outcome: String,
    /// Ledger or signing reason when not authorized.
    pub reason: Option<String>,
    /// Signer node ids.
    pub signers: Vec<u8>,
    /// Key set epoch of the transaction.
    pub key_epoch: u64,
    /// Encoded signed-transaction size.
    pub encoded_bytes: usize,
    /// Submission to verdict, ms.
    pub latency_ms: f64,
    /// For replays: the sequence number replayed.
    pub replay_of: Option<u64>,
}

/// One epoch history record.
#[derive(Clone, Debug, Serialize)]
pub struct EpochRecord {
    /// Unix ms.
    pub ts_ms: u64,
    /// `refresh`, `rotation` or `custody-deal`.
    pub kind: &'static str,
    /// Key epoch after the event.
    pub key_epoch: u64,
    /// Custody epoch after the event.
    pub custody_epoch: u64,
    /// Duration, ms.
    pub latency_ms: f64,
}

/// What a transaction should do.
#[derive(Clone, Debug)]
pub enum TxSpec {
    /// Move `amount` units from the treasury to the synthetic payee.
    Transfer {
        /// Units.
        amount: u64,
    },
    /// Record opaque data.
    Data {
        /// Payload (at most 64 KiB).
        bytes: Vec<u8>,
    },
    /// Resubmit an earlier signed transaction unchanged.
    Replay {
        /// Its sequence number.
        seq: u64,
    },
}

struct LedgerState {
    ledger: Ledger,
    treasury: AccountId,
    payee: AccountId,
    signed: VecDeque<(u64, SignedTransaction)>,
}

#[derive(Default)]
struct NetState {
    phase: Option<Phase>,
    session: u64,
    n: u8,
    t: u8,
    suite: Option<SignatureSuite>,
    chain_id: u64,
    nodes: BTreeMap<u8, NodeInfo>,
    keyset: Option<Arc<KeySet>>,
    key_epoch: u64,
    custody_epoch: u64,
    round: u64,
    refreshes_total: u64,
    refreshes_since_rotation: u64,
    rotations: u64,
    members_by_epoch: BTreeMap<u64, Vec<[u8; 32]>>,
    custody_to_key: BTreeMap<u64, u64>,
    /// (owner, holder) -> hex commitment, for the current custody epoch.
    commitments: BTreeMap<(u8, u8), String>,
    redeal_pending: bool,
    /// Next unused custody epoch number for a deal (deals never reuse one, so the shares of a
    /// failed deal can never be mixed with those of its retry).
    next_custody_epoch: u64,
    /// Nodes told to erase custody material they must no longer hold, not confirmed yet.
    drop_pending: BTreeSet<u8>,
    /// Refresh rounds that failed in a row (reset by a completed round).
    refresh_failures_in_row: u64,
    /// Nodes that have not acknowledged the current latency settings.
    latency_unsynced: BTreeSet<u8>,
    req: u64,
    tx_seq: u64,
    sign_rr: usize,
    txs: VecDeque<TxRecord>,
    history: VecDeque<EpochRecord>,
}

impl NetState {
    fn ready(&self) -> Result<(), ApiError> {
        match &self.phase {
            Some(Phase::Ready) => Ok(()),
            Some(Phase::Error(e)) => Err(ApiError::unavailable(format!("network setup failed: {e}"))),
            _ => Err(ApiError::unavailable("network is not ready yet")),
        }
    }

    fn alive(&self) -> Vec<u8> {
        self.nodes.values().filter(|n| n.status == NodeStatus::Alive).map(|n| n.id).collect()
    }

    fn custody_holders(&self) -> Vec<u8> {
        self.nodes.values().filter(|n| n.status == NodeStatus::Alive && n.has_custody).map(|n| n.id).collect()
    }

    fn url(&self, id: u8) -> Result<String, ApiError> {
        self.nodes.get(&id).map(|n| n.url.clone()).ok_or_else(|| ApiError::not_found(format!("no node {id}")))
    }

    fn peers(&self) -> BTreeMap<u8, String> {
        self.nodes.values().map(|n| (n.id, n.url.clone())).collect()
    }

    fn push_history(&mut self, kind: &'static str, latency: Duration) {
        if self.history.len() == HISTORY_KEEP {
            self.history.pop_front();
        }
        self.history.push_back(EpochRecord {
            ts_ms: util::now_ms(),
            kind,
            key_epoch: self.key_epoch,
            custody_epoch: self.custody_epoch,
            latency_ms: util::ms(latency),
        });
    }
}

/// Public view of the network (`GET /api/v1/network`).
#[derive(Clone, Debug, Serialize)]
pub struct NetworkView {
    /// Honesty statement.
    pub notice: &'static str,
    /// Lab or distributed.
    pub mode: Mode,
    /// Lifecycle.
    pub phase: Phase,
    /// Current session id.
    pub session: u64,
    /// `n`.
    pub nodes: u8,
    /// `t`.
    pub threshold: u8,
    /// Suite id.
    pub suite: String,
    /// NIST category claimed by the suite's standards (lower half for hybrids).
    pub nist_category: u8,
    /// Chain id.
    pub chain_id: u64,
    /// Current key set epoch.
    pub key_epoch: u64,
    /// Current custody epoch.
    pub custody_epoch: u64,
    /// Refresh rounds completed.
    pub refreshes_total: u64,
    /// Refresh rounds since the last rotation.
    pub refreshes_since_rotation: u64,
    /// Rotations completed.
    pub rotations: u64,
    /// Hex fingerprint of the current key set.
    pub keyset_fingerprint: Option<String>,
    /// Alive node ids.
    pub alive: Vec<u8>,
    /// Crashed node ids.
    pub crashed: Vec<u8>,
    /// At least `t` alive nodes (transactions can be authorized).
    pub can_sign: bool,
    /// At least `t` alive nodes hold current custody shares (refresh and recovery possible).
    pub can_refresh: bool,
    /// A custody re-deal waits for every node to be alive.
    pub redeal_pending: bool,
    /// Refresh rounds that failed (aborted) in a row.
    pub refresh_failures_in_row: u64,
    /// Refresh keeps failing (3 or more rounds in a row): custody shares are not being refreshed
    /// and the custody window grows until a round completes.
    pub refresh_stalled: bool,
    /// Nodes told to erase stale custody shares (missed refresh commit, failed deal) that have not
    /// confirmed it yet: until they do, those shares can still be read (the one-epoch custody
    /// claim does not hold for them). Retried after every refresh.
    pub stale_custody_nodes: Vec<u8>,
    /// Nodes that have not acknowledged the current latency settings (retried by the probe).
    pub latency_unsynced: Vec<u8>,
    /// Node processes registered with the coordinator and seen in the last 30 s.
    pub registered_processes: usize,
    /// Registrations not renewed for 30 s (gone processes); never selected at setup.
    pub stale_registrations: usize,
}

/// The sentence every report-like view carries (EVAL_DESIGN.md honesty rule 2).
pub const NOTICE: &str = "Experimental research software. Not audited. Not production-certified.";

/// The coordinator.
pub struct Coordinator {
    pub(crate) mode: Mode,
    pub(crate) net: Net,
    pub(crate) log: Logger,
    pub(crate) events: EventBus,
    pub(crate) metrics: Arc<Metrics>,
    cfg: RwLock<LabConfig>,
    /// Registered node processes (URL, last registration), in first-registration order.
    registry: Mutex<Vec<(String, Instant)>>,
    registry_notify: Notify,
    proto: tokio::sync::RwLock<()>,
    tx_lock: tokio::sync::Mutex<()>,
    refresh_lock: tokio::sync::Mutex<()>,
    st: Mutex<NetState>,
    ledger: Arc<tokio::sync::Mutex<Option<LedgerState>>>,
    adversary: Arc<Mutex<Adversary>>,
    pub(crate) workload: Mutex<WorkloadState>,
    lab: Option<Arc<LabNodes>>,
    internal_url: String,
    config_changed: Notify,
    session_counter: AtomicU64,
    background: Mutex<Vec<JoinHandle<()>>>,
    last_deferral: Mutex<Option<String>>,
    /// Evaluation runs started through the API (`qstate-eval` child processes).
    eval: crate::evaljobs::EvalJobs,
    /// Slots for concurrent `/api/v1/events` subscribers.
    pub(crate) sse_slots: Arc<tokio::sync::Semaphore>,
}

/// Owned copy of what an adversary assessment needs: (t, key epoch, member fingerprints by key
/// epoch, custody epoch -> key epoch, suite).
type OwnedContext = (u8, u64, BTreeMap<u64, Vec<[u8; 32]>>, BTreeMap<u64, u64>, SignatureSuite);

fn net_err(what: &str, id: u8, e: impl std::fmt::Display) -> String {
    format!("{what} on node {id}: {e}")
}

impl Coordinator {
    /// A coordinator; `lab` is the in-process node spawner in lab mode.
    pub fn new(mode: Mode, cfg: LabConfig, log: Logger, lab: Option<Arc<LabNodes>>, internal_url: String) -> Arc<Self> {
        let seed = cfg.adversary.seed;
        Arc::new(Coordinator {
            mode,
            net: Net::new(cfg.latency.clone()),
            log,
            events: EventBus::new(),
            metrics: Arc::new(Metrics::new()),
            cfg: RwLock::new(cfg),
            registry: Mutex::new(Vec::new()),
            registry_notify: Notify::new(),
            proto: tokio::sync::RwLock::new(()),
            tx_lock: tokio::sync::Mutex::new(()),
            refresh_lock: tokio::sync::Mutex::new(()),
            st: Mutex::new(NetState { phase: Some(Phase::WaitingForNodes), ..Default::default() }),
            ledger: Arc::new(tokio::sync::Mutex::new(None)),
            adversary: Arc::new(Mutex::new(Adversary::new(seed))),
            workload: Mutex::new(WorkloadState::default()),
            lab,
            internal_url,
            config_changed: Notify::new(),
            session_counter: AtomicU64::new(util::now_ms()),
            background: Mutex::new(Vec::new()),
            last_deferral: Mutex::new(None),
            eval: crate::evaljobs::EvalJobs::default(),
            sse_slots: Arc::new(tokio::sync::Semaphore::new(crate::api::MAX_SSE_SUBSCRIBERS)),
        })
    }

    /// TEST HOOK: the next `calls` messages of `kind` sent by the coordinator are lost (see
    /// [`Net::inject_loss`]). Regression tests use it to fail one exact protocol step.
    #[doc(hidden)]
    pub fn inject_loss(&self, kind: Kind, calls: u32) {
        self.net.inject_loss(kind, calls);
    }

    /// Evaluation runs started through the API (settings: reports directory, qstate-eval binary).
    pub fn eval_jobs(&self) -> &crate::evaljobs::EvalJobs {
        &self.eval
    }

    /// Serve the public and internal APIs and start the background loops (setup when enough nodes
    /// registered, timed refresh). Returns the server tasks.
    pub fn serve(self: Arc<Self>, public: TcpListener, internal: TcpListener) -> Vec<JoinHandle<()>> {
        let public_app = crate::api::router(self.clone());
        let internal_app = crate::api::internal_router(self.clone());
        let a = tokio::spawn(async move {
            let _ = axum::serve(public, public_app).await;
        });
        let b = tokio::spawn(async move {
            let _ = axum::serve(internal, internal_app.into_make_service_with_connect_info::<SocketAddr>()).await;
        });
        let c = tokio::spawn(self.clone().startup_loop());
        let d = tokio::spawn(self.clone().refresh_loop());
        let e = tokio::spawn(self.clone().probe_loop());
        lock(&self.background).extend([c, d, e]);
        vec![a, b]
    }

    /// Abort the background loops (setup watcher, refresh timer, workload) and kill a running
    /// evaluation child process.
    pub fn stop_background(&self) {
        for t in lock(&self.background).drain(..) {
            t.abort();
        }
        crate::workload::stop(self);
        self.eval.kill();
    }

    /// Current configuration.
    pub fn config(&self) -> LabConfig {
        util::read(&self.cfg).clone()
    }

    /// Lab or distributed.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    // -----------------------------------------------------------------------------------------
    // Registration and setup
    // -----------------------------------------------------------------------------------------

    /// Internal API: a node process registered (idempotent).
    pub(crate) fn register(&self, url: String) -> RegisterResp {
        let (position, new, total) = {
            let mut reg = lock(&self.registry);
            match reg.iter().position(|(u, _)| *u == url) {
                Some(p) => {
                    reg[p].1 = Instant::now();
                    (p, false, reg.len())
                }
                None => {
                    reg.push((url.clone(), Instant::now()));
                    (reg.len() - 1, true, reg.len())
                }
            }
        };
        if new {
            self.log.info(format!("node process registered: {url} ({total} registered)"));
            self.events.emit(EventKind::NodeRegistered { url: url.clone(), registered: total });
            self.registry_notify.notify_waiters();
        }
        RegisterResp { url, position }
    }

    /// Registered processes seen within [`REGISTRATION_TTL`], in registration order.
    fn registered(&self) -> Vec<String> {
        lock(&self.registry)
            .iter()
            .filter(|(_, seen)| seen.elapsed() < REGISTRATION_TTL)
            .map(|(u, _)| u.clone())
            .collect()
    }

    /// Of `candidates`, the ones whose internal API answers a health probe now (concurrently,
    /// outside the network simulation), in the given order.
    async fn healthy(&self, candidates: &[String]) -> Vec<String> {
        let probes = join_all(candidates.iter().map(|url| async move {
            (url.clone(), self.net.call_control::<_, NodeHealth>(Kind::Health, url, &()).await.is_ok())
        }))
        .await;
        probes.into_iter().filter(|(_, ok)| *ok).map(|(u, _)| u).collect()
    }

    async fn wait_for_nodes(&self, n: usize, timeout: Duration) -> Result<Vec<String>, ApiError> {
        let deadline = Instant::now() + timeout;
        loop {
            let notified = self.registry_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let reg = self.registered();
            if reg.len() >= n {
                return Ok(reg);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ApiError::unavailable(format!("{} of {n} node processes registered", reg.len())));
            }
            let _ = tokio::time::timeout(left.min(Duration::from_millis(500)), notified).await;
        }
    }

    fn next_session(&self) -> u64 {
        let now = util::now_ms();
        let prev = self.session_counter.load(Ordering::Relaxed);
        let s = now.max(prev + 1);
        self.session_counter.store(s, Ordering::Relaxed);
        s
    }

    async fn startup_loop(self: Arc<Self>) {
        let mut last_attempt: Option<Instant> = None;
        loop {
            let phase = lock(&self.st).phase.clone();
            let retry_error = matches!(phase, Some(Phase::Error(_)))
                && last_attempt.is_none_or(|t| t.elapsed() > Duration::from_secs(5));
            // Lab mode sets itself up (Lab::start, reset); this loop serves distributed mode.
            if self.lab.is_none() && (matches!(phase, Some(Phase::WaitingForNodes)) || retry_error) {
                let n = self.config().network.nodes as usize;
                if self.registered().len() >= n {
                    last_attempt = Some(Instant::now());
                    if let Err(e) = self.setup().await {
                        self.log.info(format!("setup failed: {e}"));
                    }
                }
            }
            let notified = self.registry_notify.notified();
            let _ = tokio::time::timeout(Duration::from_secs(2), notified).await;
        }
    }

    /// Set up a fresh network from the current configuration: select `n` node processes, have each
    /// generate a key, build the key set and the ledger accounts, deal custody.
    pub async fn setup(self: &Arc<Self>) -> Result<(), ApiError> {
        let _w = self.proto.write().await;
        let r = self.setup_locked().await;
        if let Err(e) = &r {
            lock(&self.st).phase = Some(Phase::Error(e.message.clone()));
            self.events.emit(EventKind::NetworkError { reason: e.message.clone() });
        }
        r
    }

    async fn setup_locked(self: &Arc<Self>) -> Result<(), ApiError> {
        let cfg = self.config();
        let (n, t, suite, chain_id) =
            (cfg.network.nodes, cfg.network.threshold, cfg.network.suite, cfg.network.chain_id);
        let t0 = Instant::now();
        if let Some(lab) = &self.lab {
            lab.ensure(n, &self.internal_url).await.map_err(ApiError::internal)?;
        }
        let wait = if self.lab.is_some() { Duration::from_secs(30) } else { Duration::from_secs(5) };
        let mut registered = self.wait_for_nodes(n as usize, wait).await?;
        if let Some(lab) = &self.lab {
            // Lab node i (as named in the logs) becomes node id i.
            lab.order_by_spawn(&mut registered);
        }
        // A registered process may be gone for good (container recreated, scaled away, killed):
        // pick the first `n` that answer, so a dead registration cannot block every setup.
        let answering = self.healthy(&registered).await;
        if answering.len() < n as usize {
            return Err(ApiError::unavailable(format!(
                "{} of {} registered node processes answer a health probe; need {n}",
                answering.len(),
                registered.len()
            )));
        }
        let registered = answering;
        let session = self.next_session();
        {
            let mut st = lock(&self.st);
            *st = NetState {
                phase: Some(Phase::SettingUp),
                session,
                n,
                t,
                suite: Some(suite),
                chain_id,
                ..Default::default()
            };
        }
        *self.ledger.lock().await = None;
        self.metrics.reset();
        self.net.reset_stats();
        self.net.set_latency(cfg.latency.clone());
        *lock(&self.adversary) = Adversary::new(cfg.adversary.seed);
        self.log.info(format!("setting up session {session}: n={n} t={t} suite={suite}"));

        let (selected, extra) = registered.split_at(n as usize);
        for url in extra {
            let _ = self.net.call::<_, Ack>(Kind::Reset, url, &ControlReq { from: COORDINATOR, session }).await;
        }
        let futs = selected.iter().enumerate().map(|(i, url)| {
            let req = SetupReq {
                from: COORDINATOR,
                session,
                id: i as u8 + 1,
                n,
                t,
                suite,
                chain_id,
                latency: cfg.latency.clone(),
            };
            async move { self.net.call::<_, SetupResp>(Kind::Setup, url, &req).await }
        });
        let mut members = Vec::with_capacity(n as usize);
        for (i, r) in join_all(futs).await.into_iter().enumerate() {
            let r = r.map_err(|e| ApiError::internal(net_err("setup", i as u8 + 1, e)))?;
            self.metrics.record_us(Series::Keygen, r.keygen_us);
            let pk = HybridPublicKey::from_bytes(&unhex(&r.public_key, "public key").map_err(ApiError::internal)?)?;
            if pk.suite() != suite {
                return Err(ApiError::internal(format!(
                    "node {} generated a {} key, expected {suite}",
                    i + 1,
                    pk.suite()
                )));
            }
            members.push(pk);
        }
        let fps: Vec<[u8; 32]> = members.iter().map(|m| m.fingerprint()).collect();
        let keyset = KeySet::new(0, t, members)?;
        let peers: BTreeMap<u8, String> = selected.iter().enumerate().map(|(i, u)| (i as u8 + 1, u.clone())).collect();
        let ks_hex = to_hex(&keyset.to_bytes());
        let futs = peers.iter().map(|(&id, url)| {
            let req = AnnounceReq { from: COORDINATOR, session, keyset: ks_hex.clone(), peers: peers.clone() };
            async move { (id, self.net.call::<_, Ack>(Kind::Announce, url, &req).await) }
        });
        for (id, r) in join_all(futs).await {
            r.map_err(|e| ApiError::internal(net_err("announce", id, e)))?;
        }

        // Synthetic ledger: the network's treasury account and one payee.
        let mut ledger = Ledger::new(chain_id);
        let treasury = ledger
            .create_account(keyset.clone(), cfg.network.initial_balance)
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let payee_pk =
            tokio::task::spawn_blocking(move || HybridSecretKey::generate(suite).map(|k| k.public_key().clone()))
                .await
                .map_err(|e| ApiError::internal(e.to_string()))??;
        let payee = ledger
            .create_account(KeySet::new(0, 1, vec![payee_pk])?, 0)
            .map_err(|e| ApiError::internal(e.to_string()))?;
        *self.ledger.lock().await = Some(LedgerState { ledger, treasury, payee, signed: VecDeque::new() });

        {
            let mut st = lock(&self.st);
            st.nodes = peers
                .iter()
                .map(|(&id, url)| {
                    (
                        id,
                        NodeInfo {
                            id,
                            url: url.clone(),
                            status: NodeStatus::Alive,
                            has_custody: false,
                            key_epoch: Some(0),
                            key_fingerprint: Some(to_hex(&fps[id as usize - 1])),
                            custody_epoch: None,
                            signatures: 0,
                            refusals: 0,
                            compromised: 0,
                            last_error: None,
                        },
                    )
                })
                .collect();
            st.members_by_epoch.insert(0, fps.clone());
            st.keyset = Some(Arc::new(keyset));
        }
        self.deal_custody_locked("initial deal", false).await?;
        let (ks_fp, setup_ms) = {
            let mut st = lock(&self.st);
            st.phase = Some(Phase::Ready);
            (st.keyset.as_ref().map(|k| to_hex(&k.fingerprint())).unwrap_or_default(), util::ms(t0.elapsed()))
        };
        self.log.info(format!("network ready (session {session}) in {setup_ms:.1} ms"));
        self.events.emit(EventKind::NetworkReady {
            session,
            nodes: n,
            threshold: t,
            suite: suite.id(),
            keyset_fingerprint: ks_fp,
            member_fingerprints: fps.iter().map(|f| to_hex(f)).collect(),
            setup_ms,
        });
        Ok(())
    }

    /// Every node re-shares its current seed at a fresh custody epoch (caller holds `proto` write).
    ///
    /// On failure the custody state stays consistent and the failure is visible:
    /// * a node failed before any node finalized: every node keeps its current sharing; the
    ///   buffered deal shares are dropped. If `current_is_stale` (the seeds were just rotated, so
    ///   the current sharing is of erased seeds and useless for recovery), the current sharing is
    ///   dropped too and nobody holds custody until a re-deal succeeds;
    /// * some nodes finalized: they hold the new sharing (and erased the old one); the others are
    ///   told to erase what they hold and are left out of custody.
    ///
    /// Either way `redeal_pending` is set and the re-deal is retried after every refresh.
    async fn deal_custody_locked(&self, reason: &str, current_is_stale: bool) -> Result<(), ApiError> {
        let (session, nodes, key_epoch, epoch) = {
            let mut st = lock(&self.st);
            if st.nodes.values().any(|n| n.status != NodeStatus::Alive) {
                st.redeal_pending = true;
                return Err(ApiError::conflict("custody deal needs every node alive"));
            }
            let epoch = st.next_custody_epoch.max(st.custody_epoch);
            st.next_custody_epoch = epoch + 1;
            (st.session, st.peers(), st.key_epoch, epoch)
        };
        let participants: Vec<u8> = nodes.keys().copied().collect();
        let t0 = Instant::now();
        let futs = nodes.iter().map(|(&id, url)| {
            let req = DealReq { from: COORDINATOR, session, epoch, participants: participants.clone() };
            async move { (id, self.net.call::<_, Ack>(Kind::CustodyDeal, url, &req).await) }
        });
        let mut deal_error = None;
        for (id, r) in join_all(futs).await {
            if let Err(e) = r {
                deal_error = deal_error.or(Some(net_err("custody deal", id, e)));
            }
        }
        if let Some(reason) = deal_error {
            // Nobody finalized: current sharings are intact (unless they are of rotated seeds).
            let all: Vec<u8> = nodes.keys().copied().collect();
            let holders = {
                let mut st = lock(&self.st);
                st.redeal_pending = true;
                if current_is_stale {
                    for n in st.nodes.values_mut() {
                        n.has_custody = false;
                        n.custody_epoch = None;
                    }
                    st.commitments.clear();
                }
                st.custody_holders()
            };
            self.drop_custody(&all, current_is_stale, "custody deal failed before any node finalized").await;
            self.events.emit(EventKind::CustodyDealFailed { reason: reason.clone(), holders, redeal_pending: true });
            return Err(ApiError::internal(reason));
        }
        let futs = nodes.iter().map(|(&id, url)| {
            let req = FinalizeReq { from: COORDINATOR, session, epoch, participants: participants.clone() };
            async move { (id, self.net.call::<_, CustodyResp>(Kind::CustodyFinalize, url, &req).await) }
        });
        let mut commitments = BTreeMap::new();
        let mut failed = Vec::new();
        let mut first_error = None;
        for (id, r) in join_all(futs).await {
            match r {
                Ok(r) => {
                    for c in r.commitments {
                        commitments.insert((c.owner, id), c.commitment);
                    }
                }
                Err(e) => {
                    first_error = first_error.or(Some(net_err("custody finalize", id, &e)));
                    failed.push((id, e.to_string()));
                }
            }
        }
        let latency = t0.elapsed();
        let holders = {
            let mut st = lock(&self.st);
            st.custody_epoch = epoch;
            st.custody_to_key.insert(epoch, key_epoch);
            st.commitments = commitments;
            st.redeal_pending = !failed.is_empty();
            for n in st.nodes.values_mut() {
                n.has_custody = true;
                n.custody_epoch = Some(epoch);
            }
            for (id, e) in &failed {
                if let Some(n) = st.nodes.get_mut(id) {
                    n.has_custody = false;
                    n.custody_epoch = None;
                    n.last_error = Some(e.clone());
                }
            }
            if failed.is_empty() {
                st.push_history("custody-deal", latency);
            }
            st.custody_holders()
        };
        if let Some(reason) = first_error {
            let ids: Vec<u8> = failed.iter().map(|(id, _)| *id).collect();
            self.drop_custody(&ids, true, "did not finalize the custody deal").await;
            self.events.emit(EventKind::CustodyDealFailed { reason: reason.clone(), holders, redeal_pending: true });
            return Err(ApiError::internal(reason));
        }
        self.metrics.record(Series::CustodyDeal, latency);
        self.events.emit(EventKind::CustodyDealt {
            custody_epoch: epoch,
            key_epoch,
            reason: reason.into(),
            latency_ms: util::ms(latency),
        });
        Ok(())
    }

    /// Tell `ids` to erase custody material: buffered deals and refresh rounds, and with `current`
    /// their current shares and salts. A node that does not confirm stays in `drop_pending`
    /// (reported as a stale custody holder) and is retried by [`Coordinator::maintain_custody`].
    async fn drop_custody(&self, ids: &[u8], current: bool, reason: &str) {
        if ids.is_empty() {
            return;
        }
        let (session, urls) = {
            let st = lock(&self.st);
            (st.session, ids.iter().filter_map(|id| st.nodes.get(id).map(|n| (*id, n.url.clone()))).collect::<Vec<_>>())
        };
        let results = join_all(urls.iter().map(|(id, url)| async move {
            let req = CustodyDropReq { from: COORDINATOR, session, current };
            (*id, self.net.call::<_, Ack>(Kind::CustodyDrop, url, &req).await)
        }))
        .await;
        let pending = {
            let mut st = lock(&self.st);
            for (id, r) in &results {
                match r {
                    Ok(_) => {
                        st.drop_pending.remove(id);
                    }
                    Err(e) => {
                        // Only current shares matter for the custody claim; buffered material of a
                        // failed deal is not counted as stale custody.
                        if current {
                            st.drop_pending.insert(*id);
                        }
                        if let Some(n) = st.nodes.get_mut(id) {
                            n.last_error = Some(net_err("custody drop", *id, e));
                        }
                    }
                }
            }
            st.drop_pending.iter().copied().collect::<Vec<u8>>()
        };
        if current || !pending.is_empty() {
            self.events.emit(EventKind::CustodyDropped { nodes: ids.to_vec(), pending, reason: reason.into() });
        }
    }

    /// Custody housekeeping after every refresh attempt (whether or not the round ran): retry
    /// unconfirmed erasures of stale custody shares, then a pending re-deal once every node is
    /// alive.
    async fn maintain_custody(&self) {
        let pending: Vec<u8> = lock(&self.st).drop_pending.iter().copied().collect();
        if !pending.is_empty() {
            let _p = self.proto.read().await;
            self.drop_custody(&pending, true, "retry: erase stale custody shares").await;
        }
        let (redeal, all_alive, ready) = {
            let st = lock(&self.st);
            (st.redeal_pending, st.nodes.values().all(|n| n.status == NodeStatus::Alive), st.ready().is_ok())
        };
        if redeal && all_alive && ready {
            let _w = self.proto.write().await;
            let still = lock(&self.st).redeal_pending;
            if still && let Err(e) = self.deal_custody_locked("pending re-deal", false).await {
                self.log.info(format!("pending custody re-deal failed: {e}"));
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Refresh and rotation
    // -----------------------------------------------------------------------------------------

    async fn refresh_loop(self: Arc<Self>) {
        let mut next: Option<Instant> = None;
        loop {
            let notified = self.config_changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let interval = self.config().network.refresh_interval_ms;
            if interval == 0 {
                next = None;
                let _ = tokio::time::timeout(Duration::from_millis(500), notified).await;
                continue;
            }
            let period = Duration::from_millis(interval);
            let now = Instant::now();
            let due = *next.get_or_insert(now + period);
            if due > now {
                tokio::select! {
                    _ = tokio::time::sleep(due - now) => {}
                    _ = notified.as_mut() => { next = None; continue; }
                }
            }
            // Ticks every `period`; a round that overruns the next tick makes the following one
            // start late (no burst of catch-up rounds).
            let now = Instant::now();
            next = Some(if now > due + period { now + period } else { due + period });
            if lock(&self.st).ready().is_ok() {
                let _ = self.refresh("timer").await;
            }
        }
    }

    /// Run one custody refresh round, then a scheduled rotation, automatic compromise, or pending
    /// re-deal if due.
    pub async fn refresh(self: &Arc<Self>, trigger: &str) -> Result<Value, ApiError> {
        let outcome = {
            let _r = self.refresh_lock.lock().await;
            let _p = self.proto.read().await;
            self.refresh_round().await
        };
        if let Err(e) = &outcome {
            self.log.info(format!("refresh ({trigger}) did not run: {}", e.message));
            // A node that lost its memory outside the crash API makes every round fail.
            self.probe_nodes().await;
        }
        self.maintain_custody().await;
        if outcome.is_ok() {
            self.after_refresh().await;
        }
        self.prune_epoch_maps();
        outcome
    }

    async fn refresh_round(&self) -> Result<Value, ApiError> {
        let (session, round, epoch, dealers, urls) = {
            let mut st = lock(&self.st);
            st.ready()?;
            let dealers = st.custody_holders();
            if dealers.len() < st.t as usize {
                let reason = format!(
                    "only {} alive nodes hold current custody shares (dealers {:?}); a refresh needs t = {}",
                    dealers.len(),
                    dealers,
                    st.t
                );
                drop(st);
                self.metrics.count("refresh_skipped");
                self.events.emit(EventKind::RefreshSkipped { reason: reason.clone() });
                return Err(ApiError::conflict(reason));
            }
            st.round += 1;
            let urls: Vec<(u8, String)> = dealers.iter().map(|&d| (d, st.nodes[&d].url.clone())).collect();
            (st.session, st.round, st.custody_epoch, dealers, urls)
        };
        let req = |_: u8| RefreshReq { from: COORDINATOR, session, round, epoch, dealers: dealers.clone() };
        let t0 = Instant::now();
        let fail = |stage: &str, id: u8, e: &dyn std::fmt::Display| format!("{stage} on node {id}: {e}");

        let deal = join_all(urls.iter().map(|(id, url)| {
            let r = req(*id);
            async move { (*id, self.net.call::<_, ComputeResp>(Kind::RefreshDeal, url, &r).await) }
        }))
        .await;
        // Per-node compute of the round (deal + commit; validation reports no time).
        let mut node_compute: BTreeMap<u8, u64> = BTreeMap::new();
        let mut error = None;
        for (id, r) in deal {
            match r {
                Ok(c) => *node_compute.entry(id).or_default() += c.compute_us,
                Err(e) => error = error.or(Some(fail("deal", id, &e))),
            }
        }
        if error.is_none() {
            let v = join_all(urls.iter().map(|(id, url)| {
                let r = req(*id);
                async move { (*id, self.net.call::<_, Ack>(Kind::RefreshValidate, url, &r).await) }
            }))
            .await;
            for (id, r) in v {
                if let Err(e) = r {
                    error = error.or(Some(fail("validate", id, &e)));
                }
            }
        }
        if let Some(reason) = error {
            join_all(urls.iter().map(|(id, url)| {
                let r = req(*id);
                async move { self.net.call::<_, Ack>(Kind::RefreshAbort, url, &r).await }
            }))
            .await;
            self.metrics.count("refresh_failed");
            lock(&self.st).refresh_failures_in_row += 1;
            self.events.emit(EventKind::RefreshFailed { round, reason: reason.clone() });
            return Err(ApiError::conflict(format!("refresh round {round} aborted (no share changed): {reason}")));
        }
        let commits = join_all(urls.iter().map(|(id, url)| {
            let r = req(*id);
            async move { (*id, self.net.call::<_, CustodyResp>(Kind::RefreshCommit, url, &r).await) }
        }))
        .await;
        let latency = t0.elapsed();
        let mut commitments = BTreeMap::new();
        let mut stale = Vec::new();
        for (id, r) in commits {
            match r {
                Ok(c) => {
                    *node_compute.entry(id).or_default() += c.compute_us;
                    for oc in c.commitments {
                        commitments.insert((oc.owner, id), oc.commitment);
                    }
                }
                Err(e) => stale.push((id, e.to_string())),
            }
        }
        let max_compute = node_compute.values().copied().max().unwrap_or(0);
        let new_epoch = epoch + 1;
        {
            let mut st = lock(&self.st);
            st.custody_epoch = new_epoch;
            st.next_custody_epoch = st.next_custody_epoch.max(new_epoch + 1);
            // A refresh re-randomizes the sharing; it does not change which seeds are shared. Carry
            // the sharing's own key epoch forward (after a rotation whose re-deal failed, the
            // sharing is still of the previous key epoch's seeds).
            let ke = st.custody_to_key.get(&epoch).copied().unwrap_or(st.key_epoch);
            st.custody_to_key.insert(new_epoch, ke);
            st.commitments = commitments;
            st.refresh_failures_in_row = 0;
            for &d in &dealers {
                if let Some(n) = st.nodes.get_mut(&d) {
                    n.custody_epoch = Some(new_epoch);
                }
            }
            for (id, e) in &stale {
                // Validated but did not commit (message lost): it still holds the old shares, which
                // combine with shares read in the old epoch. It is told to erase them below and
                // is left out of custody until the next re-deal.
                if let Some(n) = st.nodes.get_mut(id) {
                    n.has_custody = false;
                    n.custody_epoch = None;
                    n.last_error = Some(e.clone());
                }
                st.commitments.retain(|(_, h), _| h != id);
                st.drop_pending.insert(*id);
                st.redeal_pending = true;
            }
            st.refreshes_total += 1;
            st.refreshes_since_rotation += 1;
            st.push_history("refresh", latency);
        }
        if !stale.is_empty() {
            let ids: Vec<u8> = stale.iter().map(|(id, _)| *id).collect();
            self.drop_custody(&ids, true, "missed the refresh commit; old-epoch shares must not survive").await;
        }
        self.metrics.record(Series::RefreshRound, latency);
        self.metrics.record_us(Series::RefreshNodeCompute, max_compute);
        self.metrics.count("refresh_rounds");
        self.events.emit(EventKind::Refresh {
            round,
            custody_epoch_from: epoch,
            custody_epoch_to: new_epoch,
            dealers: dealers.clone(),
            latency_ms: util::ms(latency),
            max_node_compute_ms: max_compute as f64 / 1000.0,
        });
        Ok(serde_json::json!({
            "round": round,
            "custody_epoch_from": epoch,
            "custody_epoch_to": new_epoch,
            "dealers": dealers,
            "latency_ms": util::ms(latency),
            "stale_nodes": stale.iter().map(|(id, _)| id).collect::<Vec<_>>(),
        }))
    }

    async fn after_refresh(self: &Arc<Self>) {
        let cfg = self.config();
        let (due, total) = {
            let st = lock(&self.st);
            let every = cfg.network.rotation_every_refreshes;
            (every > 0 && st.refreshes_since_rotation >= every, st.refreshes_total)
        };
        if due {
            let _ = self.rotate("scheduled").await;
        }
        let every = cfg.adversary.auto_every_refreshes;
        if every > 0 && total % every == 0 {
            let (alive, n) = {
                let st = lock(&self.st);
                (st.alive(), st.n)
            };
            let targets = lock(&self.adversary).pick_targets(&cfg.adversary, &alive, n);
            for id in targets {
                if let Err(e) = self.compromise(id, None).await {
                    self.log.info(format!("automatic compromise of node {id} failed: {e}"));
                }
            }
        }
    }

    /// Key-set rotation: every node ratchets its key with fresh entropy, `t` current keys endorse
    /// the transition on the ledger, nodes commit (erasing old keys), custody is re-dealt.
    pub async fn rotate(self: &Arc<Self>, reason: &str) -> Result<Value, ApiError> {
        let _w = self.proto.write().await;
        let r = self.rotate_locked(reason).await;
        match &r {
            Err(e) if e.status == StatusCode::CONFLICT => {
                // A due rotation is retried after every refresh: report a deferral once per reason.
                self.metrics.count("rotations_deferred");
                let mut last = lock(&self.last_deferral);
                if last.as_deref() != Some(e.message.as_str()) {
                    *last = Some(e.message.clone());
                    drop(last);
                    self.events.emit(EventKind::RotationDeferred { reason: e.message.clone() });
                    self.log.info(format!("rotation ({reason}) deferred: {}", e.message));
                }
            }
            Err(e) => {
                self.metrics.count("rotations_failed");
                self.events.emit(EventKind::RotationFailed { reason: e.message.clone() });
                self.log.info(format!("rotation ({reason}) failed: {}", e.message));
            }
            Ok(_) => *lock(&self.last_deferral) = None,
        }
        r
    }

    async fn rotate_locked(self: &Arc<Self>, _reason: &str) -> Result<Value, ApiError> {
        let (session, nodes, current) = {
            let st = lock(&self.st);
            st.ready()?;
            let down: Vec<u8> = st.nodes.values().filter(|n| n.status != NodeStatus::Alive).map(|n| n.id).collect();
            if !down.is_empty() {
                return Err(ApiError::conflict(format!(
                    "rotation needs every node alive (every member's key is replaced); nodes {down:?} are down"
                )));
            }
            if st.redeal_pending {
                return Err(ApiError::conflict("rotation waits for the pending custody re-deal"));
            }
            (st.session, st.peers(), st.keyset.clone().ok_or_else(|| ApiError::internal("no key set"))?)
        };
        let t0 = Instant::now();
        let prepared = join_all(nodes.iter().map(|(&id, url)| async move {
            (
                id,
                self.net
                    .call::<_, PrepareResp>(Kind::RotatePrepare, url, &ControlReq { from: COORDINATOR, session })
                    .await,
            )
        }))
        .await;
        let mut statements = Vec::new();
        let mut new_keys = Vec::new();
        for (id, r) in prepared {
            let parsed = r.map_err(|e| net_err("rotate prepare", id, e)).and_then(|p| {
                let st =
                    RotationStatement::from_bytes(&unhex(&p.statement, "statement")?).map_err(|e| e.to_string())?;
                let pk =
                    HybridPublicKey::from_bytes(&unhex(&p.public_key, "public key")?).map_err(|e| e.to_string())?;
                Ok((st, pk))
            });
            match parsed {
                Ok((s, pk)) => {
                    statements.push(s);
                    new_keys.push(pk);
                }
                Err(e) => {
                    self.abort_rotation(session, &nodes).await;
                    return Err(ApiError::internal(e));
                }
            }
        }
        let transition = match KeySetTransition::from_rotations(&current, &statements, new_keys) {
            Ok(tr) => tr,
            Err(e) => {
                self.abort_rotation(session, &nodes).await;
                return Err(ApiError::internal(format!("rotation statements rejected: {e}")));
            }
        };
        let next = transition.new_keyset().clone();
        let old_epoch = current.epoch();

        // The rotation is an ordinary ledger transaction signed by t CURRENT keys.
        let mut guard = self.ledger.clone().lock_owned().await;
        let ls = guard.as_mut().ok_or_else(|| ApiError::internal("no ledger"))?;
        let acct = ls.ledger.account(&ls.treasury).ok_or_else(|| ApiError::internal("no treasury"))?;
        let tx = Transaction {
            chain_id: ls.ledger.chain_id(),
            account: ls.treasury,
            nonce: acct.nonce(),
            epoch: acct.epoch(),
            expiry_height: ls.ledger.height() + 100,
            payload: Payload::RotateKeySet(transition),
        };
        let signers: Vec<(u8, String)> = nodes.iter().map(|(&i, u)| (i, u.clone())).collect();
        let (auths, signer_ids) = match self.collect_authorizations(Kind::RotateSign, &current, &tx, &signers).await {
            Ok(a) => a,
            Err(e) => {
                drop(guard);
                self.abort_rotation(session, &nodes).await;
                return Err(ApiError::internal(format!("rotation not authorized: {e}")));
            }
        };
        let stx = SignedTransaction::new(tx, auths);
        let tx_bytes = stx.encoded_len();
        let (guard, applied) = tokio::task::spawn_blocking(move || {
            let mut g = guard;
            let ls = g.as_mut().expect("ledger present");
            let r = ls.ledger.apply(&stx);
            if r.is_ok() {
                let _ = ls.ledger.advance_height(1);
            }
            (g, r)
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
        drop(guard);
        match applied {
            Ok(receipt) => {
                if !matches!(receipt.effect, Effect::KeySetRotated { .. }) {
                    self.abort_rotation(session, &nodes).await;
                    return Err(ApiError::internal("rotation transaction had another effect"));
                }
            }
            Err(e) => {
                self.abort_rotation(session, &nodes).await;
                return Err(ApiError::internal(format!("ledger rejected the rotation: {e}")));
            }
        }
        let ks_hex = to_hex(&next.to_bytes());
        let commits = join_all(nodes.iter().map(|(&id, url)| {
            let req = RotateCommitReq { from: COORDINATOR, session, keyset: ks_hex.clone() };
            async move { (id, self.net.call::<_, CommittedResp>(Kind::RotateCommit, url, &req).await) }
        }))
        .await;
        let new_fps: Vec<[u8; 32]> = next.members().iter().map(|m| m.fingerprint()).collect();
        for (id, r) in &commits {
            let ok = matches!(r, Ok(c) if c.fingerprint == to_hex(&new_fps[*id as usize - 1]));
            if !ok {
                let msg =
                    format!("node {id} did not commit the rotated key; the ledger already moved on, reset the network");
                lock(&self.st).phase = Some(Phase::Error(msg.clone()));
                return Err(ApiError::internal(msg));
            }
        }
        let new_epoch = next.epoch();
        let refreshes = {
            let mut st = lock(&self.st);
            st.key_epoch = new_epoch;
            st.members_by_epoch.insert(new_epoch, new_fps.clone());
            st.keyset = Some(Arc::new(next.clone()));
            st.refreshes_since_rotation = 0;
            st.rotations += 1;
            for n in st.nodes.values_mut() {
                n.key_epoch = Some(new_epoch);
                n.key_fingerprint = Some(to_hex(&new_fps[n.id as usize - 1]));
            }
            st.refreshes_total
        };
        // The rotation is committed (ledger and nodes moved on): whatever happens to the re-deal,
        // the bookkeeping below runs. A failed re-deal leaves custody honest (see
        // `deal_custody_locked`: the old sharing is of erased seeds, so it is dropped, not kept as
        // if it could recover anyone) and is retried after every refresh.
        let custody = match self.deal_custody_locked("re-deal of the rotated seeds", true).await {
            Ok(()) => Value::String("redealt".into()),
            Err(e) => {
                self.log.info(format!("custody re-deal after rotation failed (pending, retried): {}", e.message));
                Value::String(format!("re-deal pending: {}", e.message))
            }
        };
        let latency = t0.elapsed();
        lock(&self.st).push_history("rotation", latency);
        self.metrics.record(Series::Rotation, latency);
        self.metrics.count("rotations");
        let closed = lock(&self.adversary).on_rotation(old_epoch, refreshes);
        if let Some(ev) = closed {
            self.events.emit(ev);
        }
        self.reassess().await;
        let fp = to_hex(&next.fingerprint());
        self.events.emit(EventKind::Rotation {
            key_epoch_from: old_epoch,
            key_epoch_to: new_epoch,
            keyset_fingerprint: fp.clone(),
            member_fingerprints: new_fps.iter().map(|f| to_hex(f)).collect(),
            signers: signer_ids.clone(),
            tx_bytes,
            latency_ms: util::ms(latency),
        });
        self.log.info(format!("rotation: key epoch {old_epoch} -> {new_epoch} in {:.1} ms", util::ms(latency)));
        Ok(serde_json::json!({
            "key_epoch_from": old_epoch,
            "key_epoch_to": new_epoch,
            "keyset_fingerprint": fp,
            "signers": signer_ids,
            "tx_bytes": tx_bytes,
            "latency_ms": util::ms(latency),
            "custody": custody,
        }))
    }

    async fn abort_rotation(&self, session: u64, nodes: &BTreeMap<u8, String>) {
        join_all(nodes.values().map(|url| async move {
            let _ = self.net.call::<_, Ack>(Kind::RotateAbort, url, &ControlReq { from: COORDINATOR, session }).await;
        }))
        .await;
    }

    /// Ask `signers` to authorize `tx`; keep the first `t` valid authorizations by arrival.
    async fn collect_authorizations(
        &self,
        kind: Kind,
        keyset: &Arc<KeySet>,
        tx: &Transaction,
        signers: &[(u8, String)],
    ) -> Result<(Vec<Authorization>, Vec<u8>), String> {
        let (session, req) = {
            let mut st = lock(&self.st);
            st.req += 1;
            (st.session, st.req)
        };
        let t = keyset.threshold() as usize;
        let tx_hex = to_hex(&tx.to_bytes());
        let sighash = tx.sighash();
        let mut futs = FuturesUnordered::new();
        for (id, url) in signers {
            let r = SignReq { from: COORDINATOR, session, req, tx: tx_hex.clone() };
            futs.push(async move { (*id, self.net.call::<_, SignResp>(kind, url, &r).await) });
        }
        let mut auths: Vec<Authorization> = Vec::with_capacity(t);
        let mut ids = Vec::with_capacity(t);
        let mut problems = Vec::new();
        while let Some((id, r)) = futs.next().await {
            let verdict = match r {
                Ok(resp) => {
                    self.metrics.record_us(Series::NodeSign, resp.sign_us);
                    match unhex(&resp.authorization, "authorization")
                        .and_then(|b| Authorization::from_bytes(&b).map_err(|e| e.to_string()))
                    {
                        Ok(auth) => {
                            // A hybrid verification takes milliseconds: off the async workers.
                            let ks = keyset.clone();
                            let checked = tokio::task::spawn_blocking(move || {
                                let v0 = Instant::now();
                                let ok = auth.signer_index == id - 1
                                    && ks.verify_authorization(&sighash, CHAIN_TX_CTX, &auth);
                                (ok, auth, v0.elapsed())
                            })
                            .await;
                            match checked {
                                Ok((ok, auth, took)) => {
                                    self.metrics.record(Series::AuthVerify, took);
                                    if ok { Ok(auth) } else { Err("invalid authorization".to_string()) }
                                }
                                Err(e) => Err(format!("verification task failed: {e}")),
                            }
                        }
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(e.to_string()),
            };
            let mut st = lock(&self.st);
            match verdict {
                Ok(auth) => {
                    if let Some(n) = st.nodes.get_mut(&id) {
                        n.signatures += 1;
                    }
                    drop(st);
                    auths.push(auth);
                    ids.push(id);
                    if auths.len() == t {
                        break;
                    }
                }
                Err(e) => {
                    if let Some(n) = st.nodes.get_mut(&id) {
                        n.refusals += 1;
                        n.last_error = Some(e.clone());
                    }
                    problems.push(format!("node {id}: {e}"));
                }
            }
        }
        if auths.len() < t {
            return Err(format!("{} of t = {t} authorizations ({})", auths.len(), problems.join("; ")));
        }
        Ok((auths, ids))
    }

    // -----------------------------------------------------------------------------------------
    // Transactions
    // -----------------------------------------------------------------------------------------

    /// Build, authorize (t-of-n) and apply one synthetic transaction.
    pub async fn submit_tx(self: &Arc<Self>, spec: TxSpec) -> Result<TxRecord, ApiError> {
        let _p = self.proto.read().await;
        let _l = self.tx_lock.lock().await;
        let t0 = Instant::now();
        let (keyset, signers, seq) = {
            let mut st = lock(&self.st);
            st.ready()?;
            st.tx_seq += 1;
            let alive: Vec<(u8, String)> = st.alive().into_iter().map(|id| (id, st.nodes[&id].url.clone())).collect();
            let signers = match self.config().network.sign_fanout {
                SignFanout::All => alive,
                SignFanout::Threshold => {
                    let t = st.t as usize;
                    if alive.is_empty() {
                        alive
                    } else {
                        st.sign_rr = (st.sign_rr + 1) % alive.len();
                        (0..t.min(alive.len())).map(|k| alive[(st.sign_rr + k) % alive.len()].clone()).collect()
                    }
                }
            };
            (st.keyset.clone().ok_or_else(|| ApiError::internal("no key set"))?, signers, st.tx_seq)
        };
        self.metrics.tx_seen();
        let mut guard = self.ledger.clone().lock_owned().await;
        let ls = guard.as_mut().ok_or_else(|| ApiError::unavailable("no ledger"))?;
        let mut record = TxRecord {
            seq,
            ts_ms: util::now_ms(),
            txid: String::new(),
            payload: String::new(),
            outcome: String::new(),
            reason: None,
            signers: Vec::new(),
            key_epoch: keyset.epoch(),
            encoded_bytes: 0,
            latency_ms: 0.0,
            replay_of: None,
        };
        let stx = match spec {
            TxSpec::Replay { seq: of } => {
                record.payload = "replay".into();
                record.replay_of = Some(of);
                let stx = ls.signed.iter().find(|(s, _)| *s == of).map(|(_, stx)| stx.clone()).ok_or_else(|| {
                    ApiError::not_found(format!("no stored signed transaction {of} (the last {SIGNED_KEEP} are kept)"))
                })?;
                record.signers = stx.auths.iter().map(|a| a.signer_index + 1).collect();
                Some(stx)
            }
            spec => {
                let acct = ls.ledger.account(&ls.treasury).ok_or_else(|| ApiError::internal("no treasury"))?;
                let payload = match spec {
                    TxSpec::Transfer { amount } => {
                        record.payload = "transfer".into();
                        Payload::Transfer { to: ls.payee, amount }
                    }
                    TxSpec::Data { bytes } => {
                        record.payload = "data".into();
                        Payload::Data(bytes)
                    }
                    TxSpec::Replay { .. } => unreachable!(),
                };
                let tx = Transaction {
                    chain_id: ls.ledger.chain_id(),
                    account: ls.treasury,
                    nonce: acct.nonce(),
                    epoch: acct.epoch(),
                    expiry_height: ls.ledger.height() + 100,
                    payload,
                };
                record.txid = to_hex(&tx.txid());
                self.metrics.count("tx_signing_rounds");
                match self.collect_authorizations(Kind::Sign, &keyset, &tx, &signers).await {
                    Ok((auths, ids)) => {
                        record.signers = ids;
                        Some(SignedTransaction::new(tx, auths))
                    }
                    Err(reason) => {
                        record.outcome = "failed".into();
                        record.reason = Some(reason);
                        None
                    }
                }
            }
        };
        if let Some(stx) = stx {
            record.txid = to_hex(&stx.tx.txid());
            record.encoded_bytes = stx.encoded_len();
            let (g, result, d) = tokio::task::spawn_blocking(move || {
                let mut g = guard;
                let ls = g.as_mut().expect("ledger present");
                let a0 = Instant::now();
                let r = ls.ledger.apply(&stx);
                let d = a0.elapsed();
                if r.is_ok() {
                    let _ = ls.ledger.advance_height(1);
                    if ls.signed.len() == SIGNED_KEEP {
                        ls.signed.pop_front();
                    }
                    ls.signed.push_back((seq, stx));
                }
                (g, r, d)
            })
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
            drop(g);
            self.metrics.record(Series::LedgerApply, d);
            match result {
                Ok(_) => record.outcome = "authorized".into(),
                Err(rej) => {
                    record.outcome = "rejected".into();
                    record.reason = Some(rej.to_string());
                }
            }
        } else {
            drop(guard);
        }
        let latency = t0.elapsed();
        record.latency_ms = util::ms(latency);
        if record.outcome == "authorized" {
            self.metrics.record(Series::TxLatency, latency);
        }
        let key = match (&record.outcome[..], &record.reason) {
            ("authorized", _) => "authorized".to_string(),
            (o, Some(r)) => format!("{o}: {}", r.split(':').next().unwrap_or(r)),
            (o, None) => o.to_string(),
        };
        self.metrics.outcome(&key);
        {
            let mut st = lock(&self.st);
            if st.txs.len() == TX_KEEP {
                st.txs.pop_front();
            }
            st.txs.push_back(record.clone());
        }
        self.events.emit(EventKind::Tx {
            tx_seq: record.seq,
            txid: record.txid.clone(),
            payload: record.payload.clone(),
            outcome: record.outcome.clone(),
            reason: record.reason.clone(),
            signers: record.signers.clone(),
            key_epoch: record.key_epoch,
            encoded_bytes: record.encoded_bytes,
            latency_ms: record.latency_ms,
        });
        Ok(record)
    }

    /// Most recent transaction records (newest last).
    pub fn transactions(&self, limit: usize) -> Vec<TxRecord> {
        let st = lock(&self.st);
        st.txs.iter().skip(st.txs.len().saturating_sub(limit)).cloned().collect()
    }

    // -----------------------------------------------------------------------------------------
    // Crash, recovery, compromise
    // -----------------------------------------------------------------------------------------

    async fn probe_loop(self: Arc<Self>) {
        loop {
            tokio::time::sleep(PROBE_PERIOD).await;
            if lock(&self.st).ready().is_ok() {
                self.probe_nodes().await;
            }
        }
    }

    /// Health and session probe of every node the coordinator believes alive (outside the network
    /// simulation). A node that answers with another session or id, or as crashed, lost its memory
    /// outside the crash API (restarted process, OOM kill): it is marked crashed without needing
    /// its cooperation, so the recovery and pending re-deal paths apply. An unreachable node is
    /// only noted (it may be a transient failure). Also retries latency settings a node has not
    /// acknowledged.
    pub async fn probe_nodes(&self) {
        let (session, targets, unsynced) = {
            let st = lock(&self.st);
            if st.ready().is_err() {
                return;
            }
            let targets: Vec<(u8, String)> =
                st.nodes.values().filter(|n| n.status == NodeStatus::Alive).map(|n| (n.id, n.url.clone())).collect();
            (st.session, targets, st.latency_unsynced.iter().copied().collect::<Vec<u8>>())
        };
        let probes = join_all(targets.iter().map(|(id, url)| async move {
            (*id, self.net.call_control::<_, NodeHealth>(Kind::Health, url, &()).await)
        }))
        .await;
        for (id, r) in probes {
            let lost = match &r {
                Ok(h) if h.id != id || h.session != session => Some(format!(
                    "answers as node {} of session {} (memory lost outside the crash API)",
                    h.id, h.session
                )),
                Ok(h) if h.crashed => Some("reports itself crashed".to_string()),
                _ => None,
            };
            if let Some(reason) = lost {
                self.mark_lost(id, session, reason).await;
            }
        }
        if !unsynced.is_empty() {
            let _ = self.push_latency(&unsynced).await;
        }
    }

    /// Record that node `id` lost its memory (found by the probe), as if it had crashed.
    async fn mark_lost(&self, id: u8, session: u64, reason: String) {
        let _w = self.proto.write().await;
        let (alive, can_sign, can_refresh) = {
            let mut st = lock(&self.st);
            if st.session != session {
                return; // a reset happened meanwhile
            }
            match st.nodes.get_mut(&id) {
                Some(n) if n.status == NodeStatus::Alive => {
                    n.status = NodeStatus::Crashed;
                    n.has_custody = false;
                    n.key_epoch = None;
                    n.custody_epoch = None;
                    n.last_error = Some(reason.clone());
                }
                _ => return,
            }
            st.drop_pending.remove(&id);
            st.latency_unsynced.remove(&id);
            st.commitments.retain(|(_, h), _| *h != id);
            let t = st.t as usize;
            (st.alive(), st.alive().len() >= t, st.custody_holders().len() >= t)
        };
        self.metrics.count("nodes_lost");
        self.log.info(format!("node {id} lost its memory ({reason}); treated as crashed, alive {alive:?}"));
        self.events.emit(EventKind::NodeLost { node: id, reason, alive, can_sign, can_refresh });
    }

    /// Send the current latency settings to `ids` outside the network simulation (so a lossy
    /// setting cannot keep itself from being delivered). Nodes that do not acknowledge stay in
    /// `latency_unsynced` (reported in the network view, retried by the probe). Returns them.
    async fn push_latency(&self, ids: &[u8]) -> Vec<(u8, String)> {
        let latency = self.config().latency;
        let (session, urls) = {
            let st = lock(&self.st);
            (st.session, ids.iter().filter_map(|id| st.nodes.get(id).map(|n| (*id, n.url.clone()))).collect::<Vec<_>>())
        };
        let results = join_all(urls.iter().map(|(id, url)| {
            let req = LatencyReq { from: COORDINATOR, session, latency: latency.clone() };
            async move { (*id, self.net.call_control::<_, Ack>(Kind::Latency, url, &req).await) }
        }))
        .await;
        let mut failed = Vec::new();
        let mut st = lock(&self.st);
        for (id, r) in results {
            match r {
                Ok(_) => {
                    st.latency_unsynced.remove(&id);
                }
                Err(e) => {
                    st.latency_unsynced.insert(id);
                    failed.push((id, e.to_string()));
                }
            }
        }
        failed
    }

    /// Simulated crash: the node's memory is wiped.
    pub async fn crash(self: &Arc<Self>, id: u8) -> Result<Value, ApiError> {
        let _w = self.proto.write().await;
        let (session, url) = {
            let st = lock(&self.st);
            st.ready()?;
            let n = st.nodes.get(&id).ok_or_else(|| ApiError::not_found(format!("no node {id}")))?;
            if n.status != NodeStatus::Alive {
                return Err(ApiError::conflict(format!("node {id} is already crashed")));
            }
            (st.session, n.url.clone())
        };
        self.net
            .call::<_, Ack>(Kind::Crash, &url, &ControlReq { from: COORDINATOR, session })
            .await
            .map_err(|e| ApiError::internal(net_err("crash", id, e)))?;
        let (alive, can_sign, can_refresh) = {
            let mut st = lock(&self.st);
            if let Some(n) = st.nodes.get_mut(&id) {
                n.status = NodeStatus::Crashed;
                n.has_custody = false;
                n.key_epoch = None;
                n.custody_epoch = None;
            }
            let t = st.t as usize;
            (st.alive(), st.alive().len() >= t, st.custody_holders().len() >= t)
        };
        self.metrics.count("crashes");
        self.log.info(format!("node {id} crashed; alive {alive:?}"));
        self.events.emit(EventKind::Crash { node: id, alive: alive.clone(), can_sign, can_refresh });
        Ok(serde_json::json!({ "node": id, "alive": alive, "can_sign": can_sign, "can_refresh": can_refresh }))
    }

    /// Rebuild a crashed node's seed from `t` or more helpers' current custody shares.
    pub async fn recover(self: &Arc<Self>, id: u8) -> Result<Value, ApiError> {
        let _w = self.proto.write().await;
        let t0 = Instant::now();
        let r = self.recover_locked(id, t0).await;
        if let Err(e) = &r {
            self.events.emit(EventKind::Recovery {
                node: id,
                ok: false,
                key_epoch: None,
                fingerprint: None,
                shares_used: None,
                commitments_checked: None,
                latency_ms: util::ms(t0.elapsed()),
                reason: Some(e.message.clone()),
            });
        }
        r
    }

    async fn recover_locked(self: &Arc<Self>, id: u8, t0: Instant) -> Result<Value, ApiError> {
        let latency_cfg = self.config().latency;
        let (session, url, helpers, keyset, peers, custody_epoch, commitments, identity) = {
            let st = lock(&self.st);
            st.ready()?;
            let n = st.nodes.get(&id).ok_or_else(|| ApiError::not_found(format!("no node {id}")))?;
            if n.status != NodeStatus::Crashed {
                return Err(ApiError::conflict(format!("node {id} is not crashed")));
            }
            let helpers: Vec<(u8, String)> =
                st.custody_holders().into_iter().map(|h| (h, st.nodes[&h].url.clone())).collect();
            if helpers.len() < st.t as usize {
                return Err(ApiError::conflict(format!(
                    "only {} alive nodes hold current custody shares of node {id}'s seed; recovery needs t = {} \
                     (the seed cannot be rebuilt: liveness lost for this node)",
                    helpers.len(),
                    st.t
                )));
            }
            if st.custody_to_key.get(&st.custody_epoch) != Some(&st.key_epoch) {
                return Err(ApiError::conflict(format!(
                    "the custody shares held now are of key epoch {:?} seeds, not of the current key epoch {}; recovery waits for the pending custody re-deal",
                    st.custody_to_key.get(&st.custody_epoch),
                    st.key_epoch
                )));
            }
            let commitments: BTreeMap<u8, String> =
                st.commitments.iter().filter(|((o, _), _)| *o == id).map(|((_, h), c)| (*h, c.clone())).collect();
            let identity = NodeIdentity {
                id,
                n: st.n,
                t: st.t,
                suite: st.suite.ok_or_else(|| ApiError::internal("no suite"))?,
                chain_id: st.chain_id,
                latency: latency_cfg,
            };
            (
                st.session,
                n.url.clone(),
                helpers,
                st.keyset.clone().ok_or_else(|| ApiError::internal("no key set"))?,
                st.peers(),
                st.custody_epoch,
                commitments,
                identity,
            )
        };
        let helper_ids: Vec<u8> = helpers.iter().map(|(h, _)| *h).collect();
        let begin = RecoverBeginReq {
            from: COORDINATOR,
            session,
            keyset: to_hex(&keyset.to_bytes()),
            peers,
            helpers: helper_ids.clone(),
            custody_epoch,
            commitments,
            identity: Some(identity),
        };
        self.net
            .call::<_, Ack>(Kind::RecoverBegin, &url, &begin)
            .await
            .map_err(|e| ApiError::internal(net_err("recover begin", id, e)))?;
        let helped = join_all(helpers.iter().map(|(h, hurl)| {
            let req = RecoverHelpReq { from: COORDINATOR, session, owner: id, to: id };
            async move { (*h, self.net.call::<_, Ack>(Kind::RecoverHelp, hurl, &req).await) }
        }))
        .await;
        for (h, r) in helped {
            r.map_err(|e| ApiError::internal(net_err("recover help", h, e)))?;
        }
        let done: RecoveredResp = self
            .net
            .call(Kind::RecoverFinish, &url, &ControlReq { from: COORDINATOR, session })
            .await
            .map_err(|e| ApiError::internal(net_err("recover finish", id, e)))?;
        let expected = keyset.member(id - 1).map(|m| to_hex(&m.fingerprint()));
        if Some(&done.fingerprint) != expected.as_ref() {
            return Err(ApiError::internal(format!("node {id} rebuilt a key that is not its on-chain key")));
        }
        let all_alive = {
            let mut st = lock(&self.st);
            if let Some(n) = st.nodes.get_mut(&id) {
                n.status = NodeStatus::Alive;
                n.has_custody = false;
                n.key_epoch = Some(done.epoch);
                n.key_fingerprint = Some(done.fingerprint.clone());
                n.last_error = None;
            }
            st.nodes.values().all(|n| n.status == NodeStatus::Alive)
        };
        let latency = t0.elapsed();
        self.metrics.record(Series::Recovery, latency);
        self.metrics.count("recoveries");
        self.events.emit(EventKind::Recovery {
            node: id,
            ok: true,
            key_epoch: Some(done.epoch),
            fingerprint: Some(done.fingerprint.clone()),
            shares_used: Some(done.shares_used),
            commitments_checked: Some(done.commitments_checked),
            latency_ms: util::ms(latency),
            reason: None,
        });
        // The recovered node lost its shares of the other seeds: re-deal once everyone is back.
        // The recovery itself succeeded; a failed re-deal stays pending (retried after every
        // refresh) and the survivors keep their current, still valid, sharing.
        let mut redeal_error = None;
        if all_alive {
            if let Err(e) = self.deal_custody_locked("re-deal after recovery", false).await {
                self.log.info(format!("custody re-deal after recovery failed (pending, retried): {}", e.message));
                redeal_error = Some(e.message);
            }
        } else {
            lock(&self.st).redeal_pending = true;
        }
        let custody_redealt = all_alive && redeal_error.is_none();
        self.log.info(format!("node {id} recovered from helpers {helper_ids:?} in {:.1} ms", util::ms(latency)));
        Ok(serde_json::json!({
            "node": id,
            "key_epoch": done.epoch,
            "fingerprint": done.fingerprint,
            "helpers": helper_ids,
            "shares_used": done.shares_used,
            "commitments_checked": done.commitments_checked,
            "latency_ms": util::ms(latency),
            "custody_redealt": custody_redealt,
            "custody_redeal_error": redeal_error,
        }))
    }

    /// Drop epoch-map entries no capture can use any more: custody epochs older than every retained
    /// capture and than the current custody epoch, and key epochs older than every retained capture,
    /// every remaining custody epoch's key epoch and the current key epoch. Keeps the maps (and so
    /// `/api/v1/epochs` and every assessment context) bounded however long the lab runs.
    fn prune_epoch_maps(&self) {
        let (min_c, min_k) = lock(&self.adversary).oldest_epochs();
        let mut st = lock(&self.st);
        if !st.drop_pending.is_empty() {
            return; // a node may still hold an older sharing that a capture could read
        }
        let floor_c = min_c.map_or(st.custody_epoch, |c| c.min(st.custody_epoch));
        st.custody_to_key.retain(|&c, _| c >= floor_c);
        let mut floor_k = st.key_epoch;
        if let Some(k) = min_k {
            floor_k = floor_k.min(k);
        }
        if let Some(&k) = st.custody_to_key.values().min() {
            floor_k = floor_k.min(k);
        }
        st.members_by_epoch.retain(|&k, _| k >= floor_k);
    }

    fn context_owned(&self) -> OwnedContext {
        let st = lock(&self.st);
        (
            st.t,
            st.key_epoch,
            st.members_by_epoch.clone(),
            st.custody_to_key.clone(),
            st.suite.unwrap_or(SignatureSuite::DEFAULT),
        )
    }

    async fn reassess(&self) {
        let (t, key_epoch, members, c2k, suite) = self.context_owned();
        let lab = self.lab.is_some();
        let adv = self.adversary.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let ctx = Context { t, key_epoch, members_by_epoch: &members, custody_to_key: &c2k, suite, lab };
            lock(&adv).assess(&ctx)
        })
        .await;
    }

    /// Simulated compromise of node `id`: read its memory (with `caps`, default from the config)
    /// and report what the adversary can now do.
    pub async fn compromise(self: &Arc<Self>, id: u8, caps: Option<Vec<Capability>>) -> Result<Value, ApiError> {
        // Excludes refresh rounds (refresh_lock) and deals/rotations (proto), so the public metadata
        // and the in-process memory copy below describe the same custody epoch.
        let _r = self.refresh_lock.lock().await;
        let _p = self.proto.read().await;
        let cfg = self.config();
        let caps = caps.unwrap_or(cfg.adversary.capabilities.clone());
        if caps.is_empty() {
            return Err(ApiError::bad("capabilities must not be empty"));
        }
        let (session, url) = {
            let st = lock(&self.st);
            st.ready()?;
            (st.session, st.url(id)?)
        };
        let meta: CompromiseResp = self
            .net
            .call(Kind::Compromise, &url, &CompromiseReq { from: COORDINATOR, session, capabilities: caps.clone() })
            .await
            .map_err(|e| ApiError::internal(net_err("compromise", id, e)))?;
        let copy = match &self.lab {
            Some(lab) => match lab.node(&url) {
                Some(node) => Some(node.read_memory(&caps).map_err(ApiError::internal)?),
                None => None,
            },
            None => None,
        };
        let (t, key_epoch, members, c2k, suite) = self.context_owned();
        let lab = self.lab.is_some();
        let adv = self.adversary.clone();
        let caps2 = caps.clone();
        let meta2 = meta.clone();
        let (capture, mut summary, keys) = tokio::task::spawn_blocking(move || {
            let ctx = Context { t, key_epoch, members_by_epoch: &members, custody_to_key: &c2k, suite, lab };
            let mut a = lock(&adv);
            let capture = a.record(&meta2, &caps2, copy);
            let summary = a.assess(&ctx);
            let keys = a.signing_keys(&ctx);
            (capture, summary, keys)
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

        // Lab proof: forge a theft with the stolen keys and ask the ledger (validate only).
        if summary.can_sign && cfg.adversary.prove_with_signatures && keys.len() >= t as usize {
            let keyset = lock(&self.st).keyset.clone();
            if let Some(keyset) = keyset {
                let guard = self.ledger.clone().lock_owned().await;
                let proof = tokio::task::spawn_blocking(move || -> Option<SigningProof> {
                    let ls = guard.as_ref()?;
                    let acct = ls.ledger.account(&ls.treasury)?;
                    let tx = Transaction {
                        chain_id: ls.ledger.chain_id(),
                        account: ls.treasury,
                        nonce: acct.nonce(),
                        epoch: acct.epoch(),
                        expiry_height: ls.ledger.height() + 1000,
                        payload: Payload::Transfer { to: ls.payee, amount: acct.balance() },
                    };
                    let mut auths = Vec::new();
                    for (node, k) in &keys {
                        auths.push(tx.authorize(&keyset, node - 1, k.secret_key()).ok()?);
                    }
                    let stx = SignedTransaction::new(tx, auths);
                    let v = ls.ledger.validate(&stx);
                    Some(SigningProof {
                        signers: keys.iter().map(|(n, _)| *n).collect(),
                        ledger_validate_accepted: v.is_ok(),
                        detail: v.err().map(|e| e.to_string()),
                    })
                })
                .await
                .ok()
                .flatten();
                if let Some(p) = proof {
                    lock(&self.adversary).set_proof(p.clone());
                    summary.proof = Some(p);
                }
            }
        }
        let refreshes = {
            let mut st = lock(&self.st);
            if let Some(n) = st.nodes.get_mut(&id) {
                n.compromised += 1;
            }
            st.refreshes_total
        };
        let held: Vec<u8> = summary
            .keys_held_current
            .iter()
            .chain(&summary.keys_via_custody)
            .copied()
            .collect::<std::collections::BTreeSet<u8>>()
            .into_iter()
            .collect();
        let opened = lock(&self.adversary).update_window(summary.can_sign, key_epoch, refreshes, held);
        self.metrics.count("compromises");
        self.events.emit(EventKind::Compromise {
            label: adversary::SIMULATED_LABEL,
            node: id,
            key_epoch_captured: capture.key_epoch,
            key_fingerprint_captured: capture.key_fingerprint.clone(),
            custody_epoch_captured: capture.custody_epoch,
            share_owners_captured: capture.share_owners.clone(),
            assessment: summary.clone(),
        });
        if let Some(ev) = opened {
            self.events.emit(ev);
        }
        Ok(serde_json::json!({
            "label": adversary::SIMULATED_LABEL,
            "capture": capture,
            "assessment": summary,
        }))
    }

    /// Forget every capture (the nodes are unchanged).
    pub fn adversary_reset(&self) {
        *lock(&self.adversary) = Adversary::new(self.config().adversary.seed);
        self.events.emit(EventKind::AdversaryReset);
    }

    /// Public adversary view.
    pub fn adversary_view(&self, limit: usize) -> AdversaryView {
        let refreshes = lock(&self.st).refreshes_total;
        let a = lock(&self.adversary);
        AdversaryView {
            label: adversary::SIMULATED_LABEL,
            evidence: if self.lab.is_some() {
                "lab proof: secrets copied in-process, seeds actually reconstructed, forged transactions run through Ledger::validate"
            } else {
                "metadata inference: nodes report what was read (fingerprints, epochs, share owners), never the bytes"
            },
            compromises: a.compromises(),
            assessment: a.last().cloned(),
            windows: a.windows(refreshes),
            captures: a.captures(limit),
            model: adversary::MODEL,
        }
    }

    /// Latest assessment.
    pub fn assessment(&self) -> Option<AssessmentSummary> {
        lock(&self.adversary).last().cloned()
    }

    // -----------------------------------------------------------------------------------------
    // Configuration
    // -----------------------------------------------------------------------------------------

    /// Apply a JSON merge patch to the live configuration. Structural changes need a reset.
    pub async fn update_config(self: &Arc<Self>, patch: Value) -> Result<LabConfig, ApiError> {
        let current = self.config();
        let next = current.patched(patch).map_err(ApiError::bad)?;
        if current.structural_change(&next) {
            return Err(ApiError::conflict(
                "network.nodes, threshold, suite, chain_id, initial_balance and resources change only with POST /api/v1/network/reset",
            ));
        }
        let latency_changed = current.latency != next.latency;
        let adversary_seed_changed = current.adversary.seed != next.adversary.seed;
        *util::write(&self.cfg) = next.clone();
        let mut unsynced = Vec::new();
        if latency_changed {
            self.net.set_latency(next.latency.clone());
            // Delivered outside the simulation (the old or new loss setting must not decide whether
            // a node learns the setting), every node or a reported failure.
            let ids: Vec<u8> = lock(&self.st).nodes.keys().copied().collect();
            unsynced = self.push_latency(&ids).await;
        }
        if adversary_seed_changed {
            self.log.info("adversary seed changed: takes effect at the next adversary reset");
        }
        self.config_changed.notify_waiters();
        self.events.emit(EventKind::ConfigChanged { config: serde_json::to_value(&next).unwrap_or(Value::Null) });
        if !unsynced.is_empty() {
            let detail: Vec<String> = unsynced.iter().map(|(id, e)| format!("node {id}: {e}")).collect();
            return Err(ApiError {
                status: StatusCode::BAD_GATEWAY,
                message: format!(
                    "configuration applied on the coordinator, but these nodes did not acknowledge the latency settings (they keep the previous ones; retried every 5 s, see latency_unsynced in GET /api/v1/network): {}",
                    detail.join("; ")
                ),
            });
        }
        Ok(next)
    }

    /// Replace the configuration (merge patch, structural fields allowed) and set up a new network.
    pub async fn reset(self: &Arc<Self>, patch: Value) -> Result<NetworkView, ApiError> {
        let next = self.config().patched(patch).map_err(ApiError::bad)?;
        if self.lab.is_none() {
            let have = self.registered().len();
            if (next.network.nodes as usize) > have {
                return Err(ApiError::conflict(format!(
                    "{have} node processes are registered; start more (docker compose --scale node=N) to use {} nodes",
                    next.network.nodes
                )));
            }
        }
        crate::workload::stop(self);
        *util::write(&self.cfg) = next.clone();
        self.events.emit(EventKind::NetworkReset {
            nodes: next.network.nodes,
            threshold: next.network.threshold,
            suite: next.network.suite.id(),
        });
        self.config_changed.notify_waiters();
        self.setup().await?;
        Ok(self.status())
    }

    // -----------------------------------------------------------------------------------------
    // Views
    // -----------------------------------------------------------------------------------------

    /// Network status.
    pub fn status(&self) -> NetworkView {
        let cfg = self.config();
        let (registered, stale_registrations) = {
            let reg = lock(&self.registry);
            let live = reg.iter().filter(|(_, seen)| seen.elapsed() < REGISTRATION_TTL).count();
            (live, reg.len() - live)
        };
        let st = lock(&self.st);
        let suite = st.suite.unwrap_or(cfg.network.suite);
        let alive = st.alive();
        let t = if st.t == 0 { cfg.network.threshold } else { st.t };
        NetworkView {
            notice: NOTICE,
            mode: self.mode,
            phase: st.phase.clone().unwrap_or(Phase::WaitingForNodes),
            session: st.session,
            nodes: if st.n == 0 { cfg.network.nodes } else { st.n },
            threshold: t,
            suite: suite.id(),
            nist_category: suite.nist_category(),
            chain_id: if st.n == 0 { cfg.network.chain_id } else { st.chain_id },
            key_epoch: st.key_epoch,
            custody_epoch: st.custody_epoch,
            refreshes_total: st.refreshes_total,
            refreshes_since_rotation: st.refreshes_since_rotation,
            rotations: st.rotations,
            keyset_fingerprint: st.keyset.as_ref().map(|k| to_hex(&k.fingerprint())),
            can_sign: st.phase == Some(Phase::Ready) && alive.len() >= t as usize,
            can_refresh: st.phase == Some(Phase::Ready)
                && st.custody_holders().len() >= t as usize
                && st.refresh_failures_in_row < REFRESH_STALL_ROUNDS,
            crashed: st.nodes.values().filter(|n| n.status == NodeStatus::Crashed).map(|n| n.id).collect(),
            alive,
            redeal_pending: st.redeal_pending,
            refresh_failures_in_row: st.refresh_failures_in_row,
            refresh_stalled: st.refresh_failures_in_row >= REFRESH_STALL_ROUNDS,
            stale_custody_nodes: st.drop_pending.iter().copied().collect(),
            latency_unsynced: st.latency_unsynced.iter().copied().collect(),
            registered_processes: registered,
            stale_registrations,
        }
    }

    /// Every node.
    pub fn nodes(&self) -> Vec<NodeInfo> {
        lock(&self.st).nodes.values().cloned().collect()
    }

    /// One node plus its live counters.
    pub async fn node(&self, id: u8) -> Result<Value, ApiError> {
        let info =
            lock(&self.st).nodes.get(&id).cloned().ok_or_else(|| ApiError::not_found(format!("no node {id}")))?;
        let stats = self.net.call::<_, NodeStatsResp>(Kind::Stats, &info.url, &()).await.ok();
        Ok(serde_json::json!({ "node": info, "stats": stats }))
    }

    /// Epoch status and history.
    pub fn epochs(&self, limit: usize) -> Value {
        let cfg = self.config();
        let st = lock(&self.st);
        serde_json::json!({
            "key_epoch": st.key_epoch,
            "custody_epoch": st.custody_epoch,
            "refresh_rounds": st.refreshes_total,
            "refreshes_since_rotation": st.refreshes_since_rotation,
            "rotations": st.rotations,
            "refresh_interval_ms": cfg.network.refresh_interval_ms,
            "rotation_every_refreshes": cfg.network.rotation_every_refreshes,
            "custody_to_key_total": st.custody_to_key.len(),
            "custody_to_key_epoch": st.custody_to_key.iter().skip(st.custody_to_key.len().saturating_sub(limit)).map(|(c, k)| serde_json::json!({"custody_epoch": c, "key_epoch": k})).collect::<Vec<_>>(),
            "history": st.history.iter().skip(st.history.len().saturating_sub(limit)).collect::<Vec<_>>(),
        })
    }

    /// Ledger view (public: balances, nonces, key set epochs and fingerprints).
    pub async fn ledger_view(&self) -> Result<Value, ApiError> {
        let g = self.ledger.lock().await;
        let ls = g.as_ref().ok_or_else(|| ApiError::unavailable("no ledger yet"))?;
        let accounts: Vec<Value> = ls
            .ledger
            .accounts()
            .map(|(id, a)| {
                serde_json::json!({
                    "account": to_hex(&id.0),
                    "role": if *id == ls.treasury { "treasury (network key set)" } else if *id == ls.payee { "payee (synthetic)" } else { "other" },
                    "balance": a.balance(),
                    "nonce": a.nonce(),
                    "key_epoch": a.epoch(),
                    "threshold": a.keyset().threshold(),
                    "members": a.keyset().len(),
                    "keyset_fingerprint": to_hex(&a.keyset().fingerprint()),
                })
            })
            .collect();
        Ok(serde_json::json!({
            "chain_id": ls.ledger.chain_id(),
            "height": ls.ledger.height(),
            "state_root": to_hex(&ls.ledger.state_root()),
            "accounts": accounts,
            "replayable_signed_transactions": ls.signed.iter().map(|(s, _)| s).collect::<Vec<_>>(),
            "note": "Synthetic single-chain authorization state machine (qstate::chain::Ledger), not a blockchain.",
        }))
    }

    /// Metrics: summaries from raw samples, counters, bytes on the wire, process usage.
    pub async fn metrics_view(&self) -> Value {
        let nodes = lock(&self.st).peers();
        let stats = join_all(nodes.iter().map(|(&id, url)| async move {
            (id, self.net.call::<_, NodeStatsResp>(Kind::Stats, url, &()).await.ok())
        }))
        .await;
        // Traffic: coordinator's client plus every node's client (node-to-node messages).
        let mut traffic: BTreeMap<String, KindStats> = BTreeMap::new();
        let mut add = |m: &BTreeMap<String, KindStats>| {
            for (k, v) in m {
                let e = traffic
                    .entry(k.clone())
                    .or_insert_with(|| KindStats { category: v.category.clone(), ..Default::default() });
                e.messages += v.messages;
                e.request_bytes += v.request_bytes;
                e.response_bytes += v.response_bytes;
                e.attempts += v.attempts;
                e.dropped += v.dropped;
                e.failed += v.failed;
            }
        };
        add(&self.net.stats());
        let mut node_process = BTreeMap::new();
        for (id, s) in &stats {
            if let Some(s) = s {
                add(&s.traffic);
                node_process.insert(*id, s.process.clone());
            }
        }
        let mut by_category: BTreeMap<String, u64> = BTreeMap::new();
        for v in traffic.values() {
            *by_category.entry(v.category.clone()).or_default() += v.request_bytes + v.response_bytes;
        }
        let outcomes = self.metrics.outcomes();
        let authorized = outcomes.get("authorized").copied().unwrap_or(0);
        let tx_total: u64 = outcomes.values().sum();
        let refreshes = self.metrics.counter("refresh_rounds");
        let rotations = self.metrics.counter("rotations");
        // Sorting up to 10^6 samples per series and the sysinfo refresh run on a blocking thread.
        let m = self.metrics.clone();
        let (summaries, coordinator_process) =
            tokio::task::spawn_blocking(move || (m.summaries(), m.process())).await.unwrap_or_default();
        let per = |cat: &str, n: u64| {
            if n > 0 { Some(by_category.get(cat).copied().unwrap_or(0) as f64 / n as f64) } else { None }
        };
        let span = self.metrics.tx_span();
        let sign = &summaries[&Series::NodeSign];
        let verify = &summaries[&Series::AuthVerify];
        serde_json::json!({
            "notice": NOTICE,
            "elapsed_s": self.metrics.elapsed().as_secs_f64(),
            "method": "Summaries are computed from the raw samples at /api/v1/metrics/samples (nearest-rank percentiles). \
                       Bytes are JSON request + response bodies counted at the serialization layer (HTTP headers excluded), \
                       including resends of dropped attempts.",
            "transactions": {
                "total": tx_total,
                "authorized": authorized,
                "outcomes": outcomes,
                "throughput_authorized_per_s": span.filter(|_| authorized > 1).map(|d| (authorized - 1) as f64 / d.as_secs_f64()),
                "throughput_note": "authorized transactions after the first divided by wall time between the first and last submission",
            },
            "latency_ms": summaries,
            "throughput": {
                "node_sign_ops_per_s_per_node": if sign.mean_ms > 0.0 { Some(1000.0 / sign.mean_ms) } else { None },
                "coordinator_verify_ops_per_s": if verify.mean_ms > 0.0 { Some(1000.0 / verify.mean_ms) } else { None },
                "note": "1 / mean single-operation time; sequential, one core",
            },
            "counters": {
                "refresh_rounds": refreshes,
                "refresh_skipped": self.metrics.counter("refresh_skipped"),
                "refresh_failed": self.metrics.counter("refresh_failed"),
                "rotations": rotations,
                "rotations_deferred": self.metrics.counter("rotations_deferred"),
                "rotations_failed": self.metrics.counter("rotations_failed"),
                "crashes": self.metrics.counter("crashes"),
                "recoveries": self.metrics.counter("recoveries"),
                "compromises": self.metrics.counter("compromises"),
            },
            "bytes": {
                "by_kind": traffic,
                "by_category": by_category,
                "per_transaction": per("tx", self.metrics.counter("tx_signing_rounds")),
                "per_transaction_note": "tx-category bytes (signing requests and responses) / transactions that ran a signing round (replays excluded)",
                "per_refresh": per("refresh", refreshes),
                "per_rotation_excluding_tx": per("rotation", rotations),
            },
            "process": {
                "coordinator": coordinator_process,
                "nodes": node_process,
                "shared_process": self.mode == Mode::Lab,
                "note": if self.mode == Mode::Lab { "lab mode: every node runs in the coordinator's process, so all process figures are the same process" } else { "one process per node" },
            },
        })
    }

    /// Every raw sample (microseconds) of every series, for in-process callers (the evaluation
    /// harness). The HTTP route serves pages instead ([`Coordinator::samples_json`]).
    pub fn samples(&self) -> Value {
        serde_json::json!({
            "unit": "microseconds",
            "series": self.metrics.raw(),
        })
    }

    /// One page of raw samples (microseconds), serialized straight from the copied slices (no
    /// intermediate JSON value tree). `series` = one series name or all.
    pub fn samples_json(&self, series: Option<Series>, offset: usize, limit: usize) -> Vec<u8> {
        #[derive(Serialize)]
        struct Page {
            unit: &'static str,
            offset: usize,
            limit: usize,
            total: BTreeMap<Series, usize>,
            series: BTreeMap<Series, Vec<u64>>,
        }
        let page = self.metrics.raw_page(series, offset, limit);
        let body = Page {
            unit: "microseconds",
            offset,
            limit,
            total: page.iter().map(|(s, (n, _))| (*s, *n)).collect(),
            series: page.into_iter().map(|(s, (_, v))| (s, v)).collect(),
        };
        serde_json::to_vec(&body).unwrap_or_default()
    }
}
