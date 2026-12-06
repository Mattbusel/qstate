//! The `node` role: one committee member serving the internal API.
//!
//! A node owns an evolving key ([`NodeKeyState`]), holds one custody share of every member's seed
//! (Layer B), refreshes those shares with HJKY zero-sharings, signs transaction authorizations
//! (Layer A), ratchets its key at rotations, and can be crashed, recovered and (simulated)
//! compromised. The protocol and its checks are those of `examples/distributed_demo.rs`:
//!
//! * control messages are accepted only from the coordinator (`from == 0`);
//! * custody shares, refresh contributions and recovery shares travel node to node only;
//! * a refresh is applied only if every announced dealer sent exactly one contribution for every
//!   sharing (`group_contributions`), validated for every sharing before any share changes;
//! * a custody share is released for recovery only to its owner (`to == owner`), together with the
//!   holder's commitment salt so the owner can check it against the commitment published earlier
//!   (a helper sending a different share is detected; the check needs honest commitments, gap G2);
//! * a recovered seed is accepted only if it derives the node's key in the current key set.
//!
//! The compromise endpoint returns public metadata only; no secret byte leaves the node through it.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use qstate::SignatureSuite;
use qstate::chain::{Payload, Transaction};
use qstate::hash::to_hex;
use qstate::keys::{MasterSeed, SEED_LEN};
use qstate::policy::KeySet;
use qstate::proactive::{
    CommitmentSalt, ShareCommitment, ZeroPolyDealing, ZeroShare, hash_commitment, refresh_share_in_place,
    validate_refresh,
};
use qstate::ratchet::{NodeKeyState, PendingEvolution};
use qstate::shamir::{self, Params, Share};
use rand::rngs::SysRng;
use rand_core::TryRng;
use serde::de::DeserializeOwned;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{Capability, LatencyConfig};
use crate::log::Logger;
use crate::metrics::ProcessProbe;
use crate::net::{Kind, Net};
use crate::secret_hex::SecretHex;
use crate::util::{self, lock, unhex};
use crate::wire::*;

/// Refresh rounds a node buffers at once (stragglers beyond this are refused).
const MAX_OPEN_ROUNDS: usize = 16;
/// Custody epochs a node buffers incoming deals for.
const MAX_OPEN_DEALS: usize = 4;

/// Error answer of the internal API.
#[derive(Debug)]
pub struct NodeErr(StatusCode, String);

impl NodeErr {
    fn bad(m: impl Into<String>) -> Self {
        NodeErr(StatusCode::BAD_REQUEST, m.into())
    }
    fn refused(m: impl Into<String>) -> Self {
        NodeErr(StatusCode::FORBIDDEN, format!("refused: {}", m.into()))
    }
    fn conflict(m: impl Into<String>) -> Self {
        NodeErr(StatusCode::CONFLICT, m.into())
    }
}

impl From<qstate::Error> for NodeErr {
    fn from(e: qstate::Error) -> Self {
        NodeErr::conflict(e.to_string())
    }
}

impl IntoResponse for NodeErr {
    fn into_response(self) -> Response {
        (self.0, Json(ErrorBody { error: self.1 })).into_response()
    }
}

type NodeResult<T> = Result<Json<T>, NodeErr>;

/// Parse a message body, then wipe the received buffer if nothing else references it. Errors
/// report only the position, never message content (a body may hold secret hex).
fn parse<T: DeserializeOwned>(body: Bytes) -> Result<T, NodeErr> {
    let r = serde_json::from_slice(&body)
        .map_err(|e| NodeErr::bad(format!("malformed message (line {}, column {})", e.line(), e.column())));
    if let Ok(mut m) = body.try_into_mut() {
        m.as_mut().zeroize();
    }
    r
}

fn coordinator_only(from: u8) -> Result<(), NodeErr> {
    if from == COORDINATOR {
        Ok(())
    } else {
        Err(NodeErr::refused(format!(
            "control message from node {from}: control messages come only from the coordinator"
        )))
    }
}

/// Run CPU-bound work (key generation, signing, reconstruction) off the async workers.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, NodeErr> + Send + 'static) -> Result<T, NodeErr> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| NodeErr(StatusCode::INTERNAL_SERVER_ERROR, format!("worker failed: {e}")))?
}

/// The node's signing key. `current` is shared (`Arc`) so a signature is computed after the slot
/// lock is released: async handlers that only read key metadata (compromise, crash, announce) never
/// wait behind a slow SLH-DSA signature on a tokio worker.
#[derive(Default)]
struct KeySlot {
    current: Option<Arc<NodeKeyState>>,
    pending: Option<PendingEvolution>,
}

/// Take sole ownership of a key state, waiting (on a blocking thread) for an in-flight signature
/// that still holds a reference to finish.
fn sole_key(mut k: Arc<NodeKeyState>) -> NodeKeyState {
    loop {
        match Arc::try_unwrap(k) {
            Ok(v) => return v,
            Err(back) => {
                k = back;
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
    }
}

#[derive(Default)]
struct Round {
    start: Option<(u64, Vec<u8>)>,
    inbox: BTreeMap<u8, Vec<(u8, ZeroShare)>>,
}

struct Recovery {
    helpers: Vec<u8>,
    custody_epoch: u64,
    commitments: BTreeMap<u8, [u8; 32]>,
    shares: BTreeMap<u8, (Share, CommitmentSalt)>,
}

#[derive(Default)]
struct NodeState {
    id: u8,
    session: u64,
    n: u8,
    t: u8,
    suite: Option<SignatureSuite>,
    chain_id: u64,
    peers: BTreeMap<u8, String>,
    keyset: Option<Arc<KeySet>>,
    /// Epoch of the current signing key (mirrors the key slot so health checks never wait on it).
    key_epoch: Option<u64>,
    /// owner -> this node's custody share of the owner's current seed.
    custody: BTreeMap<u8, Share>,
    /// owner -> commitment salt of that share (fresh per custody epoch).
    salts: BTreeMap<u8, CommitmentSalt>,
    custody_epoch: Option<u64>,
    /// custody epoch -> owner -> received share (until finalize).
    deals: BTreeMap<u64, BTreeMap<u8, Share>>,
    rounds: BTreeMap<u64, Round>,
    /// Highest refresh round seen this session. Rounds are serialized by the coordinator, so a
    /// message for a lower round is a straggler: refused, and older buffered rounds are dropped
    /// when a newer one starts (a lost abort can no longer leave rounds open forever).
    max_round: u64,
    recovery: Option<Recovery>,
    crashed: bool,
}

impl NodeState {
    fn check(&self, session: u64) -> Result<(), NodeErr> {
        if self.id == 0 {
            return Err(NodeErr::conflict("node is not part of a network yet"));
        }
        if session != self.session {
            return Err(NodeErr::conflict(format!("stale session {session} (current {})", self.session)));
        }
        Ok(())
    }

    fn alive(&self) -> Result<(), NodeErr> {
        if self.crashed { Err(NodeErr::conflict(format!("node {} is crashed", self.id))) } else { Ok(()) }
    }

    fn params(&self) -> Params {
        Params { t: self.t, n: self.n }
    }

    /// Drop (and so zeroize) every secret and the protocol buffers that may hold secrets.
    fn wipe_secrets(&mut self) {
        self.custody.clear();
        self.salts.clear();
        self.custody_epoch = None;
        self.deals.clear();
        self.rounds.clear();
        self.recovery = None;
        self.keyset = None;
        self.key_epoch = None;
        self.peers.clear();
    }

    /// Fresh salt + commitment for every held share (after a deal or a refresh).
    fn commit_custody(&mut self) -> Result<Vec<OwnerCommitment>, NodeErr> {
        self.salts.clear();
        let mut out = Vec::with_capacity(self.custody.len());
        for (&owner, share) in &self.custody {
            let salt = CommitmentSalt::generate(&mut SysRng)?;
            let c = hash_commitment(share, &salt);
            out.push(OwnerCommitment { owner, commitment: to_hex(c.as_bytes()) });
            self.salts.insert(owner, salt);
        }
        Ok(out)
    }
}

/// Copy of a node's memory made by the simulated adversary in lab mode (in-process, never sent).
pub(crate) struct MemoryCopy {
    pub(crate) node: u8,
    /// Seed, key epoch and suite of the current key (with `read-seed`).
    pub(crate) seed: Option<(MasterSeed, u64, SignatureSuite)>,
    /// Custody epoch of the copied shares.
    pub(crate) custody_epoch: Option<u64>,
    /// (owner, share) pairs (with `read-shares`).
    pub(crate) shares: Vec<(u8, Share)>,
}

/// State shared by a node's handlers.
pub struct NodeShared {
    pub(crate) net: Net,
    log: Logger,
    probe: ProcessProbe,
    state: Mutex<NodeState>,
    keys: Mutex<KeySlot>,
}

impl NodeShared {
    fn new(log: Logger) -> Self {
        NodeShared {
            net: Net::new(LatencyConfig::default()),
            log,
            probe: ProcessProbe::new(),
            state: Mutex::new(NodeState::default()),
            keys: Mutex::new(KeySlot::default()),
        }
    }

    fn wipe_all(&self) {
        *lock(&self.keys) = KeySlot::default();
        let mut st = lock(&self.state);
        st.wipe_secrets();
        st.crashed = false;
    }

    /// Node id (0 = not assigned).
    pub fn id(&self) -> u8 {
        lock(&self.state).id
    }

    /// Simulated memory read for the lab adversary: copies (not references) of what `caps` reads.
    pub(crate) fn read_memory(&self, caps: &[Capability]) -> Result<MemoryCopy, String> {
        let seed = if caps.contains(&Capability::ReadSeed) {
            let slot = lock(&self.keys);
            match slot.current.as_ref() {
                Some(k) => Some((
                    MasterSeed::from_slice(k.seed().expose_secret()).map_err(|e| e.to_string())?,
                    k.epoch(),
                    k.suite(),
                )),
                None => None,
            }
        } else {
            None
        };
        let st = lock(&self.state);
        let (custody_epoch, shares) = if caps.contains(&Capability::ReadShares) {
            (st.custody_epoch, st.custody.iter().map(|(o, s)| (*o, s.clone())).collect())
        } else {
            (None, Vec::new())
        };
        Ok(MemoryCopy { node: st.id, seed, custody_epoch, shares })
    }

    /// TEST HOOK (lab only, in-process): every secret byte string this node holds right now,
    /// labelled (`seed`, `share`, `share-encoding`, `salt`, `deal-share`, `zero-share`,
    /// `recovery-share`, `recovery-salt`), so a test can search API output for it. Never exposed
    /// over any API.
    #[doc(hidden)]
    pub fn secret_snapshot(&self) -> Vec<(&'static str, Zeroizing<Vec<u8>>)> {
        let mut out = Vec::new();
        {
            let slot = lock(&self.keys);
            if let Some(k) = slot.current.as_ref() {
                out.push(("seed", Zeroizing::new(k.seed().expose_secret().to_vec())));
            }
        }
        let st = lock(&self.state);
        for s in st.custody.values() {
            out.push(("share", Zeroizing::new(s.expose_data().to_vec())));
            out.push(("share-encoding", s.to_bytes()));
        }
        for salt in st.salts.values() {
            out.push(("salt", Zeroizing::new(salt.expose_secret().to_vec())));
        }
        for d in st.deals.values() {
            for s in d.values() {
                out.push(("deal-share", Zeroizing::new(s.expose_data().to_vec())));
            }
        }
        for r in st.rounds.values() {
            for items in r.inbox.values() {
                for (_, z) in items {
                    out.push(("zero-share", Zeroizing::new(z.expose_data().to_vec())));
                }
            }
        }
        if let Some(rec) = &st.recovery {
            for (share, salt) in rec.shares.values() {
                out.push(("recovery-share", Zeroizing::new(share.expose_data().to_vec())));
                out.push(("recovery-salt", Zeroizing::new(salt.expose_secret().to_vec())));
            }
        }
        out
    }
}

/// Group one refresh round's contributions by sharing owner (copied from the distributed demo).
/// Requires exactly one contribution from every announced dealer for every owner and none from
/// anyone else; otherwise nodes could apply different dealer sets to one sharing and corrupt it.
fn group_contributions<'a>(
    dealers: &[u8],
    inbox: &'a BTreeMap<u8, Vec<(u8, ZeroShare)>>,
    owners: &[u8],
) -> Result<BTreeMap<u8, Vec<&'a ZeroShare>>, String> {
    if let Some(stray) = inbox.keys().find(|d| !dealers.contains(d)) {
        return Err(format!("contribution from node {stray}, which is not an announced dealer"));
    }
    let mut per_owner: BTreeMap<u8, Vec<&ZeroShare>> = owners.iter().map(|&o| (o, Vec::new())).collect();
    for &d in dealers {
        let items = inbox.get(&d).ok_or_else(|| format!("no contribution from dealer {d}"))?;
        for (owner, z) in items {
            let slot = per_owner
                .get_mut(owner)
                .ok_or_else(|| format!("dealer {d} sent a contribution for unknown sharing {owner}"))?;
            if slot.last().is_some_and(|prev| prev.dealer() == d) {
                return Err(format!("dealer {d} sent two contributions for sharing {owner}"));
            }
            slot.push(z);
        }
    }
    for (owner, zs) in &per_owner {
        if zs.len() != dealers.len() {
            return Err(format!("sharing {owner} has {} contributions for {} dealers", zs.len(), dealers.len()));
        }
    }
    Ok(per_owner)
}

type S = State<Arc<NodeShared>>;

async fn health(State(s): S) -> Json<NodeHealth> {
    let st = lock(&s.state);
    Json(NodeHealth {
        ok: true,
        id: st.id,
        session: st.session,
        crashed: st.crashed,
        key_epoch: st.key_epoch,
        custody_epoch: st.custody_epoch,
    })
}

async fn stats(State(s): S) -> Json<NodeStatsResp> {
    let (id, session, crashed) = {
        let st = lock(&s.state);
        (st.id, st.session, st.crashed)
    };
    // The sysinfo refresh is a system call per sample: off the async workers.
    let s2 = s.clone();
    let process = tokio::task::spawn_blocking(move || s2.probe.sample()).await.unwrap_or_default();
    Json(NodeStatsResp { id, session, crashed, traffic: s.net.stats(), process })
}

async fn setup(State(s): S, body: Bytes) -> NodeResult<SetupResp> {
    let req: SetupReq = parse(body)?;
    coordinator_only(req.from)?;
    if req.id == 0 || req.id > req.n || req.t == 0 || req.t > req.n {
        return Err(NodeErr::bad(format!("invalid setup: id {} n {} t {}", req.id, req.n, req.t)));
    }
    s.wipe_all();
    {
        let mut st = lock(&s.state);
        st.id = req.id;
        st.session = req.session;
        st.n = req.n;
        st.t = req.t;
        st.suite = Some(req.suite);
        st.chain_id = req.chain_id;
    }
    s.net.set_latency(req.latency);
    s.net.reset_stats();
    let suite = req.suite;
    let (keys, d) = blocking(move || {
        let t0 = Instant::now();
        let k = NodeKeyState::generate(suite)?;
        Ok((k, t0.elapsed()))
    })
    .await?;
    let public_key = to_hex(keys.public_key().as_bytes());
    let fp = keys.fingerprint();
    {
        let mut slot = lock(&s.keys);
        let mut st = lock(&s.state);
        if st.session != req.session {
            return Err(NodeErr::conflict("superseded by a newer setup"));
        }
        slot.current = Some(Arc::new(keys));
        st.key_epoch = Some(0);
    }
    s.log.info(format!(
        "node {} session {}: generated {suite} key {} in {:.2} ms",
        req.id,
        req.session,
        util::short(&fp),
        util::ms(d)
    ));
    Ok(Json(SetupResp { public_key, keygen_us: util::us(d) }))
}

async fn announce(State(s): S, body: Bytes) -> NodeResult<Ack> {
    let req: AnnounceReq = parse(body)?;
    coordinator_only(req.from)?;
    let ks = KeySet::from_bytes(&unhex(&req.keyset, "keyset").map_err(NodeErr::bad)?)?;
    let my_fp = lock(&s.keys).current.as_ref().map(|k| k.fingerprint());
    let mut st = lock(&s.state);
    st.check(req.session)?;
    if let Some(fp) = my_fp
        && ks.member(st.id - 1).map(|m| m.fingerprint()) != Some(fp)
    {
        return Err(NodeErr::conflict("announced key set does not list my key"));
    }
    st.keyset = Some(Arc::new(ks));
    st.peers = req.peers;
    Ok(Json(Ack::ok()))
}

async fn latency(State(s): S, body: Bytes) -> NodeResult<Ack> {
    let req: LatencyReq = parse(body)?;
    coordinator_only(req.from)?;
    lock(&s.state).check(req.session)?;
    s.net.set_latency(req.latency);
    Ok(Json(Ack::ok()))
}

async fn reset(State(s): S, body: Bytes) -> NodeResult<Ack> {
    let req: ControlReq = parse(body)?;
    coordinator_only(req.from)?;
    s.wipe_all();
    let mut st = lock(&s.state);
    *st = NodeState::default();
    Ok(Json(Ack::ok()))
}

/// Send `msgs` (destination id, message) to peers concurrently; error names the first failure.
async fn send_all<M: serde::Serialize>(
    s: &NodeShared,
    kind: Kind,
    peers: &BTreeMap<u8, String>,
    msgs: Vec<(u8, M)>,
) -> Result<(), NodeErr> {
    let mut futs = Vec::with_capacity(msgs.len());
    for (k, m) in &msgs {
        let url = peers.get(k).ok_or_else(|| NodeErr::conflict(format!("no address for node {k}")))?;
        futs.push(async move { (*k, s.net.call::<_, Ack>(kind, url, m).await) });
    }
    for (k, r) in futures_util::future::join_all(futs).await {
        r.map_err(|e| NodeErr::conflict(format!("{} to node {k} failed: {e}", kind.name())))?;
    }
    Ok(())
}

async fn custody_deal(State(s): S, body: Bytes) -> NodeResult<Ack> {
    let req: DealReq = parse(body)?;
    coordinator_only(req.from)?;
    let (id, session, params, peers) = {
        let st = lock(&s.state);
        st.check(req.session)?;
        st.alive()?;
        (st.id, st.session, st.params(), st.peers.clone())
    };
    let shares = {
        let k = lock(&s.keys).current.clone().ok_or_else(|| NodeErr::conflict("no signing key"))?;
        shamir::split_at_epoch(k.seed().expose_secret(), &params, req.epoch, &mut SysRng)?
    };
    let mut msgs = Vec::with_capacity(req.participants.len());
    for &k in &req.participants {
        if k == 0 || k > params.n {
            return Err(NodeErr::bad(format!("participant {k} out of range")));
        }
        let share = &shares[k as usize - 1];
        if k == id {
            lock(&s.state).deals.entry(req.epoch).or_default().insert(id, share.clone());
        } else {
            msgs.push((k, CustodyShareMsg { from: id, session, share: SecretHex::encode(&share.to_bytes()) }));
        }
    }
    drop(shares);
    send_all(&s, Kind::CustodyShare, &peers, msgs).await?;
    Ok(Json(Ack::ok()))
}

async fn custody_share(State(s): S, body: Bytes) -> NodeResult<Ack> {
    let msg: CustodyShareMsg = parse(body)?;
    let bytes = msg.share.decode().map_err(NodeErr::bad)?;
    let share = Share::from_bytes(&bytes)?;
    drop(bytes);
    let mut st = lock(&s.state);
    st.check(msg.session)?;
    st.alive()?;
    if msg.from == COORDINATOR || msg.from > st.n {
        return Err(NodeErr::refused(format!(
            "custody share from {}: only member nodes deal custody shares",
            msg.from
        )));
    }
    if share.index() != st.id || share.threshold() != st.t {
        return Err(NodeErr::refused("custody share with the wrong index or threshold"));
    }
    let epoch = share.epoch();
    if !st.deals.contains_key(&epoch) && st.deals.len() >= MAX_OPEN_DEALS {
        return Err(NodeErr::conflict("too many open custody deals"));
    }
    st.deals.entry(epoch).or_default().insert(msg.from, share);
    Ok(Json(Ack::ok()))
}

async fn custody_finalize(State(s): S, body: Bytes) -> NodeResult<CustodyResp> {
    let req: FinalizeReq = parse(body)?;
    coordinator_only(req.from)?;
    let t0 = Instant::now();
    let mut st = lock(&s.state);
    st.check(req.session)?;
    st.alive()?;
    let complete = st
        .deals
        .get(&req.epoch)
        .is_some_and(|d| d.len() == req.participants.len() && req.participants.iter().all(|o| d.contains_key(o)));
    if !complete {
        let have: Vec<u8> = st.deals.get(&req.epoch).map(|d| d.keys().copied().collect()).unwrap_or_default();
        return Err(NodeErr::conflict(format!(
            "custody deal for epoch {} incomplete: shares from {have:?}",
            req.epoch
        )));
    }
    let received = st.deals.remove(&req.epoch).expect("checked");
    // Replacing the map drops (and so zeroizes) every share of the previous custody epoch.
    st.custody = received;
    st.custody_epoch = Some(req.epoch);
    st.deals.retain(|&e, _| e > req.epoch);
    let commitments = st.commit_custody()?;
    Ok(Json(CustodyResp { epoch: req.epoch, commitments, compute_us: util::us(t0.elapsed()) }))
}

async fn refresh_deal(State(s): S, body: Bytes) -> NodeResult<ComputeResp> {
    let req: RefreshReq = parse(body)?;
    coordinator_only(req.from)?;
    let t0 = Instant::now();
    let (id, session, params, peers, owners) = {
        let st = lock(&s.state);
        st.check(req.session)?;
        st.alive()?;
        if st.custody_epoch != Some(req.epoch) {
            return Err(NodeErr::conflict(format!(
                "refresh for custody epoch {}, I hold {:?}",
                req.epoch, st.custody_epoch
            )));
        }
        if !req.dealers.contains(&st.id) {
            return Err(NodeErr::conflict("I am not a dealer of this round"));
        }
        (st.id, st.session, st.params(), st.peers.clone(), st.custody.keys().copied().collect::<Vec<u8>>())
    };
    let mut outbox: BTreeMap<u8, Vec<ContribItem>> = BTreeMap::new();
    let mut mine = Vec::with_capacity(owners.len());
    for &owner in &owners {
        let dealing = ZeroPolyDealing::new(id, req.epoch, &params, SEED_LEN, &mut SysRng)?;
        for &k in &req.dealers {
            let z = dealing.share_for(k).ok_or_else(|| NodeErr::bad(format!("dealer {k} out of range")))?;
            if k == id {
                mine.push((owner, z.clone()));
            } else {
                outbox.entry(k).or_default().push(ContribItem { owner, zero_share: SecretHex::encode(&z.to_bytes()) });
            }
        }
        // `dealing` drops here: evaluations for non-dealers are zeroized unsent.
    }
    let compute = t0.elapsed();
    {
        let mut st = lock(&s.state);
        admit_round(&mut st, req.round)?;
        let r = st.rounds.entry(req.round).or_default();
        r.start = Some((req.epoch, req.dealers.clone()));
        r.inbox.insert(id, mine);
    }
    let msgs = outbox
        .into_iter()
        .map(|(k, items)| (k, RefreshContribMsg { from: id, session, round: req.round, items }))
        .collect();
    send_all(&s, Kind::RefreshContrib, &peers, msgs).await?;
    Ok(Json(ComputeResp { compute_us: util::us(compute) }))
}

async fn refresh_contrib(State(s): S, body: Bytes) -> NodeResult<Ack> {
    let msg: RefreshContribMsg = parse(body)?;
    let mut zs = Vec::with_capacity(msg.items.len());
    for item in &msg.items {
        let bytes = item.zero_share.decode().map_err(NodeErr::bad)?;
        zs.push((item.owner, ZeroShare::from_bytes(&bytes)?));
    }
    let mut st = lock(&s.state);
    st.check(msg.session)?;
    st.alive()?;
    if zs.iter().any(|(_, z)| z.dealer() != msg.from || z.recipient() != st.id) {
        return Err(NodeErr::refused("refresh contribution with the wrong dealer or recipient"));
    }
    admit_round(&mut st, msg.round)?;
    st.rounds.entry(msg.round).or_default().inbox.insert(msg.from, zs);
    Ok(Json(Ack::ok()))
}

/// Admit a message of refresh round `round`: refuse stragglers of finished rounds, drop the
/// buffered state of every older round, and bound the number of open rounds.
fn admit_round(st: &mut NodeState, round: u64) -> Result<(), NodeErr> {
    if round < st.max_round {
        return Err(NodeErr::conflict(format!(
            "refresh round {round} is older than round {} (straggler refused)",
            st.max_round
        )));
    }
    if round > st.max_round {
        st.max_round = round;
        // Dropping a round zeroizes every contribution it buffered.
        st.rounds.retain(|&k, _| k >= round);
    }
    if !st.rounds.contains_key(&round) && st.rounds.len() >= MAX_OPEN_ROUNDS {
        return Err(NodeErr::conflict("too many open refresh rounds"));
    }
    Ok(())
}

fn round_check<'a>(st: &'a NodeState, req: &RefreshReq) -> Result<(&'a Round, Vec<u8>), NodeErr> {
    let r =
        st.rounds.get(&req.round).ok_or_else(|| NodeErr::conflict(format!("unknown refresh round {}", req.round)))?;
    match &r.start {
        Some((e, d)) if *e == req.epoch && *d == req.dealers => {}
        _ => return Err(NodeErr::conflict(format!("refresh round {} was started with other parameters", req.round))),
    }
    Ok((r, st.custody.keys().copied().collect()))
}

async fn refresh_validate(State(s): S, body: Bytes) -> NodeResult<Ack> {
    let req: RefreshReq = parse(body)?;
    coordinator_only(req.from)?;
    let st = lock(&s.state);
    st.check(req.session)?;
    st.alive()?;
    let (r, owners) = round_check(&st, &req)?;
    let per_owner = group_contributions(&req.dealers, &r.inbox, &owners).map_err(NodeErr::conflict)?;
    for (owner, share) in &st.custody {
        validate_refresh(share, &per_owner[owner])?;
    }
    Ok(Json(Ack::ok()))
}

async fn refresh_commit(State(s): S, body: Bytes) -> NodeResult<CustodyResp> {
    let req: RefreshReq = parse(body)?;
    coordinator_only(req.from)?;
    let t0 = Instant::now();
    let mut guard = lock(&s.state);
    let st = &mut *guard;
    st.check(req.session)?;
    st.alive()?;
    round_check(st, &req)?;
    let r = st.rounds.remove(&req.round).expect("checked");
    let owners: Vec<u8> = st.custody.keys().copied().collect();
    let per_owner = group_contributions(&req.dealers, &r.inbox, &owners).map_err(NodeErr::conflict)?;
    // All or nothing: validate every sharing before touching any share.
    for (owner, share) in &st.custody {
        validate_refresh(share, &per_owner[owner])?;
    }
    for (owner, share) in st.custody.iter_mut() {
        refresh_share_in_place(share, &per_owner[owner])?;
    }
    drop(per_owner);
    drop(r); // every received contribution zeroizes here
    st.custody_epoch = Some(req.epoch + 1);
    st.rounds.retain(|&k, _| k > req.round);
    let commitments = st.commit_custody()?;
    Ok(Json(CustodyResp { epoch: req.epoch + 1, commitments, compute_us: util::us(t0.elapsed()) }))
}

async fn refresh_abort(State(s): S, body: Bytes) -> NodeResult<Ack> {
    let req: RefreshReq = parse(body)?;
    coordinator_only(req.from)?;
    let mut st = lock(&s.state);
    st.check(req.session)?;
    st.rounds.remove(&req.round);
    Ok(Json(Ack::ok()))
}

async fn custody_drop(State(s): S, body: Bytes) -> NodeResult<Ack> {
    let req: CustodyDropReq = parse(body)?;
    coordinator_only(req.from)?;
    let mut st = lock(&s.state);
    st.check(req.session)?;
    // Dropping zeroizes: buffered deal shares, refresh contributions, and (with `current`) the
    // custody shares and their salts.
    st.deals.clear();
    st.rounds.clear();
    if req.current {
        st.custody.clear();
        st.salts.clear();
        st.custody_epoch = None;
    }
    Ok(Json(Ack::ok()))
}

async fn sign(State(s): S, body: Bytes) -> NodeResult<SignResp> {
    let req: SignReq = parse(body)?;
    coordinator_only(req.from)?;
    let tx = Transaction::from_bytes(&unhex(&req.tx, "tx").map_err(NodeErr::bad)?)?;
    let (ks, idx) = {
        let st = lock(&s.state);
        st.check(req.session)?;
        st.alive()?;
        if tx.chain_id != st.chain_id {
            return Err(NodeErr::conflict(format!(
                "transaction for chain {}, I serve chain {}",
                tx.chain_id, st.chain_id
            )));
        }
        (st.keyset.clone().ok_or_else(|| NodeErr::conflict("no key set"))?, st.id - 1)
    };
    if tx.epoch != ks.epoch() {
        return Err(NodeErr::conflict(format!(
            "transaction epoch {} is not my key set epoch {}",
            tx.epoch,
            ks.epoch()
        )));
    }
    let s2 = s.clone();
    let (auth, d) = blocking(move || {
        let keys = {
            let slot = lock(&s2.keys);
            let keys = slot.current.clone().ok_or_else(|| NodeErr::conflict("no signing key"))?;
            if let Payload::RotateKeySet(tr) = &tx.payload {
                // Endorse a rotation only if it installs the key this node prepared.
                let pending = slot
                    .pending
                    .as_ref()
                    .ok_or_else(|| NodeErr::conflict("rotation requested but no prepared evolution"))?;
                ks.check_transition(tr)?;
                if tr.new_keyset().member(idx) != Some(pending.next_public_key()) {
                    return Err(NodeErr::conflict("rotation does not carry my prepared next key"));
                }
            }
            keys
        }; // slot lock released: the signature below does not block other handlers
        let t0 = Instant::now();
        let auth = tx.authorize(&ks, idx, keys.secret_key())?;
        Ok((auth, t0.elapsed()))
    })
    .await?;
    Ok(Json(SignResp { authorization: to_hex(&auth.to_bytes()), sign_us: util::us(d) }))
}

async fn rotate_prepare(State(s): S, body: Bytes) -> NodeResult<PrepareResp> {
    let req: ControlReq = parse(body)?;
    coordinator_only(req.from)?;
    {
        let st = lock(&s.state);
        st.check(req.session)?;
        st.alive()?;
    }
    let mut fresh = Zeroizing::new([0u8; 32]);
    SysRng.try_fill_bytes(fresh.as_mut_slice()).map_err(|_| NodeErr::conflict("OS RNG failure"))?;
    let s2 = s.clone();
    let resp = blocking(move || {
        let k = lock(&s2.keys).current.clone().ok_or_else(|| NodeErr::conflict("no signing key"))?;
        let t0 = Instant::now();
        let p = k.prepare_evolve(fresh.as_slice())?;
        let resp = PrepareResp {
            statement: to_hex(&p.statement().to_bytes()),
            public_key: to_hex(p.next_public_key().as_bytes()),
            prepare_us: util::us(t0.elapsed()),
        };
        lock(&s2.keys).pending = Some(p);
        Ok(resp)
    })
    .await?;
    Ok(Json(resp))
}

async fn rotate_commit(State(s): S, body: Bytes) -> NodeResult<CommittedResp> {
    let req: RotateCommitReq = parse(body)?;
    coordinator_only(req.from)?;
    let ks = KeySet::from_bytes(&unhex(&req.keyset, "keyset").map_err(NodeErr::bad)?)?;
    let (idx, current_epoch) = {
        let st = lock(&s.state);
        st.check(req.session)?;
        st.alive()?;
        (st.id - 1, st.keyset.as_ref().ok_or_else(|| NodeErr::conflict("no key set"))?.epoch())
    };
    let s2 = s.clone();
    let (resp, ks) = blocking(move || {
        let (pending, old) = {
            let mut slot = lock(&s2.keys);
            let pending = slot.pending.take().ok_or_else(|| NodeErr::conflict("no prepared evolution"))?;
            if ks.epoch() != current_epoch + 1 || ks.member(idx) != Some(pending.next_public_key()) {
                slot.pending = Some(pending);
                return Err(NodeErr::conflict("committed key set does not carry my prepared key"));
            }
            let old = slot.current.take().ok_or_else(|| NodeErr::conflict("no signing key"))?;
            (pending, old)
        };
        // Waits for a straggling signature with the old key (none is expected: rotation excludes
        // transactions) so the old state is owned, and so erased, here.
        let old = sole_key(old);
        let t0 = Instant::now();
        let new = old.commit(pending)?; // the old seed and key are erased here
        let resp = CommittedResp {
            epoch: new.epoch(),
            fingerprint: to_hex(&new.fingerprint()),
            commit_us: util::us(t0.elapsed()),
        };
        lock(&s2.keys).current = Some(Arc::new(new));
        Ok((resp, ks))
    })
    .await?;
    {
        let mut st = lock(&s.state);
        st.keyset = Some(Arc::new(ks));
        st.key_epoch = Some(resp.epoch);
    }
    Ok(Json(resp))
}

async fn rotate_abort(State(s): S, body: Bytes) -> NodeResult<Ack> {
    let req: ControlReq = parse(body)?;
    coordinator_only(req.from)?;
    lock(&s.state).check(req.session)?;
    lock(&s.keys).pending = None;
    Ok(Json(Ack::ok()))
}

async fn crash(State(s): S, body: Bytes) -> NodeResult<Ack> {
    let req: ControlReq = parse(body)?;
    coordinator_only(req.from)?;
    lock(&s.state).check(req.session)?;
    *lock(&s.keys) = KeySlot::default();
    let id = {
        let mut st = lock(&s.state);
        st.wipe_secrets();
        st.crashed = true;
        st.id
    };
    s.log.info(format!("node {id}: crashed (memory wiped)"));
    Ok(Json(Ack::ok()))
}

async fn recover_begin(State(s): S, body: Bytes) -> NodeResult<Ack> {
    let req: RecoverBeginReq = parse(body)?;
    coordinator_only(req.from)?;
    let ks = KeySet::from_bytes(&unhex(&req.keyset, "keyset").map_err(NodeErr::bad)?)?;
    let mut commitments = BTreeMap::new();
    for (h, c) in &req.commitments {
        let b = unhex(c, "commitment").map_err(NodeErr::bad)?;
        commitments
            .insert(*h, <[u8; 32]>::try_from(b.as_slice()).map_err(|_| NodeErr::bad("commitment must be 32 bytes"))?);
    }
    let mut st = lock(&s.state);
    if st.id == 0
        && let Some(idn) = &req.identity
    {
        // A node that lost its memory outside the crash API (restarted process): it rejoins its
        // session as a crashed node, with the identity the coordinator recorded for it.
        if idn.id == 0 || idn.id > idn.n || idn.t == 0 || idn.t > idn.n {
            return Err(NodeErr::bad(format!("invalid identity: id {} n {} t {}", idn.id, idn.n, idn.t)));
        }
        st.id = idn.id;
        st.session = req.session;
        st.n = idn.n;
        st.t = idn.t;
        st.suite = Some(idn.suite);
        st.chain_id = idn.chain_id;
        st.crashed = true;
        st.max_round = 0;
        s.net.set_latency(idn.latency.clone());
    }
    st.check(req.session)?;
    if !st.crashed {
        return Err(NodeErr::conflict("node is not crashed"));
    }
    if req.helpers.len() < st.t as usize {
        return Err(NodeErr::conflict(format!("{} helpers < threshold {}", req.helpers.len(), st.t)));
    }
    st.keyset = Some(Arc::new(ks));
    st.peers = req.peers;
    st.recovery =
        Some(Recovery { helpers: req.helpers, custody_epoch: req.custody_epoch, commitments, shares: BTreeMap::new() });
    Ok(Json(Ack::ok()))
}

async fn recover_help(State(s): S, body: Bytes) -> NodeResult<Ack> {
    let req: RecoverHelpReq = parse(body)?;
    coordinator_only(req.from)?;
    // A custody share of `owner`'s seed is released only to `owner` itself.
    if req.to != req.owner {
        return Err(NodeErr::refused(format!(
            "send node {}'s custody share to node {}: only its owner may receive it",
            req.owner, req.to
        )));
    }
    let (id, session, url, msg_share, msg_salt) = {
        let st = lock(&s.state);
        st.check(req.session)?;
        st.alive()?;
        let share = st.custody.get(&req.owner).ok_or_else(|| NodeErr::conflict("no custody share for that owner"))?;
        let salt = st.salts.get(&req.owner).ok_or_else(|| NodeErr::conflict("no salt for that share"))?;
        let url =
            st.peers.get(&req.to).ok_or_else(|| NodeErr::conflict(format!("no address for node {}", req.to)))?.clone();
        (st.id, st.session, url, SecretHex::encode(&share.to_bytes()), SecretHex::encode(salt.expose_secret()))
    };
    let msg = RecoveryShareMsg { from: id, session, share: msg_share, salt: msg_salt };
    s.net
        .call::<_, Ack>(Kind::RecoveryShare, &url, &msg)
        .await
        .map_err(|e| NodeErr::conflict(format!("recovery share to node {} failed: {e}", req.to)))?;
    Ok(Json(Ack::ok()))
}

async fn recovery_share(State(s): S, body: Bytes) -> NodeResult<Ack> {
    let msg: RecoveryShareMsg = parse(body)?;
    let share = Share::from_bytes(&msg.share.decode().map_err(NodeErr::bad)?)?;
    let salt_bytes = msg.salt.decode().map_err(NodeErr::bad)?;
    let mut arr = Zeroizing::new([0u8; 32]);
    if salt_bytes.len() != 32 {
        return Err(NodeErr::bad("salt must be 32 bytes"));
    }
    arr.copy_from_slice(&salt_bytes);
    let salt = CommitmentSalt::from_bytes(&mut arr);
    let mut st = lock(&s.state);
    st.check(msg.session)?;
    let rec = st.recovery.as_mut().ok_or_else(|| NodeErr::conflict("no recovery in progress"))?;
    if share.index() != msg.from {
        return Err(NodeErr::refused(format!("recovery share from node {} carries index {}", msg.from, share.index())));
    }
    if !rec.helpers.contains(&msg.from) {
        return Err(NodeErr::refused(format!("recovery share from node {}, which is not a listed helper", msg.from)));
    }
    if share.epoch() != rec.custody_epoch {
        return Err(NodeErr::conflict(format!(
            "recovery share of custody epoch {}, expected {}",
            share.epoch(),
            rec.custody_epoch
        )));
    }
    rec.shares.insert(msg.from, (share, salt));
    Ok(Json(Ack::ok()))
}

async fn recover_finish(State(s): S, body: Bytes) -> NodeResult<RecoveredResp> {
    let req: ControlReq = parse(body)?;
    coordinator_only(req.from)?;
    let t0 = Instant::now();
    let (rec, ks, idx, suite) = {
        let mut st = lock(&s.state);
        st.check(req.session)?;
        let rec = st.recovery.take().ok_or_else(|| NodeErr::conflict("no recovery in progress"))?;
        let ks = st.keyset.clone().ok_or_else(|| NodeErr::conflict("no key set"))?;
        (rec, ks, st.id - 1, st.suite.ok_or_else(|| NodeErr::conflict("no suite"))?)
    };
    let missing: Vec<u8> = rec.helpers.iter().copied().filter(|h| !rec.shares.contains_key(h)).collect();
    if !missing.is_empty() {
        return Err(NodeErr::conflict(format!("no recovery share from helpers {missing:?}")));
    }
    let (state, used, checked) = blocking(move || {
        let mut checked = 0u8;
        for (h, (share, salt)) in &rec.shares {
            if let Some(c) = rec.commitments.get(h) {
                if !ShareCommitment(*c).verify(share, salt) {
                    return Err(NodeErr::conflict(format!(
                        "share from helper {h} does not match the commitment it published (malicious or corrupted helper)"
                    )));
                }
                checked += 1;
            }
        }
        let shares: Vec<&Share> = rec.shares.values().map(|(s, _)| s).collect();
        // Checked reconstruction: one epoch, >= t shares; shares beyond t must be consistent.
        let secret = shamir::reconstruct(&shares)?;
        let seed = MasterSeed::from_slice(&secret)?;
        drop(secret);
        let state = NodeKeyState::new(seed, ks.epoch(), suite);
        if ks.member(idx) != Some(state.public_key()) {
            return Err(NodeErr::conflict("recovered seed does not derive my on-chain key"));
        }
        Ok((state, shares.len() as u8, checked))
    })
    .await?;
    let resp = RecoveredResp {
        epoch: state.epoch(),
        fingerprint: to_hex(&state.fingerprint()),
        shares_used: used,
        commitments_checked: checked,
        compute_us: util::us(t0.elapsed()),
    };
    lock(&s.keys).current = Some(Arc::new(state));
    {
        let mut st = lock(&s.state);
        st.crashed = false;
        st.key_epoch = Some(resp.epoch);
    }
    s.log.info(format!("node {}: recovered key epoch {} from {used} custody shares", idx + 1, resp.epoch));
    Ok(Json(resp))
}

async fn compromise(State(s): S, body: Bytes) -> NodeResult<CompromiseResp> {
    let req: CompromiseReq = parse(body)?;
    coordinator_only(req.from)?;
    let caps = req.capabilities;
    let (key_epoch, key_fp, pending_epoch) = {
        let slot = lock(&s.keys);
        (
            slot.current.as_ref().map(|k| k.epoch()),
            slot.current.as_ref().map(|k| to_hex(&k.fingerprint())),
            slot.pending.as_ref().map(|p| p.statement().to_epoch),
        )
    };
    let st = lock(&s.state);
    st.check(req.session)?;
    let mut resp = CompromiseResp { node: st.id, alive: !st.crashed, ..Default::default() };
    if caps.contains(&Capability::ReadSeed) {
        resp.key_epoch = key_epoch;
        resp.key_fingerprint = key_fp;
    }
    if caps.contains(&Capability::ReadShares) {
        resp.custody_epoch = st.custody_epoch;
        resp.share_owners = st.custody.keys().copied().collect();
    }
    if caps.contains(&Capability::MemorySnapshot) {
        let mut key_epochs: Vec<u64> = key_epoch.into_iter().chain(pending_epoch).collect();
        key_epochs.dedup();
        let mut custody_epochs: Vec<u64> = st.custody_epoch.into_iter().chain(st.deals.keys().copied()).collect();
        custody_epochs.sort_unstable();
        custody_epochs.dedup();
        resp.memory = Some(MemoryInventory {
            key_epochs_present: key_epochs,
            custody_epochs_present: custody_epochs,
            salts_held: st.salts.len(),
            open_refresh_rounds: st.rounds.len(),
            recovery_in_progress: st.recovery.is_some(),
        });
    }
    Ok(Json(resp))
}

/// The internal API router of a node.
pub fn router(shared: Arc<NodeShared>) -> Router {
    Router::new()
        .route(Kind::Health.path(), get(health))
        .route(Kind::CustodyDrop.path(), post(custody_drop))
        .route(Kind::Stats.path(), get(stats))
        .route(Kind::Setup.path(), post(setup))
        .route(Kind::Announce.path(), post(announce))
        .route(Kind::Latency.path(), post(latency))
        .route(Kind::Reset.path(), post(reset))
        .route(Kind::CustodyDeal.path(), post(custody_deal))
        .route(Kind::CustodyShare.path(), post(custody_share))
        .route(Kind::CustodyFinalize.path(), post(custody_finalize))
        .route(Kind::RefreshDeal.path(), post(refresh_deal))
        .route(Kind::RefreshContrib.path(), post(refresh_contrib))
        .route(Kind::RefreshValidate.path(), post(refresh_validate))
        .route(Kind::RefreshCommit.path(), post(refresh_commit))
        .route(Kind::RefreshAbort.path(), post(refresh_abort))
        .route(Kind::Sign.path(), post(sign))
        .route(Kind::RotatePrepare.path(), post(rotate_prepare))
        .route(Kind::RotateCommit.path(), post(rotate_commit))
        .route(Kind::RotateAbort.path(), post(rotate_abort))
        .route(Kind::Crash.path(), post(crash))
        .route(Kind::RecoverBegin.path(), post(recover_begin))
        .route(Kind::RecoverHelp.path(), post(recover_help))
        .route(Kind::RecoveryShare.path(), post(recovery_share))
        .route(Kind::RecoverFinish.path(), post(recover_finish))
        .route(Kind::Compromise.path(), post(compromise))
        .layer(DefaultBodyLimit::max(32 << 20))
        .with_state(shared)
}

/// A running node (server task + registration heartbeat).
pub struct NodeHandle {
    /// Shared state (the lab adversary and test hooks read it in-process).
    pub shared: Arc<NodeShared>,
    /// Bound address of the internal API.
    pub addr: SocketAddr,
    tasks: Vec<JoinHandle<()>>,
}

impl NodeHandle {
    /// Stop the server and the heartbeat.
    pub fn shutdown(&self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for NodeHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// How to start a node.
#[derive(Clone, Debug)]
pub struct NodeOptions {
    /// Address for the internal API (port 0 = any free port).
    pub listen: SocketAddr,
    /// Coordinator internal API base URL (`http://host:9000`).
    pub coordinator_url: String,
    /// Base URL to register with instead of `source IP + port`.
    pub advertise: Option<String>,
}

/// Start a node: bind, serve, and register with the coordinator (retrying every second until it
/// answers, then re-registering every 5 s so a restarted coordinator finds it again).
pub async fn spawn_node(opts: NodeOptions, log: Logger) -> std::io::Result<NodeHandle> {
    let listener = TcpListener::bind(opts.listen).await?;
    let addr = listener.local_addr()?;
    let shared = Arc::new(NodeShared::new(log.clone()));
    let app = router(shared.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let reg_shared = shared.clone();
    let heartbeat = tokio::spawn(async move {
        let req = RegisterReq { listen_port: addr.port(), advertise: opts.advertise.clone() };
        let mut registered = false;
        loop {
            match reg_shared.net.call_control::<_, RegisterResp>(Kind::Register, &opts.coordinator_url, &req).await {
                Ok(r) => {
                    if !registered {
                        log.info(format!("registered with the coordinator as {} (position {})", r.url, r.position));
                    }
                    registered = true;
                }
                Err(e) => {
                    if registered {
                        log.info(format!("coordinator unreachable: {e}"));
                    }
                    registered = false;
                }
            }
            tokio::time::sleep(if registered { Duration::from_secs(5) } else { Duration::from_secs(1) }).await;
        }
    });
    Ok(NodeHandle { shared, addr, tasks: vec![server, heartbeat] })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn inbox_for(recipient: u8, dealers: &[u8], owners: &[u8]) -> BTreeMap<u8, Vec<(u8, ZeroShare)>> {
        let mut rng = ChaCha20Rng::from_seed([3; 32]);
        let params = Params { t: 3, n: 5 };
        let mut inbox = BTreeMap::new();
        for &d in dealers {
            let items = owners
                .iter()
                .map(|&o| {
                    let dealing = ZeroPolyDealing::new(d, 0, &params, SEED_LEN, &mut rng).unwrap();
                    (o, dealing.share_for(recipient).unwrap().clone())
                })
                .collect();
            inbox.insert(d, items);
        }
        inbox
    }

    #[test]
    fn refresh_round_requires_exactly_the_announced_dealer_set() {
        let owners = [1u8, 2, 3, 4, 5];
        let dealers = [1u8, 2, 3, 4, 5];
        let full = inbox_for(1, &dealers, &owners);
        assert!(group_contributions(&dealers, &full, &owners).is_ok());
        let mut missing = inbox_for(1, &dealers, &owners);
        missing.get_mut(&5).unwrap().retain(|(o, _)| *o != 4);
        assert!(group_contributions(&dealers, &missing, &owners).is_err());
        let mut absent = inbox_for(1, &dealers, &owners);
        absent.remove(&5);
        assert!(group_contributions(&dealers, &absent, &owners).is_err());
        assert!(group_contributions(&[1, 2, 3, 4], &full, &owners).is_err());
        assert!(group_contributions(&dealers, &full, &owners[..4]).is_err());
    }

    #[test]
    fn parse_reports_position_not_content() {
        let body = Bytes::from_static(br#"{"from": "deadbeefcafe"}"#);
        let err = parse::<ControlReq>(body).unwrap_err();
        assert!(!err.1.contains("deadbeef"), "{}", err.1);
    }

    #[test]
    fn control_messages_only_from_the_coordinator() {
        assert!(coordinator_only(0).is_ok());
        let e = coordinator_only(2).unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN);
        assert!(e.1.starts_with("refused"));
    }
}
