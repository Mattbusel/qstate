//! Distributed demonstration: `N` node threads and a coordinator that talk only through serialized
//! messages over `std::sync::mpsc` channels.
//!
//! What it shows, in order:
//! 1. Each node generates its own evolving hybrid (ML-DSA-87 + SLH-DSA-SHAKE-256f) key from a fresh
//!    OS-random seed. The coordinator learns only public keys and builds a `T`-of-`N` key set.
//! 2. Layer B custody: every node Shamir-shares its 32-byte master seed `T`-of-`N` to all nodes.
//! 3. Proactive refresh rounds (HJKY zero-sharing) fire on a short timer and move every custody
//!    share to a new epoch.
//! 4. Layer A signing: a chain `Transaction` is authorized by `T` independent hybrid signatures. No
//!    key is ever reconstructed for signing.
//! 5. Key-set rotation: every node ratchets its key forward with fresh entropy; the transition is
//!    endorsed (on chain) by `T` OLD keys; nodes then erase the old keys and re-share their new seeds.
//! 6. A mobile adversary reads the memory of nodes 1, 2 and 4, one node per custody refresh epoch,
//!    all within key epoch 1. (a) Custody: the three custody shares of node 5's seed come from three
//!    different refresh epochs and do not reveal it. (b) Signing: the adversary does obtain nodes 1,
//!    2 and 4's own seeds and keys; custody refresh does not change signing keys, so these three
//!    key-epoch-1 keys authorize a theft that `Ledger::validate` accepts until the next rotation.
//!    Layer A's usable window is the rotation period (DESIGN.md Finding 1).
//! 7. Insider requests are refused: frames injected as a compromised node 1 (asking nodes 2 and 4 to
//!    send node 5's custody shares to node 1, or to sign) are rejected, and a recovery-share request
//!    addressed to anyone but the share's owner is rejected even from the coordinator.
//! 8. Node 3 crashes. The others keep refreshing and still authorize payments (4 alive >= T).
//! 9. A replacement node 3 recovers its seed from the current-epoch custody shares of the others and
//!    checks it against the on-chain key set.
//! 10. Node 3 resumes signing.
//! 11. A second rotation (key epoch 1 -> 2) closes the signing window of step 6: the held theft and
//!     a re-signed one are rejected, and the stolen keys ratcheted without fresh entropy match nothing.
//! 12. Control: the same three nodes copied within ONE refresh epoch do reveal node 5's seed, so
//!     step 6a failed because of the refresh, not because the attack code is blind.
//!
//! Every message is encoded with this file's own length-prefixed format and decoded by the
//! receiver; frames that carry secret shares live in `Zeroizing` buffers sized up front (no
//! reallocation copies). The in-process channels stand in for authenticated, encrypted links (the
//! `from` field is trusted as if authenticated); a deployment needs real post-quantum secure channels
//! (not provided here), and the custody refresh is not verifiable (research gap G2: no post-quantum
//! VSS), so it assumes honest-but-curious dealers.
//!
//! Trust in the coordinator: nodes accept control messages (key set announcements, custody deals,
//! refresh starts, signing and rotation requests, recovery requests, and the demo's crash and
//! compromise hooks) only from the coordinator, and approve every well-formed signing request (real
//! approval policy is application-specific). Custody shares for a recovery are released only to the
//! address of the share's owner, so neither a node nor the coordinator can redirect them to a third
//! party. Whoever binds an owner's address to a machine (here the coordinator, which starts the
//! replacement node) can still receive that owner's seed: recovery authorization is a single point of
//! trust for Layer B in this demo. A `t`-of-`n` approval of each recovery over authenticated
//! channels, or HJKY share recovery with blinding polynomials, would remove it; neither is
//! implemented.
//!
//! Timings are single-run `Instant` readings on whatever machine runs this, for orientation only;
//! the benches are the measurements. Run: `cargo run --release --example distributed_demo`

use std::collections::{BTreeMap, HashMap};
use std::error::Error as StdError;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use qstate::chain::{AccountId, CHAIN_TX_CTX, Effect, Ledger, Payload, SignedTransaction, Transaction};
use qstate::hash::to_hex;
use qstate::keys::{HybridPublicKey, HybridSecretKey, MasterSeed, SEED_LEN, SlhParams};
use qstate::policy::{Authorization, KeySet, KeySetTransition};
use qstate::proactive::{ZeroPolyDealing, ZeroShare, refresh_share_in_place, validate_refresh};
use qstate::ratchet::{NodeKeyState, PendingEvolution, RotationStatement};
use qstate::shamir::{self, Params, Share};
use rand::rngs::SysRng;
use rand_core::TryRng;
use zeroize::Zeroizing;

const N: u8 = 5;
const T: u8 = 3;
const PARAMS: SlhParams = SlhParams::Shake256f;
const CHAIN: u64 = 9001;
const REFRESH_INTERVAL: Duration = Duration::from_millis(25);
const TIMEOUT: Duration = Duration::from_secs(120);
const COORDINATOR: u8 = 0;
const CRASHED: u8 = 3;
const TARGET: u8 = 5;
const MAX_FIELD: usize = 1 << 20;

type Res<T> = Result<T, Box<dyn StdError + Send + Sync>>;
type Frame = Zeroizing<Vec<u8>>;
/// Refresh contributions for one recipient: (sharing owner, encoded `ZeroShare`).
type ContribItems = Vec<(u8, Zeroizing<Vec<u8>>)>;

fn short(b: &[u8]) -> String {
    to_hex(&b[..8.min(b.len())])
}

fn us(d: Duration) -> u64 {
    d.as_micros() as u64
}

fn from_us(v: u64) -> Duration {
    Duration::from_micros(v)
}

fn step(title: &str) {
    println!("\n== {title}");
}

// ---------------------------------------------------------------------------------------------
// Wire format: tag byte, then fixed-width LE integers and u32-LE length-prefixed byte strings.
// Envelope: from ‖ to ‖ u32-LE body length ‖ body. Decoding is strict (no trailing bytes).
// ---------------------------------------------------------------------------------------------

struct Wire(Zeroizing<Vec<u8>>);

impl Wire {
    /// Start a message. `cap` is the exact (or upper-bound) size, so a buffer holding secrets is
    /// never reallocated (a reallocation would leave an unzeroized copy behind).
    fn new(tag: u8, cap: usize) -> Self {
        let mut v = Zeroizing::new(Vec::with_capacity(cap.max(16)));
        v.push(tag);
        Wire(v)
    }
    fn u8(mut self, v: u8) -> Self {
        self.0.push(v);
        self
    }
    fn u64(mut self, v: u64) -> Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn bytes(mut self, b: &[u8]) -> Self {
        self.0.extend_from_slice(&(b.len() as u32).to_le_bytes());
        self.0.extend_from_slice(b);
        self
    }
}

struct Rd<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.buf.len()).ok_or("truncated message")?;
        let out = &self.buf[self.at..end];
        self.at = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }
    fn u64(&mut self) -> Result<u64, &'static str> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }
    fn bytes(&mut self) -> Result<&'a [u8], &'static str> {
        let n = self.u32()? as usize;
        if n > MAX_FIELD {
            return Err("field too long");
        }
        self.take(n)
    }
    fn vec(&mut self) -> Result<Vec<u8>, &'static str> {
        Ok(self.bytes()?.to_vec())
    }
    fn secret(&mut self) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        Ok(Zeroizing::new(self.bytes()?.to_vec()))
    }
    fn string(&mut self) -> Result<String, &'static str> {
        String::from_utf8(self.vec()?).map_err(|_| "invalid UTF-8")
    }
    fn done(&self) -> Result<(), &'static str> {
        if self.at == self.buf.len() { Ok(()) } else { Err("trailing bytes") }
    }
}

/// Every message in the protocol. Payloads that are secret shares are `Zeroizing`.
enum Msg {
    // coordinator -> node
    AnnounceKeySet { keyset: Vec<u8> },
    DealCustody { epoch: u64, participants: Vec<u8> },
    RefreshStart { round: u64, epoch: u64, dealers: Vec<u8> },
    SignRequest { req: u64, tx: Vec<u8> },
    RotatePrepare,
    RotateCommit { keyset: Vec<u8> },
    BeginRecovery { helpers: Vec<u8> },
    RecoverHelp { owner: u8, to: u8 },
    Compromise { owner: u8 },
    Crash,
    Shutdown,
    // node -> node (secret)
    CustodyShare { owner: u8, share: Zeroizing<Vec<u8>> },
    RefreshContrib { round: u64, items: ContribItems },
    RecoveryShare { owner: u8, share: Zeroizing<Vec<u8>> },
    // node -> coordinator
    Hello { pk: Vec<u8>, keygen_us: u64 },
    CustodyReady { epoch: u64 },
    RefreshDone { round: u64, epoch: u64, compute_us: u64 },
    SignResponse { req: u64, auth: Vec<u8>, sign_us: u64 },
    SignRefused { req: u64, reason: String },
    RotationProposal { statement: Vec<u8>, pk: Vec<u8>, prepare_us: u64 },
    Committed { epoch: u64, fingerprint: Vec<u8>, commit_us: u64 },
    Recovered { epoch: u64, fingerprint: Vec<u8>, shares_used: u8, compute_us: u64 },
    Leak { share: Zeroizing<Vec<u8>>, seed: Zeroizing<Vec<u8>>, key_epoch: u64 },
    Error { what: String },
}

impl Msg {
    /// Messages that instruct a node to act; nodes accept them only from the coordinator.
    fn is_control(&self) -> bool {
        matches!(
            self,
            Msg::AnnounceKeySet { .. }
                | Msg::DealCustody { .. }
                | Msg::RefreshStart { .. }
                | Msg::SignRequest { .. }
                | Msg::RotatePrepare
                | Msg::RotateCommit { .. }
                | Msg::BeginRecovery { .. }
                | Msg::RecoverHelp { .. }
                | Msg::Compromise { .. }
                | Msg::Crash
                | Msg::Shutdown
        )
    }

    fn kind(&self) -> &'static str {
        match self {
            Msg::AnnounceKeySet { .. } => "AnnounceKeySet",
            Msg::DealCustody { .. } => "DealCustody",
            Msg::RefreshStart { .. } => "RefreshStart",
            Msg::SignRequest { .. } => "SignRequest",
            Msg::RotatePrepare => "RotatePrepare",
            Msg::RotateCommit { .. } => "RotateCommit",
            Msg::BeginRecovery { .. } => "BeginRecovery",
            Msg::RecoverHelp { .. } => "RecoverHelp",
            Msg::Compromise { .. } => "Compromise",
            Msg::Crash => "Crash",
            Msg::Shutdown => "Shutdown",
            Msg::CustodyShare { .. } => "CustodyShare",
            Msg::RefreshContrib { .. } => "RefreshContrib",
            Msg::RecoveryShare { .. } => "RecoveryShare",
            Msg::Hello { .. } => "Hello",
            Msg::CustodyReady { .. } => "CustodyReady",
            Msg::RefreshDone { .. } => "RefreshDone",
            Msg::SignResponse { .. } => "SignResponse",
            Msg::SignRefused { .. } => "SignRefused",
            Msg::RotationProposal { .. } => "RotationProposal",
            Msg::Committed { .. } => "Committed",
            Msg::Recovered { .. } => "Recovered",
            Msg::Leak { .. } => "Leak",
            Msg::Error { .. } => "Error",
        }
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let w = match self {
            Msg::AnnounceKeySet { keyset } => Wire::new(1, 5 + keyset.len()).bytes(keyset),
            Msg::DealCustody { epoch, participants } => {
                Wire::new(2, 13 + participants.len()).u64(*epoch).bytes(participants)
            }
            Msg::RefreshStart { round, epoch, dealers } => {
                Wire::new(3, 21 + dealers.len()).u64(*round).u64(*epoch).bytes(dealers)
            }
            Msg::SignRequest { req, tx } => Wire::new(4, 13 + tx.len()).u64(*req).bytes(tx),
            Msg::RotatePrepare => Wire::new(5, 1),
            Msg::RotateCommit { keyset } => Wire::new(6, 5 + keyset.len()).bytes(keyset),
            Msg::BeginRecovery { helpers } => Wire::new(7, 5 + helpers.len()).bytes(helpers),
            Msg::RecoverHelp { owner, to } => Wire::new(8, 3).u8(*owner).u8(*to),
            Msg::Compromise { owner } => Wire::new(9, 2).u8(*owner),
            Msg::Crash => Wire::new(10, 1),
            Msg::Shutdown => Wire::new(11, 1),
            Msg::CustodyShare { owner, share } => Wire::new(20, 6 + share.len()).u8(*owner).bytes(share),
            Msg::RefreshContrib { round, items } => {
                let cap = 10 + items.iter().map(|(_, z)| 5 + z.len()).sum::<usize>();
                let mut w = Wire::new(21, cap).u64(*round).u8(items.len() as u8);
                for (owner, z) in items {
                    w = w.u8(*owner).bytes(z);
                }
                w
            }
            Msg::RecoveryShare { owner, share } => Wire::new(22, 6 + share.len()).u8(*owner).bytes(share),
            Msg::Hello { pk, keygen_us } => Wire::new(40, 13 + pk.len()).bytes(pk).u64(*keygen_us),
            Msg::CustodyReady { epoch } => Wire::new(41, 9).u64(*epoch),
            Msg::RefreshDone { round, epoch, compute_us } => Wire::new(42, 25).u64(*round).u64(*epoch).u64(*compute_us),
            Msg::SignResponse { req, auth, sign_us } => {
                Wire::new(43, 21 + auth.len()).u64(*req).bytes(auth).u64(*sign_us)
            }
            Msg::SignRefused { req, reason } => Wire::new(44, 13 + reason.len()).u64(*req).bytes(reason.as_bytes()),
            Msg::RotationProposal { statement, pk, prepare_us } => {
                Wire::new(45, 19 + statement.len() + pk.len()).bytes(statement).bytes(pk).u64(*prepare_us)
            }
            Msg::Committed { epoch, fingerprint, commit_us } => {
                Wire::new(46, 21 + fingerprint.len()).u64(*epoch).bytes(fingerprint).u64(*commit_us)
            }
            Msg::Recovered { epoch, fingerprint, shares_used, compute_us } => {
                Wire::new(47, 22 + fingerprint.len()).u64(*epoch).bytes(fingerprint).u8(*shares_used).u64(*compute_us)
            }
            Msg::Leak { share, seed, key_epoch } => {
                Wire::new(48, 18 + share.len() + seed.len()).bytes(share).bytes(seed).u64(*key_epoch)
            }
            Msg::Error { what } => Wire::new(49, 5 + what.len()).bytes(what.as_bytes()),
        };
        w.0
    }

    fn decode(b: &[u8]) -> Result<Msg, &'static str> {
        let mut r = Rd { buf: b, at: 0 };
        let m = match r.u8()? {
            1 => Msg::AnnounceKeySet { keyset: r.vec()? },
            2 => Msg::DealCustody { epoch: r.u64()?, participants: r.vec()? },
            3 => Msg::RefreshStart { round: r.u64()?, epoch: r.u64()?, dealers: r.vec()? },
            4 => Msg::SignRequest { req: r.u64()?, tx: r.vec()? },
            5 => Msg::RotatePrepare,
            6 => Msg::RotateCommit { keyset: r.vec()? },
            7 => Msg::BeginRecovery { helpers: r.vec()? },
            8 => Msg::RecoverHelp { owner: r.u8()?, to: r.u8()? },
            9 => Msg::Compromise { owner: r.u8()? },
            10 => Msg::Crash,
            11 => Msg::Shutdown,
            20 => Msg::CustodyShare { owner: r.u8()?, share: r.secret()? },
            21 => {
                let round = r.u64()?;
                let count = r.u8()?;
                let mut items = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    items.push((r.u8()?, r.secret()?));
                }
                Msg::RefreshContrib { round, items }
            }
            22 => Msg::RecoveryShare { owner: r.u8()?, share: r.secret()? },
            40 => Msg::Hello { pk: r.vec()?, keygen_us: r.u64()? },
            41 => Msg::CustodyReady { epoch: r.u64()? },
            42 => Msg::RefreshDone { round: r.u64()?, epoch: r.u64()?, compute_us: r.u64()? },
            43 => Msg::SignResponse { req: r.u64()?, auth: r.vec()?, sign_us: r.u64()? },
            44 => Msg::SignRefused { req: r.u64()?, reason: r.string()? },
            45 => Msg::RotationProposal { statement: r.vec()?, pk: r.vec()?, prepare_us: r.u64()? },
            46 => Msg::Committed { epoch: r.u64()?, fingerprint: r.vec()?, commit_us: r.u64()? },
            47 => Msg::Recovered { epoch: r.u64()?, fingerprint: r.vec()?, shares_used: r.u8()?, compute_us: r.u64()? },
            48 => Msg::Leak { share: r.secret()?, seed: r.secret()?, key_epoch: r.u64()? },
            49 => Msg::Error { what: r.string()? },
            _ => return Err("unknown message tag"),
        };
        r.done()?;
        Ok(m)
    }
}

fn seal(from: u8, to: u8, msg: &Msg) -> Frame {
    let body = msg.encode();
    let mut frame = Zeroizing::new(Vec::with_capacity(6 + body.len()));
    frame.push(from);
    frame.push(to);
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    frame
}

fn open(frame: &[u8]) -> Result<(u8, u8, Msg), &'static str> {
    let mut r = Rd { buf: frame, at: 0 };
    let (from, to) = (r.u8()?, r.u8()?);
    let body = r.bytes()?;
    r.done()?;
    Ok((from, to, Msg::decode(body)?))
}

// ---------------------------------------------------------------------------------------------
// Network: an address book of channel senders plus traffic counters.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Net {
    book: Arc<RwLock<HashMap<u8, Sender<Frame>>>>,
    stats: Arc<Mutex<BTreeMap<&'static str, (u64, u64)>>>,
}

impl Net {
    fn register(&self, id: u8, tx: Sender<Frame>) {
        self.book.write().expect("address book").insert(id, tx);
    }

    fn unregister(&self, id: u8) {
        self.book.write().expect("address book").remove(&id);
    }

    /// Serialize and send; false if the recipient is not (or no longer) reachable.
    fn send(&self, from: u8, to: u8, msg: &Msg) -> bool {
        let frame = seal(from, to, msg);
        let mut stats = self.stats.lock().expect("stats");
        let e = stats.entry(msg.kind()).or_default();
        e.0 += 1;
        e.1 += frame.len() as u64;
        drop(stats);
        match self.book.read().expect("address book").get(&to) {
            Some(tx) => tx.send(frame).is_ok(),
            None => false,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Node
// ---------------------------------------------------------------------------------------------

/// Group one refresh round's received contributions by sharing owner. Requires exactly one
/// contribution from every announced dealer for every owner in `owners` and none from anyone else;
/// otherwise nodes could apply different dealer sets to the same sharing and silently corrupt it
/// (`validate_refresh` alone accepts any `t` or more distinct dealers).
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

/// Median of a sorted, non-empty slice (mean of the two middle values for an even length).
fn median(sorted: &[Duration]) -> Duration {
    let m = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) { (sorted[m - 1] + sorted[m]) / 2 } else { sorted[m] }
}

#[derive(Default)]
struct Deal {
    participants: Option<Vec<u8>>,
    received: BTreeMap<u8, Share>,
}

#[derive(Default)]
struct Round {
    start: Option<(u64, Vec<u8>)>,
    inbox: BTreeMap<u8, Vec<(u8, ZeroShare)>>,
    compute: Duration,
}

#[derive(Default)]
struct Recovery {
    helpers: Option<Vec<u8>>,
    shares: BTreeMap<u8, Share>,
}

struct Node {
    id: u8,
    net: Net,
    keys: Option<NodeKeyState>,
    pending: Option<PendingEvolution>,
    keyset: Option<KeySet>,
    /// owner -> this node's custody share of the owner's current master seed.
    custody: BTreeMap<u8, Share>,
    custody_epoch: Option<u64>,
    deals: BTreeMap<u64, Deal>,
    rounds: BTreeMap<u64, Round>,
    recovery: Option<Recovery>,
}

impl Node {
    fn idx(&self) -> u8 {
        self.id - 1
    }

    fn params() -> Params {
        Params { t: T, n: N }
    }

    fn to_coord(&self, msg: Msg) {
        self.net.send(self.id, COORDINATOR, &msg);
    }

    fn keys(&self) -> Res<&NodeKeyState> {
        Ok(self.keys.as_ref().ok_or("no signing key")?)
    }

    fn keyset(&self) -> Res<&KeySet> {
        Ok(self.keyset.as_ref().ok_or("no key set")?)
    }

    /// Returns true when the node should stop.
    fn handle(&mut self, from: u8, msg: Msg) -> Res<bool> {
        if msg.is_control() && from != COORDINATOR {
            return Err(format!(
                "refused {} from node {from}: control messages come only from the coordinator",
                msg.kind()
            )
            .into());
        }
        match msg {
            Msg::AnnounceKeySet { keyset } => {
                let ks = KeySet::from_bytes(&keyset)?;
                if let Some(k) = &self.keys
                    && ks.member(self.idx()) != Some(k.public_key())
                {
                    return Err("announced key set does not list my key".into());
                }
                self.keyset = Some(ks);
            }
            Msg::DealCustody { epoch, participants } => {
                let seed = self.keys()?.seed().expose_secret();
                let shares = shamir::split_at_epoch(seed, &Self::params(), epoch, &mut SysRng)?;
                for &k in &participants {
                    let share = shares.get(k as usize - 1).ok_or("participant out of range")?.to_bytes();
                    self.net.send(self.id, k, &Msg::CustodyShare { owner: self.id, share });
                }
                self.deals.entry(epoch).or_default().participants = Some(participants);
                self.try_finish_deal(epoch);
            }
            Msg::CustodyShare { owner, share } => {
                let s = Share::from_bytes(&share)?;
                if owner != from || s.index() != self.id {
                    return Err("custody share with the wrong owner or index".into());
                }
                let epoch = s.epoch();
                self.deals.entry(epoch).or_default().received.insert(owner, s);
                self.try_finish_deal(epoch);
            }
            Msg::RefreshStart { round, epoch, dealers } => {
                if self.custody_epoch != Some(epoch) {
                    return Err(format!("refresh for custody epoch {epoch}, I hold {:?}", self.custody_epoch).into());
                }
                let t0 = Instant::now();
                let mut outbox: BTreeMap<u8, ContribItems> = BTreeMap::new();
                for &owner in self.custody.keys() {
                    let dealing = ZeroPolyDealing::new(self.id, epoch, &Self::params(), SEED_LEN, &mut SysRng)?;
                    for &k in &dealers {
                        let z = dealing.share_for(k).ok_or("dealer set out of range")?;
                        outbox.entry(k).or_default().push((owner, z.to_bytes()));
                    }
                    // `dealing` drops here: evaluations for absent nodes are zeroized unsent.
                }
                let compute = t0.elapsed();
                for (k, items) in outbox {
                    self.net.send(self.id, k, &Msg::RefreshContrib { round, items });
                }
                let r = self.rounds.entry(round).or_default();
                r.start = Some((epoch, dealers));
                r.compute += compute;
                self.try_finish_round(round)?;
            }
            Msg::RefreshContrib { round, items } => {
                let t0 = Instant::now();
                let mut zs = Vec::with_capacity(items.len());
                for (owner, bytes) in items {
                    let z = ZeroShare::from_bytes(&bytes)?;
                    if z.dealer() != from || z.recipient() != self.id {
                        return Err("refresh contribution with the wrong dealer or recipient".into());
                    }
                    zs.push((owner, z));
                }
                let r = self.rounds.entry(round).or_default();
                r.inbox.insert(from, zs);
                r.compute += t0.elapsed();
                self.try_finish_round(round)?;
            }
            Msg::SignRequest { req, tx } => {
                let t0 = Instant::now();
                match self.sign(&tx) {
                    Ok(auth) => {
                        let sign_us = us(t0.elapsed());
                        self.to_coord(Msg::SignResponse { req, auth: auth.to_bytes(), sign_us });
                    }
                    Err(e) => self.to_coord(Msg::SignRefused { req, reason: e.to_string() }),
                }
            }
            Msg::RotatePrepare => {
                let mut fresh = Zeroizing::new([0u8; 32]);
                SysRng.try_fill_bytes(fresh.as_mut_slice()).map_err(|_| "OS RNG failure")?;
                let t0 = Instant::now();
                let pending = self.keys()?.prepare_evolve(fresh.as_slice())?;
                let prepare_us = us(t0.elapsed());
                self.to_coord(Msg::RotationProposal {
                    statement: pending.statement().to_bytes().to_vec(),
                    pk: pending.next_public_key().to_bytes(),
                    prepare_us,
                });
                self.pending = Some(pending);
            }
            Msg::RotateCommit { keyset } => {
                let ks = KeySet::from_bytes(&keyset)?;
                let pending = self.pending.take().ok_or("no prepared evolution")?;
                let current_epoch = self.keyset()?.epoch();
                if ks.epoch() != current_epoch + 1 || ks.member(self.idx()) != Some(pending.next_public_key()) {
                    return Err("committed key set does not carry my prepared key".into());
                }
                let old = self.keys.take().ok_or("no signing key")?;
                let t0 = Instant::now();
                let new = old.commit(pending)?; // the old seed and key are erased here
                let commit_us = us(t0.elapsed());
                self.to_coord(Msg::Committed {
                    epoch: new.epoch(),
                    fingerprint: new.fingerprint().to_vec(),
                    commit_us,
                });
                self.keys = Some(new);
                self.keyset = Some(ks);
            }
            Msg::BeginRecovery { helpers } => {
                self.recovery.get_or_insert_with(Recovery::default).helpers = Some(helpers);
                self.try_finish_recovery()?;
            }
            Msg::RecoveryShare { owner, share } => {
                if owner != self.id {
                    return Err("recovery share for another node".into());
                }
                let s = Share::from_bytes(&share)?;
                if s.index() != from {
                    return Err(format!("recovery share from node {from} carries index {}", s.index()).into());
                }
                let rec = self.recovery.get_or_insert_with(Recovery::default);
                if rec.helpers.as_ref().is_some_and(|h| !h.contains(&from)) {
                    return Err(format!("recovery share from node {from}, which is not a listed helper").into());
                }
                rec.shares.insert(from, s);
                self.try_finish_recovery()?;
            }
            Msg::RecoverHelp { owner, to } => {
                // A custody share of `owner`'s seed is released only to `owner` itself.
                if to != owner {
                    return Err(format!(
                        "refused to send node {owner}'s custody share to node {to}: only its owner may receive it"
                    )
                    .into());
                }
                let share = self.custody.get(&owner).ok_or("no custody share for that owner")?.to_bytes();
                self.net.send(self.id, to, &Msg::RecoveryShare { owner, share });
            }
            Msg::Compromise { owner } => {
                // The adversary reads this node's memory: its custody share of `owner`'s seed and
                // its own current signing seed.
                let share = self.custody.get(&owner).ok_or("no custody share for that owner")?.to_bytes();
                let keys = self.keys()?;
                let seed = Zeroizing::new(keys.seed().expose_secret().to_vec());
                self.to_coord(Msg::Leak { share, seed, key_epoch: keys.epoch() });
            }
            Msg::Crash | Msg::Shutdown => return Ok(true),
            other => return Err(format!("unexpected {} from {from}", other.kind()).into()),
        }
        Ok(false)
    }

    fn try_finish_deal(&mut self, epoch: u64) {
        let ready = self
            .deals
            .get(&epoch)
            .is_some_and(|d| d.participants.as_ref().is_some_and(|p| p.iter().all(|o| d.received.contains_key(o))));
        if !ready {
            return;
        }
        let deal = self.deals.remove(&epoch).expect("present");
        // Replacing the map drops (and so zeroizes) every share of the previous custody epoch.
        self.custody = deal.received;
        self.custody_epoch = Some(epoch);
        self.deals.retain(|&e, _| e > epoch);
        self.to_coord(Msg::CustodyReady { epoch });
    }

    fn try_finish_round(&mut self, round: u64) -> Res<()> {
        let ready = self.rounds.get(&round).is_some_and(|r| {
            r.start.as_ref().is_some_and(|(_, dealers)| dealers.iter().all(|d| r.inbox.contains_key(d)))
        });
        if !ready {
            return Ok(());
        }
        let mut r = self.rounds.remove(&round).expect("present");
        let (epoch, dealers) = r.start.take().expect("started");
        let t0 = Instant::now();
        let owners: Vec<u8> = self.custody.keys().copied().collect();
        // Exactly one contribution from every announced dealer for every sharing, nothing else, so
        // every node applies the same dealer set to every sharing.
        let per_owner =
            group_contributions(&dealers, &r.inbox, &owners).map_err(|e| format!("refresh round {round}: {e}"))?;
        // Validate every owner's contribution set before touching any share (all or nothing).
        for (&owner, share) in &self.custody {
            validate_refresh(share, &per_owner[&owner])?;
        }
        for (&owner, share) in self.custody.iter_mut() {
            refresh_share_in_place(share, &per_owner[&owner])?;
        }
        drop(per_owner);
        let compute = r.compute + t0.elapsed();
        drop(r); // every received contribution zeroizes here
        self.custody_epoch = Some(epoch + 1);
        self.to_coord(Msg::RefreshDone { round, epoch: epoch + 1, compute_us: us(compute) });
        Ok(())
    }

    fn sign(&self, tx: &[u8]) -> Res<Authorization> {
        let tx = Transaction::from_bytes(tx)?;
        let keys = self.keys()?;
        let ks = self.keyset()?;
        if tx.epoch != ks.epoch() {
            return Err(format!("transaction epoch {} is not my key set epoch {}", tx.epoch, ks.epoch()).into());
        }
        if let Payload::RotateKeySet(tr) = &tx.payload {
            // Endorse a rotation only if it installs the key this node prepared.
            let pending = self.pending.as_ref().ok_or("rotation requested but no prepared evolution")?;
            ks.check_transition(tr)?;
            if tr.new_keyset().member(self.idx()) != Some(pending.next_public_key()) {
                return Err("rotation does not carry my prepared next key".into());
            }
        }
        Ok(tx.authorize(ks, self.idx(), keys.secret_key())?)
    }

    fn try_finish_recovery(&mut self) -> Res<()> {
        let ready = self.keyset.is_some()
            && self
                .recovery
                .as_ref()
                .is_some_and(|r| r.helpers.as_ref().is_some_and(|h| h.iter().all(|x| r.shares.contains_key(x))));
        if !ready {
            return Ok(());
        }
        let rec = self.recovery.take().expect("present");
        let ks = self.keyset()?;
        let t0 = Instant::now();
        let helpers = rec.helpers.as_deref().unwrap_or_default();
        let shares: Vec<&Share> = rec.shares.iter().filter(|(k, _)| helpers.contains(k)).map(|(_, s)| s).collect();
        // Checked reconstruction: one epoch, >= t shares; shares beyond t must be consistent.
        let secret = shamir::reconstruct(&shares)?;
        let seed = MasterSeed::from_slice(&secret)?;
        drop(secret);
        let state = NodeKeyState::new(seed, ks.epoch(), PARAMS);
        if ks.member(self.idx()) != Some(state.public_key()) {
            return Err("recovered seed does not derive my on-chain key".into());
        }
        let compute_us = us(t0.elapsed());
        let fingerprint = state.fingerprint().to_vec();
        let epoch = state.epoch();
        self.keys = Some(state);
        self.to_coord(Msg::Recovered { epoch, fingerprint, shares_used: shares.len() as u8, compute_us });
        Ok(())
    }
}

fn node_main(id: u8, net: Net, rx: Receiver<Frame>, replacement: bool) {
    let mut node = Node {
        id,
        net,
        keys: None,
        pending: None,
        keyset: None,
        custody: BTreeMap::new(),
        custody_epoch: None,
        deals: BTreeMap::new(),
        rounds: BTreeMap::new(),
        recovery: None,
    };
    if !replacement {
        let t0 = Instant::now();
        match NodeKeyState::generate(PARAMS) {
            Ok(keys) => {
                let keygen_us = us(t0.elapsed());
                node.to_coord(Msg::Hello { pk: keys.public_key().to_bytes(), keygen_us });
                node.keys = Some(keys);
            }
            Err(e) => node.to_coord(Msg::Error { what: format!("keygen: {e}") }),
        }
    }
    while let Ok(frame) = rx.recv() {
        let decoded = open(&frame);
        drop(frame); // zeroize the wire copy
        let result = match decoded {
            Ok((from, _to, msg)) => node.handle(from, msg),
            Err(e) => Err(format!("undecodable frame: {e}").into()),
        };
        match result {
            Ok(true) => return, // crash or shutdown: all state drops (and zeroizes) here
            Ok(false) => {}
            Err(e) => node.to_coord(Msg::Error { what: e.to_string() }),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Coordinator
// ---------------------------------------------------------------------------------------------

struct Coordinator {
    net: Net,
    rx: Receiver<Frame>,
    handles: BTreeMap<u8, JoinHandle<()>>,
    alive: Vec<u8>,
    custody_epoch: u64,
    round: u64,
    req: u64,
    refresh_latencies: Vec<Duration>,
}

struct Signed {
    stx: SignedTransaction,
    first_t: Duration,
    all: Duration,
    node_sign: Vec<(u8, Duration)>,
    filter: Duration,
}

impl Coordinator {
    fn new() -> Self {
        let net = Net::default();
        let (tx, rx) = mpsc::channel();
        net.register(COORDINATOR, tx);
        Coordinator {
            net,
            rx,
            handles: BTreeMap::new(),
            alive: Vec::new(),
            custody_epoch: 0,
            round: 0,
            req: 0,
            refresh_latencies: Vec::new(),
        }
    }

    fn spawn(&mut self, id: u8, replacement: bool) {
        let (tx, rx) = mpsc::channel();
        self.net.register(id, tx);
        let net = self.net.clone();
        let handle = thread::Builder::new()
            .name(format!("node-{id}"))
            .stack_size(8 << 20)
            .spawn(move || node_main(id, net, rx, replacement))
            .expect("spawn node thread");
        self.handles.insert(id, handle);
        self.alive.push(id);
        self.alive.sort_unstable();
    }

    fn send(&self, to: u8, msg: &Msg) {
        assert!(self.net.send(COORDINATOR, to, msg), "node {to} unreachable");
    }

    fn broadcast(&self, msg: &Msg) {
        for &id in &self.alive {
            self.send(id, msg);
        }
    }

    /// Receive until `count` messages satisfy `pick`; returns (sender, value, arrival time) in
    /// arrival order. A node error aborts the demo.
    fn collect<V>(
        &mut self,
        what: &str,
        count: usize,
        mut pick: impl FnMut(u8, Msg) -> Option<V>,
    ) -> Vec<(u8, V, Instant)> {
        let mut out = Vec::with_capacity(count);
        while out.len() < count {
            let frame = self
                .rx
                .recv_timeout(TIMEOUT)
                .unwrap_or_else(|_| panic!("timed out waiting for {what} ({}/{count})", out.len()));
            let at = Instant::now();
            let (from, _, msg) = open(&frame).unwrap_or_else(|e| panic!("undecodable frame at coordinator: {e}"));
            if let Msg::Error { what: e } = &msg {
                panic!("node {from} reported an error: {e}");
            }
            let kind = msg.kind();
            match pick(from, msg) {
                Some(v) => out.push((from, v, at)),
                None => println!("  (ignored unexpected {kind} from node {from})"),
            }
        }
        out
    }

    fn deal_custody(&mut self, first: bool) -> Duration {
        if !first {
            self.custody_epoch += 1;
        }
        let epoch = self.custody_epoch;
        let participants = self.alive.clone();
        assert_eq!(participants.len(), N as usize, "custody re-deal needs every node");
        let t0 = Instant::now();
        self.broadcast(&Msg::DealCustody { epoch, participants });
        let n = self.alive.len();
        let acks = self.collect("custody acks", n, |_, m| match m {
            Msg::CustodyReady { epoch: e } => Some(e),
            _ => None,
        });
        assert!(acks.iter().all(|(_, e, _)| *e == epoch));
        t0.elapsed()
    }

    /// Run `k` refresh rounds, one per timer tick (`REFRESH_INTERVAL` apart, starting one interval
    /// from now). A round that overruns the next tick makes the following round start late.
    fn refresh_rounds(&mut self, k: usize) {
        let mut tick = Instant::now() + REFRESH_INTERVAL;
        let base = Instant::now();
        for _ in 0..k {
            let now = Instant::now();
            if tick > now {
                thread::sleep(tick - now);
            }
            let start = Instant::now();
            self.round += 1;
            let (round, epoch, dealers) = (self.round, self.custody_epoch, self.alive.clone());
            self.broadcast(&Msg::RefreshStart { round, epoch, dealers: dealers.clone() });
            let done = self.collect("refresh", dealers.len(), |_, m| match m {
                Msg::RefreshDone { round: r, epoch: e, compute_us } if r == round => Some((e, compute_us)),
                _ => None,
            });
            let latency = start.elapsed();
            assert!(done.iter().all(|(_, (e, _), _)| *e == epoch + 1), "every node must reach the new epoch");
            self.custody_epoch = epoch + 1;
            self.refresh_latencies.push(latency);
            let max_compute = done.iter().map(|(_, (_, c), _)| *c).max().unwrap_or(0);
            println!(
                "  refresh round {round}: tick at +{:.1?} (fired +{:.1?}), custody epoch {epoch} -> {}, dealers {:?}, \
                 latency {latency:.1?}, max node compute {:.1?}",
                tick - base,
                start - base,
                epoch + 1,
                dealers,
                from_us(max_compute)
            );
            tick += REFRESH_INTERVAL;
        }
    }

    /// Ask `signers` to authorize `tx`; keep the first `t` valid authorizations by arrival.
    fn authorize(&mut self, keyset: &KeySet, tx: Transaction, signers: &[u8]) -> Signed {
        self.req += 1;
        let req = self.req;
        let bytes = tx.to_bytes();
        let t0 = Instant::now();
        for &id in signers {
            self.send(id, &Msg::SignRequest { req, tx: bytes.clone() });
        }
        let responses = self.collect("authorizations", signers.len(), |_, m| match m {
            Msg::SignResponse { req: r, auth, sign_us } if r == req => Some(Ok((auth, sign_us))),
            Msg::SignRefused { req: r, reason } if r == req => Some(Err(reason)),
            _ => None,
        });
        let all = t0.elapsed();
        let sighash = tx.sighash();
        let t = keyset.threshold() as usize;
        let (mut auths, mut node_sign, mut filter, mut first_t) = (Vec::new(), Vec::new(), Duration::ZERO, None);
        for (from, r, at) in responses {
            match r {
                Err(reason) => println!("  node {from} refused: {reason}"),
                Ok((bytes, sign_us)) => {
                    node_sign.push((from, from_us(sign_us)));
                    let v0 = Instant::now();
                    let auth = Authorization::from_bytes(&bytes).expect("authorization encoding");
                    let ok =
                        auth.signer_index == from - 1 && keyset.verify_authorization(&sighash, CHAIN_TX_CTX, &auth);
                    filter += v0.elapsed();
                    assert!(ok, "node {from} sent an invalid authorization");
                    if auths.len() < t {
                        auths.push(auth);
                        if auths.len() == t {
                            first_t = Some(at - t0);
                        }
                    }
                }
            }
        }
        let first_t = first_t.unwrap_or_else(|| panic!("fewer than {t} valid authorizations"));
        Signed { stx: SignedTransaction::new(tx, auths), first_t, all, node_sign, filter }
    }

    /// Put `msg` on node `to`'s channel as if node `as_from` had sent it (a compromised node using
    /// its own authenticated link) and return the node's refusal. Panics if the node complies: a
    /// complying node would answer with something else, or its target would report a stray share.
    fn expect_refusal(&mut self, as_from: u8, to: u8, msg: &Msg) -> String {
        assert!(self.net.send(as_from, to, msg), "node {to} unreachable");
        let frame =
            self.rx.recv_timeout(TIMEOUT).unwrap_or_else(|_| panic!("timed out waiting for node {to}'s refusal"));
        let (from, _, reply) = open(&frame).unwrap_or_else(|e| panic!("undecodable frame at coordinator: {e}"));
        match reply {
            Msg::Error { what } if from == to && what.starts_with("refused") => what,
            other => panic!("expected node {to} to refuse, got {} from node {from}", other.kind()),
        }
    }

    /// The adversary copies node `node`'s memory: its custody share of `owner`'s seed and its own
    /// signing key state.
    fn compromise(&mut self, node: u8, owner: u8) -> (Share, NodeKeyState) {
        self.send(node, &Msg::Compromise { owner });
        let mut leak = self.collect("leak", 1, |from, m| match m {
            Msg::Leak { share, seed, key_epoch } if from == node => Some((share, seed, key_epoch)),
            _ => None,
        });
        let (_, (share, seed, key_epoch), _) = leak.pop().expect("one leak");
        let share = Share::from_bytes(&share).expect("share encoding");
        let keys = NodeKeyState::new(MasterSeed::from_slice(&seed).expect("seed"), key_epoch, PARAMS);
        (share, keys)
    }

    fn stop(&mut self, id: u8, msg: &Msg) {
        self.send(id, msg);
        if let Some(h) = self.handles.remove(&id) {
            h.join().expect("node thread panicked");
        }
        self.net.unregister(id);
        self.alive.retain(|&x| x != id);
    }
}

fn print_signed(label: &str, s: &Signed) {
    let per_node: Vec<String> = s.node_sign.iter().map(|(id, d)| format!("node {id} {d:.1?}")).collect();
    println!(
        "  {label}: {} authorizations kept (signers {:?}); first {} valid after {:.1?}, all {} responses after {:.1?}; \
         coordinator filter-verify {:.1?}",
        s.stx.auths.len(),
        s.stx.auths.iter().map(|a| a.signer_index + 1).collect::<Vec<_>>(),
        s.stx.auths.len(),
        s.first_t,
        s.node_sign.len(),
        s.all,
        s.filter
    );
    println!("    per-node signing time: {}", per_node.join(", "));
}

fn pay(ledger: &Ledger, from: AccountId, to: AccountId, amount: u64) -> Transaction {
    let acct = ledger.account(&from).expect("account");
    Transaction {
        chain_id: ledger.chain_id(),
        account: from,
        nonce: acct.nonce(),
        epoch: acct.epoch(),
        expiry_height: ledger.height() + 100,
        payload: Payload::Transfer { to, amount },
    }
}

fn apply(ledger: &mut Ledger, label: &str, stx: &SignedTransaction) {
    let t0 = Instant::now();
    let receipt = ledger.apply(stx).unwrap_or_else(|e| panic!("{label}: ledger rejected an honest transaction: {e}"));
    println!(
        "  ledger accepted {label}: {} bytes, nonce {}, key set epoch {}, signers {:?}, validated+applied in {:.1?}",
        stx.encoded_len(),
        receipt.nonce,
        receipt.approval.keyset_epoch,
        receipt.approval.signers.iter().map(|i| i + 1).collect::<Vec<_>>(),
        t0.elapsed()
    );
}

/// What an adversary holding raw shares can do: interpolate, derive the key, compare with the
/// victim's real public key.
fn adversary_try(label: &str, shares: &[Share], victim: &HybridPublicKey) -> bool {
    let epochs: Vec<u64> = shares.iter().map(|s| s.epoch()).collect();
    let indices: Vec<u8> = shares.iter().map(|s| s.index()).collect();
    match shamir::reconstruct(shares) {
        Ok(_) => println!("  {label}: checked reconstruct ACCEPTED the set (indices {indices:?}, epochs {epochs:?})"),
        Err(e) => println!("  {label}: checked reconstruct refused (indices {indices:?}, epochs {epochs:?}): {e}"),
    }
    let raw = shamir::reconstruct_unchecked(shares).expect("structurally valid set");
    let seed = MasterSeed::from_slice(&raw).expect("32 bytes");
    drop(raw);
    let guess = HybridSecretKey::from_seed(&seed, PARAMS);
    let hit = guess.public_key() == victim;
    println!(
        "  {label}: raw interpolation -> key {} vs node {TARGET}'s real key {}: {}",
        short(&guess.public_key().fingerprint()),
        short(&victim.fingerprint()),
        if hit { "MATCH, seed stolen" } else { "no match" }
    );
    hit
}

/// Key-set rotation: every node ratchets its key forward with fresh entropy, `T` OLD keys endorse
/// the transition on chain, nodes commit (erasing the old seed and key), then re-share the new seeds.
fn rotate(c: &mut Coordinator, ledger: &mut Ledger, account: AccountId) -> Res<KeySet> {
    let t0 = Instant::now();
    let current = ledger.account(&account).ok_or("no account")?.keyset().clone();
    c.broadcast(&Msg::RotatePrepare);
    let mut proposals = c.collect("rotation proposals", c.alive.len(), |from, m| match m {
        Msg::RotationProposal { statement, pk, prepare_us } => Some((from, statement, pk, prepare_us)),
        _ => None,
    });
    proposals.sort_by_key(|(id, _, _)| *id);
    let (mut statements, mut new_keys) = (Vec::new(), Vec::new());
    for (id, (_, st, pk, prepare_us), _) in &proposals {
        let st = RotationStatement::from_bytes(st)?;
        println!(
            "  node {id}: epoch {} key {} -> epoch {} key {} (ratchet + keygen {:.1?})",
            st.from_epoch,
            short(&st.old_fingerprint),
            st.to_epoch,
            short(&st.new_fingerprint),
            from_us(*prepare_us)
        );
        statements.push(st);
        new_keys.push(HybridPublicKey::from_bytes(pk)?);
    }
    let transition = KeySetTransition::from_rotations(&current, &statements, new_keys)?;
    let next = transition.new_keyset().clone();
    let acct = ledger.account(&account).ok_or("no account")?;
    let rotate_tx = Transaction {
        chain_id: ledger.chain_id(),
        account,
        nonce: acct.nonce(),
        epoch: acct.epoch(),
        expiry_height: ledger.height() + 100,
        payload: Payload::RotateKeySet(transition),
    };
    let signers = c.alive.clone();
    let signed = c.authorize(&current, rotate_tx, &signers);
    print_signed(&format!("rotation (signed with the OLD epoch-{} keys)", current.epoch()), &signed);
    let receipt = ledger.apply(&signed.stx).map_err(|e| format!("rotation rejected: {e}"))?;
    let Effect::KeySetRotated { from_epoch, to_epoch, new_fingerprint } = receipt.effect else {
        panic!("rotation transaction had another effect: {:?}", receipt.effect);
    };
    println!(
        "  ledger accepted the rotation ({} bytes): key set epoch {from_epoch} -> {to_epoch}, new key set {}",
        signed.stx.encoded_len(),
        short(&new_fingerprint)
    );
    c.broadcast(&Msg::RotateCommit { keyset: next.to_bytes() });
    let commits = c.collect("commits", c.alive.len(), |from, m| match m {
        Msg::Committed { epoch, fingerprint, commit_us } => Some((from, epoch, fingerprint, commit_us)),
        _ => None,
    });
    for (id, (_, epoch, fp, _), _) in &commits {
        assert_eq!(*epoch, next.epoch());
        assert_eq!(fp.as_slice(), next.member(id - 1).ok_or("member")?.fingerprint().as_slice());
    }
    println!(
        "  all nodes committed key epoch {} and erased their epoch-{} seeds and keys; rotation took {:.1?}",
        next.epoch(),
        current.epoch(),
        t0.elapsed()
    );
    let d = c.deal_custody(false);
    println!(
        "  custody re-dealt for the NEW seeds at custody epoch {} in {d:.1?} (shares of the erased seeds replaced, zeroized)",
        c.custody_epoch
    );
    Ok(next)
}

/// The adversary signs a theft with keys it stole, building the authorization messages itself
/// (the API refuses to sign for a key set the key is not in).
fn forge(tx: Transaction, keyset: &KeySet, stolen: &[(u8, &NodeKeyState)]) -> Res<SignedTransaction> {
    let mut auths = Vec::new();
    for (node, keys) in stolen {
        let i = node - 1;
        let msg = keyset.authorization_message(i, &tx.sighash());
        auths
            .push(Authorization { signer_index: i, sig: qstate::hybrid::sign(keys.secret_key(), &msg, CHAIN_TX_CTX)? });
    }
    Ok(SignedTransaction::new(tx, auths))
}

fn main() -> Res<()> {
    let started = Instant::now();
    println!("qstate distributed demo: {N} node threads + coordinator over mpsc, serialized messages");
    println!("signing: {T}-of-{N} hybrid ML-DSA-87 AND {}; custody: Shamir {T}-of-{N} + HJKY refresh", PARAMS.name());
    let mut c = Coordinator::new();

    step("1. Nodes start and generate their own evolving hybrid keys (fresh OS-random seeds)");
    let t0 = Instant::now();
    for id in 1..=N {
        c.spawn(id, false);
    }
    let mut hellos = c.collect("hello", N as usize, |from, m| match m {
        Msg::Hello { pk, keygen_us } => Some((from, pk, keygen_us)),
        _ => None,
    });
    println!("  all {N} public keys received {:.1?} after spawn", t0.elapsed());
    hellos.sort_by_key(|(id, _, _)| *id);
    let mut members = Vec::new();
    for (id, (_, pk, keygen_us), _) in &hellos {
        let pk = HybridPublicKey::from_bytes(pk)?;
        println!("  node {id}: key {} (keygen {:.1?} on the node)", short(&pk.fingerprint()), from_us(*keygen_us));
        members.push(pk);
    }
    let ks0 = KeySet::new(0, T, members)?;
    c.broadcast(&Msg::AnnounceKeySet { keyset: ks0.to_bytes() });
    let mut ledger = Ledger::new(CHAIN);
    let treasury = ledger.create_account(ks0.clone(), 1_000_000)?;
    let bob_key = HybridSecretKey::generate(PARAMS)?;
    let bob = ledger.create_account(KeySet::new(0, 1, vec![bob_key.public_key().clone()])?, 0)?;
    let mallory_key = HybridSecretKey::generate(PARAMS)?;
    let mallory = ledger.create_account(KeySet::new(0, 1, vec![mallory_key.public_key().clone()])?, 0)?;
    println!("  chain {CHAIN}: treasury account {treasury} controlled by {ks0:?}");
    println!("  payee account {bob}; attacker account {mallory}");

    step("2. Layer B custody: every node Shamir-shares its master seed to all nodes");
    let d = c.deal_custody(true);
    println!("  custody epoch {}: {N} seeds x {N} shares delivered and acknowledged in {d:.1?}", c.custody_epoch);

    step("3. Proactive refresh rounds on a timer");
    c.refresh_rounds(3);

    step("4. Layer A: a payment authorized by T independent hybrid signatures");
    let signed = c.authorize(&ks0, pay(&ledger, treasury, bob, 250), &c.alive.clone());
    print_signed("payment of 250", &signed);
    apply(&mut ledger, "payment of 250", &signed.stx);
    c.refresh_rounds(2);

    step("5. Key-set rotation: ratchet with fresh entropy, endorsed by T old keys, then erase");
    let ks1 = rotate(&mut c, &mut ledger, treasury)?;
    c.refresh_rounds(2);

    step("6. Mobile adversary: reads ONE node per refresh epoch (nodes 1, 2, 4), all within key epoch 1");
    let mut shares = Vec::new();
    let mut stolen: Vec<(u8, NodeKeyState)> = Vec::new();
    for (i, node) in [1u8, 2, 4].into_iter().enumerate() {
        if i > 0 {
            c.refresh_rounds(1);
        }
        let (share, keys) = c.compromise(node, TARGET);
        println!(
            "  custody epoch {}: copied node {node}'s memory (its custody share of node {TARGET}'s seed, its key-epoch-{} key)",
            c.custody_epoch,
            keys.epoch()
        );
        shares.push(share);
        stolen.push((node, keys));
    }
    println!("  (a) custody: the three shares of node {TARGET}'s seed come from three different refresh epochs");
    let victim = ks1.member(TARGET - 1).ok_or("member")?.clone();
    assert!(!adversary_try("3 shares from 3 different epochs", &shares, &victim), "a cross-epoch mix leaked a seed");
    drop(shares);
    println!("  (b) signing: the three stolen node keys are all key-epoch-1 keys; refresh does not touch them");
    let refs: Vec<(u8, &NodeKeyState)> = stolen.iter().map(|(n, k)| (*n, k)).collect();
    let mut theft_tx = pay(&ledger, treasury, mallory, 500_000);
    theft_tx.expiry_height = ledger.height() + 1_000;
    let theft = forge(theft_tx, &ks1, &refs)?;
    match ledger.validate(&theft) {
        Ok(a) => println!(
            "  theft of 500000 signed by stolen keys {:?}: ledger.validate ACCEPTS it (not applied here)",
            a.signers.iter().map(|i| i + 1).collect::<Vec<_>>()
        ),
        Err(e) => panic!("expected the same-key-epoch theft to validate, got {e}"),
    }
    println!("  => Layer A's usable window is the KEY-rotation period, not the custody refresh period");

    step("7. Insider requests: frames injected as a compromised node 1 are refused");
    for h in [2u8, 4] {
        let why = c.expect_refusal(1, h, &Msg::RecoverHelp { owner: TARGET, to: 1 });
        println!("  node 1 -> node {h}: \"send me your custody share of node {TARGET}'s seed\": {why}");
    }
    let bribe = pay(&ledger, treasury, mallory, 1).to_bytes();
    let why = c.expect_refusal(1, 2, &Msg::SignRequest { req: u64::MAX, tx: bribe });
    println!("  node 1 -> node 2: \"sign this payment\": {why}");
    let why = c.expect_refusal(COORDINATOR, 2, &Msg::RecoverHelp { owner: TARGET, to: 1 });
    println!("  coordinator -> node 2: \"send node {TARGET}'s custody share to node 1\": {why}");
    println!("  => one corrupted node cannot gather t same-epoch custody shares of another node's seed");

    step(&format!("8. Node {CRASHED} crashes; the rest keep refreshing and signing"));
    c.stop(CRASHED, &Msg::Crash);
    println!("  node {CRASHED} thread exited (its memory is gone); alive: {:?}", c.alive);
    c.refresh_rounds(2);
    let signed = c.authorize(&ks1, pay(&ledger, treasury, bob, 100), &c.alive.clone());
    print_signed("payment of 100 with a node down", &signed);
    apply(&mut ledger, "payment of 100", &signed.stx);

    step(&format!("9. Replacement node {CRASHED} recovers its seed from current-epoch custody shares"));
    let t0 = Instant::now();
    let helpers: Vec<u8> = c.alive.clone();
    c.spawn(CRASHED, true);
    c.send(CRASHED, &Msg::AnnounceKeySet { keyset: ledger.account(&treasury).ok_or("account")?.keyset().to_bytes() });
    c.send(CRASHED, &Msg::BeginRecovery { helpers: helpers.clone() });
    for &h in &helpers {
        c.send(h, &Msg::RecoverHelp { owner: CRASHED, to: CRASHED });
    }
    let rec = c.collect("recovery", 1, |from, m| match m {
        Msg::Recovered { epoch, fingerprint, shares_used, compute_us } if from == CRASHED => {
            Some((epoch, fingerprint, shares_used, compute_us))
        }
        _ => None,
    });
    let (_, (epoch, fp, used, compute_us), _) = &rec[0];
    assert_eq!(fp.as_slice(), ks1.member(CRASHED - 1).ok_or("member")?.fingerprint().as_slice());
    println!(
        "  node {CRASHED} rebuilt its key-epoch-{epoch} key {} from {used} custody shares (custody epoch {}, helpers \
         {helpers:?}, extras consistency-checked); it matches the on-chain key set",
        short(fp),
        c.custody_epoch
    );
    println!(
        "  recovery: {:.1?} end to end, {:.1?} reconstruct + keygen on the node",
        t0.elapsed(),
        from_us(*compute_us)
    );
    let d = c.deal_custody(false);
    println!("  custody re-dealt to all {N} nodes at custody epoch {} in {d:.1?}", c.custody_epoch);
    c.refresh_rounds(2);

    step(&format!("10. Node {CRASHED} resumes signing"));
    let signed = c.authorize(&ks1, pay(&ledger, treasury, bob, 40), &[CRASHED, 1, 5]);
    print_signed("payment of 40 (nodes 3, 1, 5)", &signed);
    apply(&mut ledger, "payment of 40", &signed.stx);

    step("11. Second rotation (key epoch 1 -> 2) closes the signing window of step 6");
    let ks2 = rotate(&mut c, &mut ledger, treasury)?;
    match ledger.validate(&theft) {
        Err(e) => println!("  held epoch-1 theft after the rotation: rejected ({e})"),
        Ok(_) => panic!("stale-epoch theft accepted after rotation"),
    }
    let mut retry_tx = pay(&ledger, treasury, mallory, 500_000);
    retry_tx.expiry_height = ledger.height() + 1_000;
    let retry = forge(retry_tx, &ks2, &refs)?;
    match ledger.validate(&retry) {
        Err(e) => println!("  theft re-signed for key set epoch 2 with the stolen epoch-1 keys: rejected ({e})"),
        Ok(_) => panic!("stolen epoch-1 keys authorized an epoch-2 transaction"),
    }
    for (node, keys) in &stolen {
        let guess = keys.prepare_evolve(b"")?;
        assert_ne!(Some(guess.next_public_key()), ks2.member(node - 1));
    }
    println!("  stolen keys ratcheted forward without the nodes' fresh entropy do not match any epoch-2 key");
    drop(refs);
    drop(stolen);
    c.refresh_rounds(1);

    step("12. Control: the same three nodes copied within ONE refresh epoch");
    let same_epoch: Vec<Share> = [1, 2, 4].iter().map(|&n| c.compromise(n, TARGET).0).collect();
    let victim2 = ks2.member(TARGET - 1).ok_or("member")?.clone();
    assert!(adversary_try("3 shares from one epoch", &same_epoch, &victim2), "control failed: attack code is blind");
    println!("  => t shares of one refresh epoch reveal a seed; the refresh between thefts is what defeated step 6a");

    for id in c.alive.clone() {
        c.stop(id, &Msg::Shutdown);
    }

    step("Summary");
    let a = ledger.account(&treasury).ok_or("account")?;
    let b = ledger.account(&bob).ok_or("account")?;
    let m = ledger.account(&mallory).ok_or("account")?;
    println!(
        "  treasury {} (nonce {}, key set epoch {}), payee {}, attacker {}; height {}, state root {}",
        a.balance(),
        a.nonce(),
        a.epoch(),
        b.balance(),
        m.balance(),
        ledger.height(),
        short(&ledger.state_root())
    );
    assert_eq!(a.balance(), 1_000_000 - 250 - 100 - 40);
    assert_eq!(m.balance(), 0);
    let lat = &c.refresh_latencies;
    let mut sorted = lat.clone();
    sorted.sort_unstable();
    println!(
        "  {} refresh rounds: median latency {:.1?}, min {:.1?}, max {:.1?}",
        lat.len(),
        median(&sorted),
        sorted[0],
        sorted[sorted.len() - 1]
    );
    let stats = c.net.stats.lock().map_err(|_| "stats lock")?;
    let (frames, bytes) = stats.values().fold((0, 0), |(f, b), (n, s)| (f + n, b + s));
    println!("  traffic: {frames} frames, {bytes} bytes");
    for (kind, (n, s)) in stats.iter() {
        println!("    {kind:<17} {n:>5} frames {s:>10} bytes");
    }
    println!("  total wall time {:.1?}", started.elapsed());
    println!("\nall steps completed with the expected outcomes");
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Tests: `cargo test --release --example distributed_demo`
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn node(id: u8) -> Node {
        Node {
            id,
            net: Net::default(),
            keys: None,
            pending: None,
            keyset: None,
            custody: BTreeMap::new(),
            custody_epoch: None,
            deals: BTreeMap::new(),
            rounds: BTreeMap::new(),
            recovery: None,
        }
    }

    /// Review finding (high): any node could ask the others to send it another node's custody
    /// shares, or to sign. Control messages are now accepted only from the coordinator.
    #[test]
    fn control_messages_only_from_the_coordinator() {
        let mut n = node(2);
        let msgs = [
            Msg::RecoverHelp { owner: 5, to: 1 },
            Msg::SignRequest { req: 1, tx: Vec::new() },
            Msg::RefreshStart { round: 1, epoch: 0, dealers: vec![1, 2, 3] },
            Msg::DealCustody { epoch: 0, participants: vec![1] },
            Msg::RotatePrepare,
            Msg::RotateCommit { keyset: Vec::new() },
            Msg::BeginRecovery { helpers: vec![1] },
            Msg::AnnounceKeySet { keyset: Vec::new() },
            Msg::Compromise { owner: 5 },
            Msg::Crash,
            Msg::Shutdown,
        ];
        for msg in msgs {
            assert!(msg.is_control());
            let kind = msg.kind();
            let err = n.handle(1, msg).expect_err(kind).to_string();
            assert!(err.starts_with("refused"), "{kind}: {err}");
        }
    }

    #[test]
    fn recovery_shares_go_only_to_their_owner() {
        let mut n = node(2);
        let shares = shamir::split(&[7u8; SEED_LEN], &Node::params(), &mut ChaCha20Rng::from_seed([1; 32])).unwrap();
        n.custody.insert(5, shares[1].clone());
        let err = n.handle(COORDINATOR, Msg::RecoverHelp { owner: 5, to: 1 }).unwrap_err().to_string();
        assert!(err.starts_with("refused"), "{err}");
        // Addressed to the owner it is served (the send itself goes nowhere: no address book here).
        assert!(!n.handle(COORDINATOR, Msg::RecoverHelp { owner: 5, to: 5 }).unwrap());
    }

    #[test]
    fn recovering_node_takes_shares_only_from_listed_helpers_with_their_own_index() {
        let mut n = node(3);
        let shares = shamir::split(&[9u8; SEED_LEN], &Node::params(), &mut ChaCha20Rng::from_seed([2; 32])).unwrap();
        n.handle(COORDINATOR, Msg::BeginRecovery { helpers: vec![1, 2, 4, 5] }).unwrap();
        // Share index 2 sent by node 1.
        let wrong_index = Msg::RecoveryShare { owner: 3, share: shares[1].to_bytes() };
        assert!(n.handle(1, wrong_index).is_err());
        // Node 3's own share index, from node 3 itself: not a listed helper.
        let not_helper = Msg::RecoveryShare { owner: 3, share: shares[2].to_bytes() };
        assert!(n.handle(3, not_helper).is_err());
        assert!(n.recovery.as_ref().unwrap().shares.is_empty());
    }

    /// Per-dealer contributions addressed to `recipient`, one per owner.
    fn inbox_for(recipient: u8, dealers: &[u8], owners: &[u8]) -> BTreeMap<u8, Vec<(u8, ZeroShare)>> {
        let mut rng = ChaCha20Rng::from_seed([3; 32]);
        let mut inbox = BTreeMap::new();
        for &d in dealers {
            let items = owners
                .iter()
                .map(|&o| {
                    let dealing = ZeroPolyDealing::new(d, 0, &Node::params(), SEED_LEN, &mut rng).unwrap();
                    (o, dealing.share_for(recipient).unwrap().clone())
                })
                .collect();
            inbox.insert(d, items);
        }
        inbox
    }

    /// Review finding (low): a node applied whatever contributions it had per sharing, so a missing
    /// or stray contribution gave it a different dealer set than its peers.
    #[test]
    fn refresh_round_requires_exactly_the_announced_dealer_set() {
        let owners = [1u8, 2, 3, 4, 5];
        let dealers = [1u8, 2, 3, 4, 5];
        let full = inbox_for(1, &dealers, &owners);
        let g = group_contributions(&dealers, &full, &owners).unwrap();
        assert!(g.values().all(|v| v.len() == dealers.len()));

        // Dealer 5's contribution for sharing 4 is missing. `validate_refresh` alone would accept the
        // remaining four (>= t), which is how the sharing used to be corrupted silently.
        let mut missing = inbox_for(1, &dealers, &owners);
        missing.get_mut(&5).unwrap().retain(|(o, _)| *o != 4);
        let share =
            shamir::split(&[1u8; SEED_LEN], &Node::params(), &mut ChaCha20Rng::from_seed([4; 32])).unwrap().remove(0);
        let four: Vec<&ZeroShare> = missing.values().flatten().filter(|(o, _)| *o == 4).map(|(_, z)| z).collect();
        assert_eq!(four.len(), 4);
        assert!(validate_refresh(&share, &four).is_ok());
        assert!(group_contributions(&dealers, &missing, &owners).is_err());

        // A whole dealer missing.
        let mut absent = inbox_for(1, &dealers, &owners);
        absent.remove(&5);
        assert!(group_contributions(&dealers, &absent, &owners).is_err());
        // Contributions from a node that is not an announced dealer.
        let stray = inbox_for(1, &dealers, &owners);
        assert!(group_contributions(&[1, 2, 3, 4], &stray, &owners).is_err());
        // Two contributions for one sharing from one dealer.
        let mut dup = inbox_for(1, &dealers, &owners);
        let extra = dup[&2][0].clone();
        dup.get_mut(&2).unwrap().push(extra);
        assert!(group_contributions(&dealers, &dup, &owners).is_err());
        // A contribution for a sharing this node does not hold.
        assert!(group_contributions(&dealers, &full, &owners[..4]).is_err());
    }

    /// Review finding (low): `sorted[len / 2]` is the upper middle value for an even length.
    #[test]
    fn median_averages_the_middle_pair() {
        let us = |v: &[u64]| -> Vec<Duration> { v.iter().map(|&x| Duration::from_nanos(x)).collect() };
        assert_eq!(median(&us(&[1_000, 3_000, 10_000])), Duration::from_nanos(3_000));
        // The 14 latencies of the first recorded run: the median is 113.0 µs, not 120.7 µs.
        let recorded = us(&[
            48_000, 49_400, 54_400, 58_800, 59_200, 59_300, 105_300, 120_700, 131_700, 147_100, 178_200, 223_300,
            236_800, 251_100,
        ]);
        assert_eq!(median(&recorded), Duration::from_nanos(113_000));
    }
}
