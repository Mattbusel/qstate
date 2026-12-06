//! Internal HTTP client with a network simulation layer.
//!
//! Every internal message goes through [`Net::call`], which
//! * serializes the request once (into a zeroizing buffer for the secret-bearing kinds; the HTTP
//!   body borrows that buffer, so no unzeroized copy is made by this crate);
//! * delays each leg (request and response) by `mean +- jitter` milliseconds;
//! * drops a request with probability `loss`, waits `retry_timeout_ms`, and resends, up to
//!   `max_attempts` attempts (a refused or reset connection is retried the same way);
//! * bounds every attempt by a per-kind deadline ([`Net::attempt_timeout`]) and never resends a
//!   request whose attempt timed out: a peer that accepts connections but does not answer (a paused
//!   container, a wedged process) costs one deadline, not `max_attempts` of them;
//! * counts messages, attempts, drops and body bytes per message kind at the serialization layer
//!   (HTTP headers are not counted).
//!
//! The delays model a network; they are not a measurement of one.

use std::collections::BTreeMap;
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use bytes::Bytes;
use rand::RngExt;
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::config::LatencyConfig;
use crate::util;
use crate::wire::{ErrorBody, KindStats};

/// Every internal message kind, with its route and protocol category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(missing_docs)]
pub enum Kind {
    Register,
    Health,
    Stats,
    Setup,
    Announce,
    Latency,
    Reset,
    CustodyDeal,
    CustodyShare,
    CustodyFinalize,
    /// Erase custody material (stale shares after a missed commit, buffered deals of a failed deal).
    CustodyDrop,
    RefreshDeal,
    RefreshContrib,
    RefreshValidate,
    RefreshCommit,
    RefreshAbort,
    Sign,
    /// Signing request for a rotation transaction (same node route as `Sign`, counted as rotation).
    RotateSign,
    RotatePrepare,
    RotateCommit,
    RotateAbort,
    Crash,
    RecoverBegin,
    RecoverHelp,
    RecoveryShare,
    RecoverFinish,
    Compromise,
}

impl Kind {
    /// Every kind (for route tables and tests).
    pub const ALL: [Kind; 27] = [
        Kind::Register,
        Kind::Health,
        Kind::Stats,
        Kind::Setup,
        Kind::Announce,
        Kind::Latency,
        Kind::Reset,
        Kind::CustodyDeal,
        Kind::CustodyShare,
        Kind::CustodyFinalize,
        Kind::CustodyDrop,
        Kind::RefreshDeal,
        Kind::RefreshContrib,
        Kind::RefreshValidate,
        Kind::RefreshCommit,
        Kind::RefreshAbort,
        Kind::Sign,
        Kind::RotateSign,
        Kind::RotatePrepare,
        Kind::RotateCommit,
        Kind::RotateAbort,
        Kind::Crash,
        Kind::RecoverBegin,
        Kind::RecoverHelp,
        Kind::RecoveryShare,
        Kind::RecoverFinish,
        Kind::Compromise,
    ];

    /// Stable name used in metrics.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Register => "register",
            Kind::Health => "health",
            Kind::Stats => "stats",
            Kind::Setup => "setup",
            Kind::Announce => "announce",
            Kind::Latency => "latency-config",
            Kind::Reset => "reset",
            Kind::CustodyDeal => "custody-deal",
            Kind::CustodyShare => "custody-share",
            Kind::CustodyFinalize => "custody-finalize",
            Kind::CustodyDrop => "custody-drop",
            Kind::RefreshDeal => "refresh-deal",
            Kind::RefreshContrib => "refresh-contrib",
            Kind::RefreshValidate => "refresh-validate",
            Kind::RefreshCommit => "refresh-commit",
            Kind::RefreshAbort => "refresh-abort",
            Kind::Sign => "sign",
            Kind::RotateSign => "rotate-sign",
            Kind::RotatePrepare => "rotate-prepare",
            Kind::RotateCommit => "rotate-commit",
            Kind::RotateAbort => "rotate-abort",
            Kind::Crash => "crash",
            Kind::RecoverBegin => "recover-begin",
            Kind::RecoverHelp => "recover-help",
            Kind::RecoveryShare => "recovery-share",
            Kind::RecoverFinish => "recover-finish",
            Kind::Compromise => "compromise",
        }
    }

    /// Path on the receiver's internal API.
    pub fn path(self) -> &'static str {
        match self {
            Kind::Register => "/internal/v1/register",
            Kind::Health => "/internal/v1/health",
            Kind::Stats => "/internal/v1/stats",
            Kind::Setup => "/internal/v1/setup",
            Kind::Announce => "/internal/v1/announce",
            Kind::Latency => "/internal/v1/latency",
            Kind::Reset => "/internal/v1/reset",
            Kind::CustodyDeal => "/internal/v1/custody/deal",
            Kind::CustodyShare => "/internal/v1/custody/share",
            Kind::CustodyFinalize => "/internal/v1/custody/finalize",
            Kind::CustodyDrop => "/internal/v1/custody/drop",
            Kind::RefreshDeal => "/internal/v1/refresh/deal",
            Kind::RefreshContrib => "/internal/v1/refresh/contrib",
            Kind::RefreshValidate => "/internal/v1/refresh/validate",
            Kind::RefreshCommit => "/internal/v1/refresh/commit",
            Kind::RefreshAbort => "/internal/v1/refresh/abort",
            Kind::Sign | Kind::RotateSign => "/internal/v1/sign",
            Kind::RotatePrepare => "/internal/v1/rotate/prepare",
            Kind::RotateCommit => "/internal/v1/rotate/commit",
            Kind::RotateAbort => "/internal/v1/rotate/abort",
            Kind::Crash => "/internal/v1/crash",
            Kind::RecoverBegin => "/internal/v1/recover/begin",
            Kind::RecoverHelp => "/internal/v1/recover/help",
            Kind::RecoveryShare => "/internal/v1/recover/share",
            Kind::RecoverFinish => "/internal/v1/recover/finish",
            Kind::Compromise => "/internal/v1/compromise",
        }
    }

    /// Protocol phase, for bytes-per-operation metrics.
    pub fn category(self) -> &'static str {
        match self {
            Kind::Register | Kind::Health | Kind::Stats | Kind::Latency | Kind::Reset => "control",
            Kind::Setup | Kind::Announce => "setup",
            Kind::CustodyDeal | Kind::CustodyShare | Kind::CustodyFinalize | Kind::CustodyDrop => "custody",
            Kind::RefreshDeal
            | Kind::RefreshContrib
            | Kind::RefreshValidate
            | Kind::RefreshCommit
            | Kind::RefreshAbort => "refresh",
            Kind::Sign => "tx",
            Kind::RotateSign | Kind::RotatePrepare | Kind::RotateCommit | Kind::RotateAbort => "rotation",
            Kind::Crash | Kind::RecoverBegin | Kind::RecoverHelp | Kind::RecoveryShare | Kind::RecoverFinish => {
                "recovery"
            }
            Kind::Compromise => "adversary",
        }
    }

    /// True for the node-to-node messages that carry secret shares.
    pub fn secret(self) -> bool {
        matches!(self, Kind::CustodyShare | Kind::RefreshContrib | Kind::RecoveryShare)
    }

    /// True for kinds sent as GET without a body.
    pub fn is_get(self) -> bool {
        matches!(self, Kind::Health | Kind::Stats)
    }

    /// Base deadline of one attempt, before the simulated network delays are added. Kinds that do
    /// heavy work on the receiver (key generation, signing, reconstruction, re-sharing every seed)
    /// get 120 s; kinds whose receiver itself calls its peers get 15 s plus their peers' retry
    /// budget (see [`Net::attempt_timeout`]); everything else 10 s.
    fn base_timeout(self) -> Duration {
        match self {
            Kind::Setup
            | Kind::Sign
            | Kind::RotateSign
            | Kind::RotatePrepare
            | Kind::RotateCommit
            | Kind::RecoverFinish
            | Kind::CustodyFinalize
            | Kind::RefreshCommit
            | Kind::RefreshValidate => Duration::from_secs(120),
            Kind::CustodyDeal | Kind::RefreshDeal | Kind::RecoverHelp => Duration::from_secs(15),
            _ => Duration::from_secs(10),
        }
    }

    /// True for kinds whose receiver calls other nodes before answering.
    fn fans_out(self) -> bool {
        matches!(self, Kind::CustodyDeal | Kind::RefreshDeal | Kind::RecoverHelp)
    }
}

/// Why a call failed.
#[derive(Debug, Clone)]
pub enum NetError {
    /// Every attempt was dropped by the loss simulation or failed in transport.
    Lost {
        /// Attempts made.
        attempts: u32,
        /// Last transport error, if any (`None` = all dropped by the simulation).
        last: Option<String>,
    },
    /// The receiver answered with an error status.
    Remote {
        /// HTTP status.
        status: u16,
        /// Its reason.
        message: String,
    },
    /// The response did not decode.
    Decode(String),
}

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetError::Lost { attempts, last: None } => write!(f, "message lost: {attempts} attempts dropped"),
            NetError::Lost { attempts, last: Some(e) } => write!(f, "unreachable after {attempts} attempts: {e}"),
            NetError::Remote { status, message } => write!(f, "refused ({status}): {message}"),
            NetError::Decode(e) => write!(f, "undecodable response: {e}"),
        }
    }
}

impl std::error::Error for NetError {}

/// Request body that owns a zeroizing buffer (dropped, and so wiped, when the HTTP stack is done).
struct ZBody(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for ZBody {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// `io::Write` sink that only counts bytes, to size the zeroizing buffer exactly.
struct Count(usize);

impl std::io::Write for Count {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0 += b.len();
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialize into a buffer allocated once at its final size (no reallocation copies).
fn encode_exact<T: Serialize>(v: &T) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut c = Count(0);
    serde_json::to_writer(&mut c, v).map_err(|e| e.to_string())?;
    let mut buf = Zeroizing::new(Vec::with_capacity(c.0));
    serde_json::to_writer(&mut *buf, v).map_err(|e| e.to_string())?;
    Ok(buf)
}

/// The internal client of one process (coordinator or node).
#[derive(Debug)]
pub struct Net {
    http: reqwest::Client,
    latency: RwLock<LatencyConfig>,
    stats: Mutex<BTreeMap<Kind, KindStats>>,
    /// Test-only fault injection: kind -> number of upcoming calls that fail as lost.
    faults: Mutex<BTreeMap<Kind, u32>>,
}

impl Net {
    /// Client with the given simulation settings.
    pub fn new(latency: LatencyConfig) -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(64)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .expect("HTTP client");
        Net {
            http,
            latency: RwLock::new(latency),
            stats: Mutex::new(BTreeMap::new()),
            faults: Mutex::new(BTreeMap::new()),
        }
    }

    /// TEST HOOK: make the next `calls` calls of `kind` made through this client fail as lost
    /// (every attempt dropped), without sending anything. Used by regression tests to reproduce a
    /// message loss at an exact protocol step.
    #[doc(hidden)]
    pub fn inject_loss(&self, kind: Kind, calls: u32) {
        util::lock(&self.faults).insert(kind, calls);
    }

    fn take_fault(&self, kind: Kind) -> bool {
        let mut f = util::lock(&self.faults);
        match f.get_mut(&kind) {
            Some(n) if *n > 0 => {
                *n -= 1;
                true
            }
            _ => false,
        }
    }

    /// Deadline of one attempt of `kind` under the current simulation settings: the kind's base
    /// deadline, plus two simulated legs, plus (for kinds whose receiver calls its peers) the
    /// peers' whole retry budget, so an inner call can finish before the outer one gives up.
    pub fn attempt_timeout(&self, kind: Kind) -> Duration {
        let l = util::read(&self.latency);
        let leg_ms = (l.mean_ms + l.jitter_ms).max(0.0);
        let mut ms = kind.base_timeout().as_millis() as f64 + 2.0 * leg_ms;
        if kind.fans_out() {
            let inner_attempt = Kind::CustodyShare.base_timeout().as_millis() as f64 + 2.0 * leg_ms;
            ms += f64::from(l.max_attempts.max(1)) * (inner_attempt + l.retry_timeout_ms as f64);
        }
        Duration::from_secs_f64(ms / 1000.0)
    }

    /// Replace the simulation settings (applies to the next leg).
    pub fn set_latency(&self, l: LatencyConfig) {
        *util::write(&self.latency) = l;
    }

    /// Current simulation settings.
    pub fn latency(&self) -> LatencyConfig {
        util::read(&self.latency).clone()
    }

    /// Zero every counter.
    pub fn reset_stats(&self) {
        util::lock(&self.stats).clear();
    }

    /// Counters by kind name.
    pub fn stats(&self) -> BTreeMap<String, KindStats> {
        util::lock(&self.stats).iter().map(|(k, v)| (k.name().to_string(), v.clone())).collect()
    }

    fn bump(&self, kind: Kind, f: impl FnOnce(&mut KindStats)) {
        let mut s = util::lock(&self.stats);
        let e =
            s.entry(kind).or_insert_with(|| KindStats { category: kind.category().to_string(), ..Default::default() });
        f(e);
    }

    /// One simulated one-way delay, sampled now (no RNG is held across an await).
    fn sample_delay(&self) -> Duration {
        let l = util::read(&self.latency);
        if l.mean_ms <= 0.0 && l.jitter_ms <= 0.0 {
            return Duration::ZERO;
        }
        let jitter = if l.jitter_ms > 0.0 { rand::rng().random_range(-l.jitter_ms..=l.jitter_ms) } else { 0.0 };
        Duration::from_secs_f64((l.mean_ms + jitter).max(0.0) / 1000.0)
    }

    fn sample_drop(&self) -> bool {
        let loss = util::read(&self.latency).loss;
        loss > 0.0 && rand::rng().random_bool(loss)
    }

    async fn delay(&self) {
        let d = self.sample_delay();
        if !d.is_zero() {
            tokio::time::sleep(d).await;
        }
    }

    /// Send `req` as message `kind` to the internal API at `base` and decode the JSON answer.
    pub async fn call<Q: Serialize, R: DeserializeOwned>(
        &self,
        kind: Kind,
        base: &str,
        req: &Q,
    ) -> Result<R, NetError> {
        self.call_with(kind, base, req, true).await
    }

    /// Like [`Net::call`] but outside the network simulation (no injected delay or loss, three
    /// attempts): for lab control-plane messages that configure or probe the simulation itself
    /// (latency settings, health probes), so a lossy setting cannot keep itself from being changed.
    /// Counted under the kind like every other message.
    pub async fn call_control<Q: Serialize, R: DeserializeOwned>(
        &self,
        kind: Kind,
        base: &str,
        req: &Q,
    ) -> Result<R, NetError> {
        self.call_with(kind, base, req, false).await
    }

    async fn call_with<Q: Serialize, R: DeserializeOwned>(
        &self,
        kind: Kind,
        base: &str,
        req: &Q,
        simulate: bool,
    ) -> Result<R, NetError> {
        let url = format!("{}{}", base.trim_end_matches('/'), kind.path());
        let body = if kind.is_get() {
            Bytes::new()
        } else {
            let buf = encode_exact(req).map_err(NetError::Decode)?;
            Bytes::from_owner(ZBody(buf))
        };
        let (max_attempts, retry) = if simulate {
            let l = util::read(&self.latency);
            (l.max_attempts.max(1), Duration::from_millis(l.retry_timeout_ms))
        } else {
            (3, Duration::from_millis(100))
        };
        if self.take_fault(kind) {
            self.bump(kind, |s| {
                s.attempts += 1;
                s.dropped += 1;
                s.failed += 1;
            });
            return Err(NetError::Lost { attempts: 1, last: None });
        }
        let deadline = self.attempt_timeout(kind);
        let mut last = None;
        let mut attempts = 0;
        for attempt in 1..=max_attempts {
            attempts = attempt;
            self.bump(kind, |s| {
                s.attempts += 1;
                s.request_bytes += body.len() as u64;
            });
            if simulate {
                self.delay().await;
            }
            if simulate && self.sample_drop() {
                self.bump(kind, |s| s.dropped += 1);
                tokio::time::sleep(retry).await;
                continue;
            }
            let rb = if kind.is_get() { self.http.get(&url) } else { self.http.post(&url) };
            let sent = rb.header("content-type", "application/json").timeout(deadline).body(body.clone()).send().await;
            let resp = match sent {
                Ok(r) => r,
                Err(e) => {
                    last = Some(e.to_string());
                    if e.is_timeout() {
                        // The peer took the request and did not answer in time: resending could
                        // run a non-idempotent step twice and would wait the same deadline again.
                        break;
                    }
                    if attempt < max_attempts {
                        tokio::time::sleep(retry.max(Duration::from_millis(20))).await;
                    }
                    continue;
                }
            };
            let status = resp.status();
            let bytes = match resp.bytes().await {
                Ok(b) => b,
                Err(e) => {
                    let timed_out = e.is_timeout();
                    last = Some(e.to_string());
                    if timed_out {
                        break;
                    }
                    continue;
                }
            };
            if simulate {
                self.delay().await;
            }
            self.bump(kind, |s| s.response_bytes += bytes.len() as u64);
            if !status.is_success() {
                self.bump(kind, |s| s.failed += 1);
                let message = serde_json::from_slice::<ErrorBody>(&bytes)
                    .map(|e| e.error)
                    .unwrap_or_else(|_| String::from_utf8_lossy(&bytes[..bytes.len().min(200)]).into_owned());
                return Err(NetError::Remote { status: status.as_u16(), message });
            }
            self.bump(kind, |s| s.messages += 1);
            return serde_json::from_slice(&bytes).map_err(|e| NetError::Decode(e.to_string()));
        }
        self.bump(kind, |s| s.failed += 1);
        Err(NetError::Lost { attempts, last })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_have_unique_names_and_paths() {
        let mut names = std::collections::BTreeSet::new();
        let mut paths = std::collections::BTreeSet::new();
        for k in Kind::ALL {
            assert!(names.insert(k.name()), "{k:?}");
            // `RotateSign` is the one alias: same route as `Sign`, other byte category.
            assert!(paths.insert(k.path()) || k == Kind::RotateSign, "{k:?}");
            assert!(k.path().starts_with("/internal/v1/"));
        }
        assert_eq!(Kind::ALL.iter().filter(|k| k.secret()).count(), 3);
    }

    #[test]
    fn attempt_deadlines_are_bounded_and_cover_inner_calls() {
        let net = Net::new(LatencyConfig::default());
        assert_eq!(net.attempt_timeout(Kind::Health), Duration::from_secs(10));
        assert_eq!(net.attempt_timeout(Kind::Sign), Duration::from_secs(120));
        // A fan-out kind waits for its receiver's own calls (8 attempts x (10 s + 50 ms)) too.
        assert!(net.attempt_timeout(Kind::RefreshDeal) > Duration::from_secs(15 + 80));
        // Nowhere near the 600 s x attempts of a per-client timeout.
        for k in Kind::ALL {
            assert!(net.attempt_timeout(k) <= Duration::from_secs(200), "{k:?}");
        }
    }

    #[tokio::test]
    async fn a_peer_that_never_answers_costs_one_deadline_not_every_attempt() {
        // Accepts connections, reads nothing, never answers (a paused container).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hold = tokio::spawn(async move {
            let mut keep = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                keep.push(sock);
            }
        });
        let net = Net::new(LatencyConfig::default());
        let started = std::time::Instant::now();
        let r = net.call::<_, crate::wire::NodeHealth>(Kind::Health, &format!("http://{addr}"), &()).await;
        let took = started.elapsed();
        hold.abort();
        assert!(matches!(r, Err(NetError::Lost { attempts: 1, .. })), "{r:?}");
        assert!(took < Duration::from_secs(15), "{took:?}");
    }

    #[test]
    fn exact_encoding_does_not_reallocate() {
        let v = serde_json::json!({"a": "x".repeat(1000), "b": [1, 2, 3]});
        let buf = encode_exact(&v).unwrap();
        assert_eq!(buf.len(), buf.capacity());
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&buf).unwrap(), v);
    }

    #[test]
    fn delay_respects_bounds() {
        let net = Net::new(LatencyConfig { mean_ms: 10.0, jitter_ms: 4.0, ..Default::default() });
        for _ in 0..200 {
            let d = util::ms(net.sample_delay());
            assert!((6.0..=14.0).contains(&d), "{d}");
        }
        net.set_latency(LatencyConfig { mean_ms: 1.0, jitter_ms: 5.0, ..Default::default() });
        for _ in 0..200 {
            assert!(util::ms(net.sample_delay()) <= 6.0);
        }
        net.set_latency(LatencyConfig::default());
        assert!(net.sample_delay().is_zero());
        assert!(!net.sample_drop());
    }
}
