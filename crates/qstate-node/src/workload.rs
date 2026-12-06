//! Synthetic transaction workloads: generated (`transfer` / `data` of a given size) or uploaded as
//! JSON Lines, submitted one after another at an optional rate.
//!
//! Upload format (one JSON object per line, blank lines and lines starting with `#` ignored):
//! `{"type":"transfer","amount":5}`, `{"type":"data","bytes":256}` (synthetic payload of that size)
//! or `{"type":"data","hex":"00ff..."}` (exact payload). Payloads are at most 64 KiB
//! (`qstate::chain::MAX_DATA_LEN`); at most 100,000 lines.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use qstate::chain::MAX_DATA_LEN;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::coordinator::{ApiError, Coordinator, TxSpec};
use crate::events::EventKind;
use crate::util::{self, lock};

/// Most lines an upload may have.
pub const MAX_UPLOAD_ITEMS: usize = 100_000;
/// Most transactions one workload run may submit.
pub const MAX_COUNT: u64 = 10_000_000;
/// Smallest positive submission rate accepted (one item per 1000 s); 0 means unthrottled.
pub const MIN_RATE_PER_S: f64 = 0.001;

/// One workload item.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum WorkItem {
    /// Transfer `amount` units from the treasury to the synthetic payee.
    Transfer {
        /// Units.
        amount: u64,
    },
    /// Record data: `bytes` synthetic bytes, or exactly `hex`.
    Data {
        /// Size of a synthetic payload.
        #[serde(default)]
        bytes: Option<usize>,
        /// Exact payload, hex.
        #[serde(default)]
        hex: Option<String>,
    },
}

/// Deterministic synthetic payload (public filler, not random secret data).
pub fn synthetic_payload(len: usize, salt: u64) -> Vec<u8> {
    (0..len).map(|j| (salt as u8).wrapping_mul(31).wrapping_add(j as u8)).collect()
}

impl WorkItem {
    /// The transaction this item describes (`salt` varies synthetic payloads).
    pub(crate) fn to_spec(&self, salt: u64) -> Result<TxSpec, String> {
        match self {
            WorkItem::Transfer { amount } => Ok(TxSpec::Transfer { amount: *amount }),
            WorkItem::Data { hex: Some(h), bytes: None } => {
                let b = util::unhex(h, "data hex")?;
                if b.len() > MAX_DATA_LEN {
                    return Err(format!("data payload of {} bytes exceeds {MAX_DATA_LEN}", b.len()));
                }
                Ok(TxSpec::Data { bytes: b })
            }
            WorkItem::Data { bytes: Some(n), hex: None } => {
                if *n > MAX_DATA_LEN {
                    return Err(format!("data payload of {n} bytes exceeds {MAX_DATA_LEN}"));
                }
                Ok(TxSpec::Data { bytes: synthetic_payload(*n, salt) })
            }
            WorkItem::Data { .. } => Err("a data item needs exactly one of `bytes` or `hex`".into()),
        }
    }
}

/// Where a run takes its items from.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    /// Generated from `payload`, `amount`, `payload_bytes`.
    #[default]
    Synthetic,
    /// The last upload, cycled.
    Uploaded,
}

/// Generated payload kind.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PayloadKind {
    /// Transfers of `amount`.
    #[default]
    Transfer,
    /// Data records of `payload_bytes`.
    Data,
}

fn d_count() -> u64 {
    100
}
fn d_amount() -> u64 {
    1
}
fn d_bytes() -> usize {
    256
}

/// `POST /api/v1/workload/start` body.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartReq {
    /// Item source (default `synthetic`).
    #[serde(default)]
    pub source: Source,
    /// Transactions to submit (default 100).
    #[serde(default = "d_count")]
    pub count: u64,
    /// Submissions per second (0 = as fast as the network authorizes; default 0).
    #[serde(default)]
    pub rate_per_s: f64,
    /// Generated payload kind (default `transfer`).
    #[serde(default)]
    pub payload: PayloadKind,
    /// Transfer amount (default 1).
    #[serde(default = "d_amount")]
    pub amount: u64,
    /// Data payload size in bytes (default 256).
    #[serde(default = "d_bytes")]
    pub payload_bytes: usize,
}

/// Progress of the current or last run.
#[derive(Clone, Debug, Default, Serialize)]
pub struct WorkloadStatus {
    /// A run is active.
    pub running: bool,
    /// Its source.
    pub source: Source,
    /// Transactions requested.
    pub target: u64,
    /// Submitted so far.
    pub submitted: u64,
    /// Authorized and applied.
    pub authorized: u64,
    /// Rejected by the ledger.
    pub rejected: u64,
    /// Not authorized (fewer than `t` signatures) or not submitted (network unavailable).
    pub failed: u64,
    /// Requested rate (0 = unthrottled).
    pub rate_per_s: f64,
    /// Unix ms at start.
    pub started_ts_ms: Option<u64>,
    /// Unix ms at end.
    pub finished_ts_ms: Option<u64>,
    /// Wall time so far / total, ms.
    pub wall_ms: f64,
    /// True if stopped early.
    pub stopped: bool,
    /// Items in the last upload.
    pub uploaded_items: usize,
    /// Last error, if any.
    pub last_error: Option<String>,
}

/// Workload state held by the coordinator.
#[derive(Default)]
pub struct WorkloadState {
    status: WorkloadStatus,
    uploaded: Arc<Vec<WorkItem>>,
    stop: Option<Arc<AtomicBool>>,
    task: Option<JoinHandle<()>>,
    generation: u64,
}

/// Current status.
pub fn status(c: &Coordinator) -> WorkloadStatus {
    let w = lock(&c.workload);
    let mut s = w.status.clone();
    s.uploaded_items = w.uploaded.len();
    s
}

/// Stop the running workload (no-op if none).
pub fn stop(c: &Coordinator) {
    let mut w = lock(&c.workload);
    if let Some(f) = w.stop.take() {
        f.store(true, Ordering::SeqCst);
    }
    if let Some(t) = w.task.take() {
        t.abort();
    }
    if w.status.running {
        w.status.running = false;
        w.status.stopped = true;
        w.status.finished_ts_ms = Some(util::now_ms());
    }
}

/// Where items the lab cannot run are evaluated instead.
const ADAPTERS_HINT: &str =
    "evaluate it with the adapters' evaluator: cargo run --release -p qstate-adapters --example load_workload -- FILE";

/// Parse one JSON Lines workload item. Accepted: the lab format (`{"type":"transfer","amount":N}`,
/// `{"type":"data","bytes":N}` or `{"type":"data","hex":"..."}`) and the qstate-ledger subset of the
/// adapters' schema (`workloads/schema.json`): `chain` absent or `"qstate"`, the same two types,
/// with the bookkeeping fields `id`, `expect`, `expect_digest` and `note` ignored. Anything else
/// (other chains, rotations, signer selection, tampering, replays) is refused with a pointer to
/// the adapters' evaluator, which runs those.
pub fn parse_item(line: &str) -> Result<WorkItem, String> {
    let mut v: serde_json::Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
    let obj = v.as_object_mut().ok_or("a workload item must be a JSON object")?;
    if let Some(chain) = obj.remove("chain")
        && chain.as_str() != Some("qstate")
    {
        return Err(format!("item for chain {chain}: the lab network runs qstate-ledger items only; {ADAPTERS_HINT}"));
    }
    for k in ["id", "expect", "expect_digest", "note"] {
        obj.remove(k);
    }
    let ty = obj.get("type").and_then(|t| t.as_str()).unwrap_or("").to_string();
    if !matches!(ty.as_str(), "transfer" | "data") {
        return Err(format!("item type {ty:?}: the lab network runs transfer and data items only; {ADAPTERS_HINT}"));
    }
    serde_json::from_value(v).map_err(|e| {
        format!("{e} (the lab honors amount, bytes and hex; signers, tamper, replay_of and to need the adapters: {ADAPTERS_HINT})")
    })
}

/// Parse a whole JSON Lines workload (comments `#` and blank lines skipped).
pub fn parse_items(text: &str) -> Result<Vec<WorkItem>, String> {
    let mut items = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let item = parse_item(line).map_err(|e| format!("line {}: {e}", i + 1))?;
        item.to_spec(0).map_err(|e| format!("line {}: {e}", i + 1))?;
        items.push(item);
        if items.len() > MAX_UPLOAD_ITEMS {
            return Err(format!("more than {MAX_UPLOAD_ITEMS} items"));
        }
    }
    if items.is_empty() {
        return Err("the workload holds no items".into());
    }
    Ok(items)
}

/// Replace the uploaded workload with the items of `text` (see [`parse_items`]).
pub fn upload(c: &Coordinator, text: &str) -> Result<usize, ApiError> {
    let items = parse_items(text).map_err(ApiError::bad)?;
    let n = items.len();
    lock(&c.workload).uploaded = Arc::new(items);
    Ok(n)
}

/// Start a run (stops any running one first).
pub fn start(c: &Arc<Coordinator>, req: StartReq) -> Result<WorkloadStatus, ApiError> {
    if req.count == 0 || req.count > MAX_COUNT {
        return Err(ApiError::bad(format!("count must be 1..={MAX_COUNT}")));
    }
    if !(req.rate_per_s.is_finite() && (req.rate_per_s == 0.0 || req.rate_per_s >= MIN_RATE_PER_S)) {
        return Err(ApiError::bad(format!(
            "rate_per_s must be 0 (as fast as possible) or at least {MIN_RATE_PER_S} per second"
        )));
    }
    if req.payload_bytes > MAX_DATA_LEN {
        return Err(ApiError::bad(format!("payload_bytes must be <= {MAX_DATA_LEN}")));
    }
    stop(c);
    let mut w = lock(&c.workload);
    let items = w.uploaded.clone();
    if req.source == Source::Uploaded && items.is_empty() {
        return Err(ApiError::conflict("no uploaded workload (POST /api/v1/workload/upload first)"));
    }
    w.generation += 1;
    let gen_id = w.generation;
    let flag = Arc::new(AtomicBool::new(false));
    w.stop = Some(flag.clone());
    w.status = WorkloadStatus {
        running: true,
        source: req.source,
        target: req.count,
        rate_per_s: req.rate_per_s,
        started_ts_ms: Some(util::now_ms()),
        uploaded_items: items.len(),
        ..Default::default()
    };
    let status = w.status.clone();
    c.events.emit(EventKind::WorkloadStarted {
        source: format!("{:?}", req.source).to_lowercase(),
        count: req.count,
        rate_per_s: req.rate_per_s,
    });
    let c2 = c.clone();
    w.task = Some(tokio::spawn(run(c2, req, items, flag, gen_id)));
    Ok(status)
}

async fn run(c: Arc<Coordinator>, req: StartReq, items: Arc<Vec<WorkItem>>, stop: Arc<AtomicBool>, gen_id: u64) {
    let t0 = Instant::now();
    let tick = |c: &Coordinator, f: &dyn Fn(&mut WorkloadStatus)| {
        let mut w = lock(&c.workload);
        if w.generation == gen_id {
            f(&mut w.status);
            w.status.wall_ms = util::ms(t0.elapsed());
        }
    };
    for i in 0..req.count {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        if req.rate_per_s > 0.0 {
            // Checked arithmetic: a schedule beyond what Instant can represent ends the run with an
            // error instead of panicking the task (which would leave `running` set forever).
            let due = Duration::try_from_secs_f64(i as f64 / req.rate_per_s).ok().and_then(|d| t0.checked_add(d));
            let Some(due) = due else {
                tick(&c, &|s| s.last_error = Some("schedule overflow: rate_per_s too small".into()));
                break;
            };
            tokio::time::sleep_until(due.into()).await;
        }
        let spec = match req.source {
            Source::Uploaded => items[(i % items.len() as u64) as usize].to_spec(i),
            Source::Synthetic => match req.payload {
                PayloadKind::Transfer => Ok(TxSpec::Transfer { amount: req.amount }),
                PayloadKind::Data => Ok(TxSpec::Data { bytes: synthetic_payload(req.payload_bytes, i) }),
            },
        };
        let result = match spec {
            Ok(spec) => c.submit_tx(spec).await.map_err(|e| e.message),
            Err(e) => Err(e),
        };
        tick(&c, &|s| {
            s.submitted += 1;
            match &result {
                Ok(r) if r.outcome == "authorized" => s.authorized += 1,
                Ok(r) if r.outcome == "rejected" => s.rejected += 1,
                Ok(r) => {
                    s.failed += 1;
                    s.last_error = r.reason.clone();
                }
                Err(e) => {
                    s.failed += 1;
                    s.last_error = Some(e.clone());
                }
            }
        });
        if result.is_err() {
            // The network is not available (not ready, reset): pause briefly instead of spinning.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let stopped = stop.load(Ordering::SeqCst);
    let done = {
        let mut w = lock(&c.workload);
        if w.generation != gen_id {
            return;
        }
        w.status.running = false;
        w.status.stopped = stopped;
        w.status.finished_ts_ms = Some(util::now_ms());
        w.status.wall_ms = util::ms(t0.elapsed());
        w.task = None;
        w.stop = None;
        w.status.clone()
    };
    c.events.emit(EventKind::WorkloadFinished {
        submitted: done.submitted,
        authorized: done.authorized,
        rejected: done.rejected,
        failed: done.failed,
        wall_ms: done.wall_ms,
        stopped,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items_parse_and_validate() {
        let ok: WorkItem = serde_json::from_str(r#"{"type":"transfer","amount":5}"#).unwrap();
        assert_eq!(ok, WorkItem::Transfer { amount: 5 });
        let d: WorkItem = serde_json::from_str(r#"{"type":"data","bytes":16}"#).unwrap();
        assert!(matches!(d.to_spec(3), Ok(TxSpec::Data { bytes }) if bytes.len() == 16));
        let h: WorkItem = serde_json::from_str(r#"{"type":"data","hex":"00ff"}"#).unwrap();
        assert!(matches!(h.to_spec(0), Ok(TxSpec::Data { bytes }) if bytes == vec![0, 255]));
        let both: WorkItem = serde_json::from_str(r#"{"type":"data","hex":"00","bytes":1}"#).unwrap();
        assert!(both.to_spec(0).is_err());
        let big: WorkItem = serde_json::from_str(r#"{"type":"data","bytes":70000}"#).unwrap();
        assert!(big.to_spec(0).is_err());
        assert!(serde_json::from_str::<WorkItem>(r#"{"type":"mint","amount":5}"#).is_err());
    }
}
