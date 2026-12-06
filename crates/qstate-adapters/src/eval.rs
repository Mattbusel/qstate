//! The evaluation hook: run a workload through the adapters and report per-item outcomes and
//! timings measured on this machine.
//!
//! ```no_run
//! use qstate_adapters::{EvalParams, evaluate_workload};
//! use qstate::{MlDsaLevel, SignatureSuite};
//!
//! let params = EvalParams { nodes: 5, threshold: 3, suite: SignatureSuite::DEFAULT, seed: Some(1), ..EvalParams::default() };
//! let report = evaluate_workload("workloads/payments-small.jsonl", &params)?;
//! assert_eq!(report.summary.expectation_mismatches, 0);
//! std::fs::write("eval-out/payments.json", serde_json::to_string_pretty(&report).unwrap()).unwrap();
//! std::fs::write("eval-out/payments.csv", report.to_csv()).unwrap();
//! # Ok::<(), qstate_adapters::AdapterError>(())
//! ```
//!
//! What runs, per item, in file order: the item's adapter builds the chain-native digest or message
//! (timed as `prepare`), the synthetic [`SigningCommittee`] signs it with the chosen members in
//! parallel (`sign`), and the adapter checks the authorizations (gate and ledger: the members'
//! signatures in parallel; custody vault: one approval at a time, each followed by its signed audit
//! entry, so custody `verify` includes audit-log signing). Signing and verification both run on one
//! rayon pool of `threads` threads. `total` is the item's wall time including the adapter's own work
//! (classical Bitcoin signing, key generation for rotations); `prepare` = `total - sign - verify`.
//! Timings are single samples per item on whatever machine runs this; they are raw data, not
//! benchmarks (use `qstate-eval` / criterion for controlled measurements).
//!
//! Everything in the result is public: digests, fingerprints, signer indices, counts and timings.
//! No seed, share or secret key is ever written (enforced by a test that searches the serialized
//! result for the committee's seeds).
//!
//! The `qstate` chain is the library's own ledger (`qstate::chain::Ledger`): a treasury account
//! controlled by the committee's key set (initial balance [`EvalParams::initial_balance`]) pays a
//! synthetic payee; `data` items record payloads; `rotate` items rotate every member's key through a
//! `RotateKeySet` transaction signed by `t` current keys. Rotations are visible to every adapter
//! (gates verify against the current key set; the custody vault follows with the recorded proof).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use qstate::chain::{AccountId, CHAIN_TX_CTX, Effect, Ledger, MAX_DATA_LEN, Payload, SignedTransaction, Transaction};
use qstate::hash::to_hex;
use qstate::policy::{Authorization, KeySet};
use qstate::{HybridSecretKey, HybridSignature, MasterSeed, SignatureSuite};
use serde::{Deserialize, Serialize};

use crate::custody::CustodyPolicy;
use crate::gate::{PendingRotation, SigningCommittee};
use crate::workload::{Outcome, Workload, WorkloadItem, load_workload, sha256_hex};
use crate::{Accepted, AdapterError, ChainAdapter, DISCLAIMER, IntegrationLevel, LABEL, Registry, Rejected, Result};

/// Evaluation parameters (all optional in JSON, defaults below).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EvalParams {
    /// Committee size `n`. Default 5.
    pub nodes: u8,
    /// Key set threshold `t`. Default 3.
    pub threshold: u8,
    /// Suite of every member key. Default `mldsa87+slh-shake-256f`.
    pub suite: SignatureSuite,
    /// `Some(s)`: reproducible synthetic keys and signing randomness; `None`: OS randomness. Default `None`.
    pub seed: Option<u64>,
    /// Rayon threads used to produce each item's authorizations (0 = rayon's default). Default 0.
    pub threads: usize,
    /// Chain id of the native ledger. Default 7001.
    pub chain_id: u64,
    /// Treasury balance of the native ledger. Default 10^12.
    pub initial_balance: u64,
    /// Custody policy (`None` = `CustodyPolicy::example(n, t)`). Default `None`.
    pub custody_policy: Option<CustodyPolicy>,
    /// Evaluate at most this many items (`None` = all). Default `None`.
    pub max_items: Option<usize>,
}

impl Default for EvalParams {
    fn default() -> Self {
        EvalParams {
            nodes: 5,
            threshold: 3,
            suite: SignatureSuite::DEFAULT,
            seed: None,
            threads: 0,
            chain_id: 7001,
            initial_balance: 1_000_000_000_000,
            custody_policy: None,
            max_items: None,
        }
    }
}

impl EvalParams {
    /// Check `1 <= t <= n` and `threads <= 1024`.
    pub fn validate(&self) -> Result<()> {
        if self.nodes == 0 || self.threshold == 0 || self.threshold > self.nodes {
            return Err(AdapterError::Invalid(format!(
                "need 1 <= threshold <= nodes; got threshold {} and nodes {}",
                self.threshold, self.nodes
            )));
        }
        if self.threads > 1024 {
            return Err(AdapterError::Invalid(format!("threads {} exceeds 1024", self.threads)));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Signer handle
// ---------------------------------------------------------------------------------------------

/// What an adapter uses to obtain and check authorizations for one item. Signing and verification
/// go through it so they are timed the same way for every adapter, and so the item's `signers` and
/// `tamper` fields are applied uniformly.
pub struct SignerHandle<'a> {
    committee: &'a mut SigningCommittee,
    pool: Option<&'a rayon::ThreadPool>,
    ordinal: usize,
    requested: Option<u8>,
    tamper: bool,
    keep: bool,
    label: Vec<u8>,
    sign_time: Duration,
    verify_time: Duration,
    auth_bytes: usize,
    signers: Vec<u8>,
}

impl<'a> SignerHandle<'a> {
    /// Handle for one item. `ordinal` is the item's position (it rotates the default signer set);
    /// `keep` says whether a later item replays this one.
    pub fn new(
        committee: &'a mut SigningCommittee,
        pool: Option<&'a rayon::ThreadPool>,
        item: &WorkloadItem,
        ordinal: usize,
        keep: bool,
    ) -> Self {
        SignerHandle {
            committee,
            pool,
            ordinal,
            requested: item.signers,
            tamper: item.tampered(),
            keep,
            label: format!("{ordinal}:{}", item.label()).into_bytes(),
            sign_time: Duration::ZERO,
            verify_time: Duration::ZERO,
            auth_bytes: 0,
            signers: Vec::new(),
        }
    }

    /// Current key set.
    pub fn keyset(&self) -> &KeySet {
        self.committee.keyset()
    }

    /// The committee (public accessors; secret accessors are documented as such).
    pub fn committee(&self) -> &SigningCommittee {
        self.committee
    }

    /// Unique label of this item (use it to derive per-item synthetic data).
    pub fn label(&self) -> &[u8] {
        &self.label
    }

    /// Whether a later item replays this one (adapters keep its signed artifact only then).
    pub fn keep_for_replay(&self) -> bool {
        self.keep
    }

    /// Members that sign by default: `signers` (or `t`) consecutive members starting at
    /// `ordinal mod n`, ascending.
    pub fn default_signers(&self) -> Vec<u8> {
        let n = usize::from(self.committee.n());
        let count = usize::from(self.requested.unwrap_or(self.committee.threshold())).min(n);
        let mut s: Vec<u8> = (0..count).map(|j| ((self.ordinal + j) % n) as u8).collect();
        s.sort_unstable();
        s
    }

    /// The default signers authorize `msg` under `ctx`.
    pub fn authorize(&mut self, msg: &[u8], ctx: &[u8]) -> Result<Vec<Authorization>> {
        let s = self.default_signers();
        self.authorize_with(&s, msg, ctx)
    }

    /// Members `signers` authorize `msg` under `ctx` (timed as signing). With `tamper` set on the
    /// item they sign a message whose last bit is flipped, so the authorizations must fail.
    pub fn authorize_with(&mut self, signers: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<Authorization>> {
        let mut signed = msg.to_vec();
        if self.tamper
            && let Some(last) = signed.last_mut()
        {
            *last ^= 1;
        }
        let committee = &*self.committee;
        let label = &self.label;
        let start = Instant::now();
        let auths = match self.pool {
            Some(p) => p.install(|| committee.authorize(signers, &signed, ctx, label)),
            None => committee.authorize(signers, &signed, ctx, label),
        }?;
        self.sign_time += start.elapsed();
        self.auth_bytes += auths.len() * (1 + HybridSignature::encoded_len(committee.suite()));
        self.signers.extend_from_slice(signers);
        Ok(auths)
    }

    /// Run a check against the current key set (timed as verification), on the evaluation's rayon
    /// pool so that `EvalParams::threads` bounds verification parallelism as well as signing.
    pub fn verify<T: Send>(&mut self, f: impl FnOnce(&KeySet) -> T + Send) -> T {
        let keyset = self.committee.keyset();
        let start = Instant::now();
        let r = match self.pool {
            Some(p) => p.install(|| f(keyset)),
            None => f(keyset),
        };
        self.verify_time += start.elapsed();
        r
    }

    /// Prepare a rotation of every member key (see [`SigningCommittee::prepare_rotation`]).
    pub fn prepare_rotation(&self) -> Result<PendingRotation> {
        self.committee.prepare_rotation()
    }

    /// Commit a prepared rotation (timed as signing: it includes the `t` transition authorizations).
    pub fn commit_rotation(&mut self, pending: PendingRotation) -> Result<()> {
        let start = Instant::now();
        let r = self.committee.commit_rotation(pending);
        self.sign_time += start.elapsed();
        r
    }
}

impl fmt::Debug for SignerHandle<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignerHandle")
            .field("ordinal", &self.ordinal)
            .field("committee", &self.committee)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------------------
// Native ledger adapter
// ---------------------------------------------------------------------------------------------

struct LedgerState {
    ledger: Ledger,
    treasury: AccountId,
    payee: AccountId,
}

/// Evaluation adapter for `chain = "qstate"`: the library's own ledger (`transfer`, `data`, `rotate`).
/// Integration level: application-level (it is the library's reference ledger, not a deployed chain).
pub struct LedgerAdapter {
    chain_id: u64,
    initial_balance: u64,
    state: Option<LedgerState>,
    history: HashMap<String, SignedTransaction>,
}

impl LedgerAdapter {
    /// Adapter for a ledger with `chain_id` and the default treasury balance.
    pub fn new(chain_id: u64) -> Self {
        LedgerAdapter {
            chain_id,
            initial_balance: EvalParams::default().initial_balance,
            state: None,
            history: HashMap::new(),
        }
    }

    /// Set the treasury balance used when the ledger is created.
    pub fn with_initial_balance(mut self, balance: u64) -> Self {
        self.initial_balance = balance;
        self
    }

    /// Balance of the treasury account, once the ledger exists.
    pub fn treasury_balance(&self) -> Option<u64> {
        let s = self.state.as_ref()?;
        s.ledger.account(&s.treasury).map(|a| a.balance())
    }

    fn init(&mut self, signer: &SignerHandle<'_>) -> Result<()> {
        if self.state.is_some() {
            return Ok(());
        }
        let mut ledger = Ledger::new(self.chain_id);
        let treasury = ledger
            .create_account(signer.keyset().clone(), self.initial_balance)
            .map_err(|e| AdapterError::Invalid(e.to_string()))?;
        let mut rng = signer.committee().seed_root().stream("ledger-payee", &[]);
        let payee_key = HybridSecretKey::from_seed(&MasterSeed::from_rng(&mut rng)?, signer.committee().suite());
        let payee_set = KeySet::new(0, 1, vec![payee_key.public_key().clone()])?;
        let payee = ledger.create_account(payee_set, 0).map_err(|e| AdapterError::Invalid(e.to_string()))?;
        self.state = Some(LedgerState { ledger, treasury, payee });
        Ok(())
    }
}

impl fmt::Debug for LedgerAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LedgerAdapter").field("chain_id", &self.chain_id).finish_non_exhaustive()
    }
}

/// Deterministic public filler of `len` bytes (same formula as `qstate-node`'s synthetic payloads).
pub fn synthetic_payload(len: usize, salt: u64) -> Vec<u8> {
    (0..len).map(|j| (salt as u8).wrapping_mul(31).wrapping_add(j as u8)).collect()
}

impl ChainAdapter for LedgerAdapter {
    fn chain(&self) -> &str {
        "qstate"
    }

    fn integration_level(&self) -> IntegrationLevel {
        IntegrationLevel::ApplicationLevel
    }

    fn item_types(&self) -> Vec<&'static str> {
        vec!["transfer", "data", "rotate"]
    }

    fn validate(&self, item: &WorkloadItem) -> core::result::Result<(), String> {
        item.forbid(&[
            ("typed_data", item.typed_data.is_some()),
            ("message", item.message.is_some()),
            ("prevouts", item.prevouts.is_some()),
            ("input", item.input.is_some()),
            ("sighash_type", item.sighash_type.is_some()),
            ("wait_s", item.wait_s.is_some()),
            ("asset", item.asset.is_some()),
            ("to", item.to.is_some()),
        ])?;
        if item.replay_of.is_some() {
            return Ok(());
        }
        match item.kind.as_str() {
            "transfer" => {
                item.require(&[("amount", item.amount.is_some())])?;
                item.forbid(&[("bytes", item.bytes.is_some()), ("hex", item.hex.is_some())])
            }
            "data" => {
                item.forbid(&[("amount", item.amount.is_some())])?;
                let len = match (item.bytes, item.hex_bytes()?) {
                    (Some(n), None) => usize::try_from(n).unwrap_or(usize::MAX),
                    (None, Some(b)) => b.len(),
                    _ => return Err("type `data` needs exactly one of `bytes` or `hex`".into()),
                };
                if len > MAX_DATA_LEN {
                    return Err(format!("data payload of {len} bytes exceeds {MAX_DATA_LEN}"));
                }
                Ok(())
            }
            "rotate" => item.forbid(&[
                ("amount", item.amount.is_some()),
                ("bytes", item.bytes.is_some()),
                ("hex", item.hex.is_some()),
            ]),
            other => Err(format!("unknown qstate type {other:?}")),
        }
    }

    fn evaluate(
        &mut self,
        item: &WorkloadItem,
        signer: &mut SignerHandle<'_>,
    ) -> Result<core::result::Result<Accepted, Rejected>> {
        self.init(signer)?;
        let st = self.state.as_mut().expect("initialized");
        if let Some(target) = &item.replay_of {
            let stx = self
                .history
                .get(target)
                .ok_or_else(|| AdapterError::Invalid(format!("replay target {target:?} was not kept")))?;
            let ledger = &mut st.ledger;
            let verdict = signer.verify(|_| ledger.apply(stx));
            return Ok(match verdict {
                Ok(r) => Ok(Accepted {
                    digest_hex: Some(to_hex(&r.txid)),
                    detail: Some("replayed transaction applied".into()),
                }),
                Err(e) => Err(Rejected(e.to_string())),
            });
        }
        let account = st.ledger.account(&st.treasury).expect("treasury exists");
        let (nonce, epoch) = (account.nonce(), account.epoch());
        let mut pending = None;
        let payload = match item.kind.as_str() {
            "transfer" => Payload::Transfer { to: st.payee, amount: item.amount.unwrap_or(0) },
            "data" => Payload::Data(match (item.bytes, item.hex_bytes().map_err(AdapterError::Invalid)?) {
                (_, Some(b)) => b,
                (Some(n), None) => synthetic_payload(n as usize, nonce),
                (None, None) => return Err(AdapterError::Invalid("data item without payload".into())),
            }),
            "rotate" => {
                let p = signer.prepare_rotation()?;
                let tr = p.transition().clone();
                pending = Some(p);
                Payload::RotateKeySet(tr)
            }
            other => return Err(AdapterError::Invalid(format!("unknown qstate type {other:?}"))),
        };
        let tx = Transaction {
            chain_id: self.chain_id,
            account: st.treasury,
            nonce,
            epoch,
            expiry_height: st.ledger.height() + 1_000,
            payload,
        };
        let auths = signer.authorize(&tx.sighash(), CHAIN_TX_CTX)?;
        let stx = SignedTransaction::new(tx, auths);
        let ledger = &mut st.ledger;
        let verdict = signer.verify(|_| ledger.apply(&stx));
        st.ledger.advance_height(1).map_err(|e| AdapterError::Invalid(e.to_string()))?;
        if signer.keep_for_replay() {
            self.history.insert(item.label(), stx);
        }
        Ok(match verdict {
            Ok(receipt) => {
                if let Some(p) = pending {
                    signer.commit_rotation(p)?;
                }
                let detail = match &receipt.effect {
                    Effect::Transferred { amount, .. } => format!("transferred {amount} at height {}", receipt.height),
                    Effect::KeySetRotated { .. } => {
                        format!("key set rotated to epoch {} (every member key evolved)", signer.keyset().epoch())
                    }
                    Effect::DataRecorded { len, .. } => format!("recorded {len} bytes at height {}", receipt.height),
                };
                Ok(Accepted { digest_hex: Some(to_hex(&receipt.txid)), detail: Some(detail) })
            }
            Err(e) => Err(Rejected(e.to_string())),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------------------------

/// Per-item timings in microseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Timings {
    /// Everything except signing and verification (digest building, classical signing, audit log,
    /// rotation key generation).
    pub prepare_us: f64,
    /// Producing the qstate authorizations (parallel over the signers).
    pub sign_us: f64,
    /// Checking them: gate or ledger (parallel over the signatures), or custody vault (sequential,
    /// including one signed audit-log entry per approval).
    pub verify_us: f64,
    /// Wall time of the item.
    pub total_us: f64,
}

/// Outcome of one item (public data only).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ItemOutcome {
    /// Line in the workload file.
    pub line: usize,
    /// Item label.
    pub id: String,
    /// Chain.
    pub chain: String,
    /// Item type.
    #[serde(rename = "type")]
    pub kind: String,
    /// Integration level of the adapter that evaluated it.
    pub integration_level: IntegrationLevel,
    /// What happened.
    pub outcome: Outcome,
    /// Rejection reason.
    pub reason: Option<String>,
    /// Expected outcome from the workload, if any.
    pub expected: Option<Outcome>,
    /// Whether the outcome matched the expectation.
    pub matches_expectation: Option<bool>,
    /// Chain-native digest / txid / request id of an accepted item, hex.
    pub digest: Option<String>,
    /// Expected digest from the workload, if any.
    pub expected_digest: Option<String>,
    /// Whether the digest matched `expect_digest` (`None` if either is missing).
    pub digest_matches: Option<bool>,
    /// Adapter detail.
    pub detail: Option<String>,
    /// Members that signed for this item.
    pub signers: Vec<u8>,
    /// Bytes of the qstate authorizations produced (index byte + encoded signature each).
    pub authorization_bytes: usize,
    /// Key set epoch after the item.
    pub keyset_epoch: u64,
    /// Timings.
    pub timings: Timings,
}

/// Nearest-rank percentiles over raw samples (microseconds).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Percentiles {
    /// Samples.
    pub count: usize,
    /// Mean.
    pub mean: f64,
    /// 50th percentile.
    pub p50: f64,
    /// 95th percentile.
    pub p95: f64,
    /// 99th percentile.
    pub p99: f64,
    /// Maximum.
    pub max: f64,
}

impl Percentiles {
    /// Nearest-rank percentiles of `samples` (all zero when empty).
    pub fn of(samples: &[f64]) -> Self {
        if samples.is_empty() {
            return Percentiles::default();
        }
        let mut v = samples.to_vec();
        v.sort_by(f64::total_cmp);
        let rank = |p: f64| v[((p / 100.0 * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1];
        Percentiles {
            count: v.len(),
            mean: v.iter().sum::<f64>() / v.len() as f64,
            p50: rank(50.0),
            p95: rank(95.0),
            p99: rank(99.0),
            max: v[v.len() - 1],
        }
    }
}

/// Per-chain counts and latency.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChainSummary {
    /// Integration level.
    pub integration_level: IntegrationLevel,
    /// Items.
    pub items: usize,
    /// Authorized.
    pub authorized: usize,
    /// Rejected.
    pub rejected: usize,
    /// Item wall time.
    pub total_us: Percentiles,
}

/// Summary derived from the item rows.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    /// Items evaluated.
    pub items: usize,
    /// Authorized.
    pub authorized: usize,
    /// Rejected.
    pub rejected: usize,
    /// Items whose outcome differs from `expect`.
    pub expectation_mismatches: usize,
    /// Items whose digest differs from `expect_digest`.
    pub digest_mismatches: usize,
    /// Per chain.
    pub per_chain: BTreeMap<String, ChainSummary>,
    /// Signing time over items that produced authorizations.
    pub sign_us: Percentiles,
    /// Verification time over items that produced authorizations.
    pub verify_us: Percentiles,
    /// Item wall time over all items.
    pub total_us: Percentiles,
}

impl Summary {
    /// Derive the summary from item rows.
    pub fn from_items(items: &[ItemOutcome]) -> Self {
        let signed: Vec<&ItemOutcome> = items.iter().filter(|i| !i.signers.is_empty()).collect();
        let mut per_chain: BTreeMap<String, (IntegrationLevel, Vec<&ItemOutcome>)> = BTreeMap::new();
        for i in items {
            per_chain.entry(i.chain.clone()).or_insert((i.integration_level, Vec::new())).1.push(i);
        }
        Summary {
            items: items.len(),
            authorized: items.iter().filter(|i| i.outcome == Outcome::Authorized).count(),
            rejected: items.iter().filter(|i| i.outcome == Outcome::Rejected).count(),
            expectation_mismatches: items.iter().filter(|i| i.matches_expectation == Some(false)).count(),
            digest_mismatches: items.iter().filter(|i| i.digest_matches == Some(false)).count(),
            per_chain: per_chain
                .into_iter()
                .map(|(k, (level, v))| {
                    let s = ChainSummary {
                        integration_level: level,
                        items: v.len(),
                        authorized: v.iter().filter(|i| i.outcome == Outcome::Authorized).count(),
                        rejected: v.iter().filter(|i| i.outcome == Outcome::Rejected).count(),
                        total_us: Percentiles::of(&v.iter().map(|i| i.timings.total_us).collect::<Vec<_>>()),
                    };
                    (k, s)
                })
                .collect(),
            sign_us: Percentiles::of(&signed.iter().map(|i| i.timings.sign_us).collect::<Vec<_>>()),
            verify_us: Percentiles::of(&signed.iter().map(|i| i.timings.verify_us).collect::<Vec<_>>()),
            total_us: Percentiles::of(&items.iter().map(|i| i.timings.total_us).collect::<Vec<_>>()),
        }
    }
}

/// Parameters as recorded in the result.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ParamsRecord {
    /// `n`.
    pub nodes: u8,
    /// `t`.
    pub threshold: u8,
    /// Suite id.
    pub suite: String,
    /// NIST category claimed for the suite by FIPS 204/205 (a hybrid reports its lower half).
    pub nist_category: u8,
    /// Seed (`None` = OS randomness).
    pub seed: Option<u64>,
    /// Configured rayon threads (0 = default).
    pub threads: usize,
    /// Threads actually used for signing.
    pub threads_effective: usize,
    /// Native ledger chain id.
    pub chain_id: u64,
    /// Treasury balance.
    pub initial_balance: u64,
    /// Custody policy fingerprint, hex (`example` policy if none was supplied).
    pub custody_policy: String,
}

/// Result of [`evaluate_workload`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkloadEvaluation {
    /// What these results are (see [`crate::LABEL`]).
    pub label: String,
    /// [`crate::DISCLAIMER`].
    pub disclaimer: String,
    /// Workload source.
    pub source: String,
    /// SHA-256 of the workload bytes.
    pub workload_sha256: String,
    /// Parameters.
    pub params: ParamsRecord,
    /// Fingerprint of the committee's initial key set, hex.
    pub initial_keyset: String,
    /// Key set epoch at the end.
    pub final_keyset_epoch: u64,
    /// Start time, Unix milliseconds (UTC).
    pub started_unix_ms: u64,
    /// Wall time of the whole run, milliseconds.
    pub wall_ms: f64,
    /// One row per item.
    pub items: Vec<ItemOutcome>,
    /// Derived summary.
    pub summary: Summary,
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() }
}

fn opt<T: fmt::Display>(v: &Option<T>) -> String {
    v.as_ref().map_or_else(String::new, |x| x.to_string())
}

impl WorkloadEvaluation {
    /// CSV header of [`WorkloadEvaluation::to_csv`].
    pub const CSV_HEADER: &'static str = "line,id,chain,type,integration_level,outcome,expected,matches_expectation,digest,digest_matches,signers,authorization_bytes,keyset_epoch,prepare_us,sign_us,verify_us,total_us,reason";

    /// One CSV row per item (raw data, RFC 4180 quoting).
    pub fn to_csv(&self) -> String {
        let mut out = String::from(Self::CSV_HEADER);
        out.push('\n');
        for i in &self.items {
            let signers: Vec<String> = i.signers.iter().map(u8::to_string).collect();
            let row = [
                i.line.to_string(),
                csv_field(&i.id),
                csv_field(&i.chain),
                csv_field(&i.kind),
                i.integration_level.to_string(),
                i.outcome.to_string(),
                opt(&i.expected),
                opt(&i.matches_expectation),
                opt(&i.digest),
                opt(&i.digest_matches),
                signers.join(" "),
                i.authorization_bytes.to_string(),
                i.keyset_epoch.to_string(),
                format!("{:.3}", i.timings.prepare_us),
                format!("{:.3}", i.timings.sign_us),
                format!("{:.3}", i.timings.verify_us),
                format!("{:.3}", i.timings.total_us),
                csv_field(i.reason.as_deref().unwrap_or("")),
            ];
            out.push_str(&row.join(","));
            out.push('\n');
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------------------------

/// Load, validate and evaluate a workload file with the built-in adapters.
pub fn evaluate_workload(path: impl AsRef<Path>, params: &EvalParams) -> Result<WorkloadEvaluation> {
    let workload = load_workload(path)?;
    let mut registry = Registry::builtin(params)?;
    evaluate_with(&workload, params, &mut registry)
}

/// Evaluate items built in code (source `<items>`) with the built-in adapters.
pub fn evaluate_items(items: &[WorkloadItem], params: &EvalParams) -> Result<WorkloadEvaluation> {
    let mut text = String::new();
    for i in items {
        text.push_str(&serde_json::to_string(i).map_err(|e| AdapterError::Invalid(e.to_string()))?);
        text.push('\n');
    }
    let mut items = items.to_vec();
    for (k, it) in items.iter_mut().enumerate() {
        if it.line == 0 {
            it.line = k + 1;
        }
    }
    let workload = Workload { source: "<items>".into(), sha256: sha256_hex(text.as_bytes()), items };
    let mut registry = Registry::builtin(params)?;
    evaluate_with(&workload, params, &mut registry)
}

/// Evaluate a parsed workload with the adapters in `registry` (built-in and custom).
pub fn evaluate_with(workload: &Workload, params: &EvalParams, registry: &mut Registry) -> Result<WorkloadEvaluation> {
    params.validate()?;
    workload.validate(registry)?;
    let n_items = params.max_items.map_or(workload.items.len(), |m| m.min(workload.items.len()));
    let items = &workload.items[..n_items];
    let replay_targets: HashSet<&str> = items.iter().filter_map(|i| i.replay_of.as_deref()).collect();

    let started_unix_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    let run_start = Instant::now();
    let mut committee = SigningCommittee::generate(params.nodes, params.threshold, params.suite, params.seed)?;
    let initial_keyset = to_hex(&committee.keyset().fingerprint());
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(params.threads)
        .build()
        .map_err(|e| AdapterError::Invalid(format!("thread pool: {e}")))?;
    let threads_effective = pool.current_num_threads();

    let mut rows = Vec::with_capacity(items.len());
    for (ordinal, item) in items.iter().enumerate() {
        let adapter = registry
            .get_mut(&item.chain)
            .ok_or_else(|| AdapterError::Invalid(format!("line {}: unknown chain {}", item.line, item.chain)))?;
        let level = adapter.integration_level();
        let keep = replay_targets.contains(item.label().as_str());
        let start = Instant::now();
        let mut handle = SignerHandle::new(&mut committee, Some(&pool), item, ordinal, keep);
        let verdict = adapter
            .evaluate(item, &mut handle)
            .map_err(|e| AdapterError::Invalid(format!("line {} ({}): {e}", item.line, item.label())))?;
        let total = start.elapsed();
        let (sign, verify, auth_bytes, mut signers) =
            (handle.sign_time, handle.verify_time, handle.auth_bytes, handle.signers);
        signers.sort_unstable();
        signers.dedup();
        let (outcome, reason, accepted) = match verdict {
            Ok(a) => (Outcome::Authorized, None, Some(a)),
            Err(r) => (Outcome::Rejected, Some(r.0), None),
        };
        let digest = accepted.as_ref().and_then(|a| a.digest_hex.clone());
        let expected_digest = item.expect_digest.as_ref().map(|d| d.trim_start_matches("0x").to_ascii_lowercase());
        let us = |d: Duration| d.as_secs_f64() * 1e6;
        rows.push(ItemOutcome {
            line: item.line,
            id: item.label(),
            chain: item.chain.clone(),
            kind: item.kind.clone(),
            integration_level: level,
            outcome,
            reason,
            expected: item.expect,
            matches_expectation: item.expect.map(|e| e == outcome),
            digest_matches: match (&digest, &expected_digest) {
                (Some(d), Some(e)) => Some(d == e),
                _ => None,
            },
            digest,
            expected_digest,
            detail: accepted.and_then(|a| a.detail),
            signers,
            authorization_bytes: auth_bytes,
            keyset_epoch: committee.keyset().epoch(),
            timings: Timings {
                prepare_us: (us(total) - us(sign) - us(verify)).max(0.0),
                sign_us: us(sign),
                verify_us: us(verify),
                total_us: us(total),
            },
        });
    }

    let policy_fp = params.custody_policy.as_ref().map_or_else(
        || format!("example:{}", to_hex(&CustodyPolicy::example(params.nodes, params.threshold).fingerprint())),
        |p| to_hex(&p.fingerprint()),
    );
    let summary = Summary::from_items(&rows);
    Ok(WorkloadEvaluation {
        label: LABEL.to_string(),
        disclaimer: DISCLAIMER.to_string(),
        source: workload.source.clone(),
        workload_sha256: workload.sha256.clone(),
        params: ParamsRecord {
            nodes: params.nodes,
            threshold: params.threshold,
            suite: params.suite.id(),
            nist_category: params.suite.nist_category(),
            seed: params.seed,
            threads: params.threads,
            threads_effective,
            chain_id: params.chain_id,
            initial_balance: params.initial_balance,
            custody_policy: policy_fp,
        },
        initial_keyset,
        final_keyset_epoch: committee.keyset().epoch(),
        started_unix_ms,
        wall_ms: run_start.elapsed().as_secs_f64() * 1e3,
        items: rows,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workload::parse_workload;
    use qstate::MlDsaLevel;

    fn fast() -> EvalParams {
        EvalParams {
            suite: SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa44),
            seed: Some(3),
            threads: 2,
            ..EvalParams::default()
        }
    }

    fn run(text: &str, params: &EvalParams) -> WorkloadEvaluation {
        let w = parse_workload(text, "test").unwrap();
        let mut reg = Registry::builtin(params).unwrap();
        evaluate_with(&w, params, &mut reg).unwrap()
    }

    #[test]
    fn percentiles_nearest_rank() {
        let s: Vec<f64> = (1..=100).map(f64::from).collect();
        let p = Percentiles::of(&s);
        assert_eq!((p.p50, p.p95, p.p99, p.max, p.count), (50.0, 95.0, 99.0, 100.0, 100));
        assert_eq!(Percentiles::of(&[7.0]).p99, 7.0);
        assert_eq!(Percentiles::of(&[]).count, 0);
    }

    #[test]
    fn ledger_items_replay_tamper_quorum_and_rotation() {
        let text = r#"
{"id":"t1","type":"transfer","amount":10,"expect":"authorized"}
{"id":"d1","type":"data","bytes":64,"expect":"authorized"}
{"id":"short","type":"transfer","amount":1,"signers":2,"expect":"rejected"}
{"id":"bad","type":"transfer","amount":1,"tamper":true,"expect":"rejected"}
{"id":"r1","type":"transfer","amount":1,"replay_of":"t1","expect":"rejected"}
{"id":"rich","type":"transfer","amount":2000000000000,"expect":"rejected"}
{"id":"rot","type":"rotate","expect":"authorized"}
{"id":"t2","type":"transfer","amount":5,"expect":"authorized"}
{"id":"r2","type":"transfer","amount":1,"replay_of":"d1","expect":"rejected"}
{"id":"w1","chain":"custody","type":"withdrawal","asset":"BTC","amount":100,"to":"cold-storage-1","expect":"authorized"}
"#;
        let r = run(text, &fast());
        for i in &r.items {
            assert_eq!(i.matches_expectation, Some(true), "{} -> {:?} {:?}", i.id, i.outcome, i.reason);
        }
        assert_eq!(r.final_keyset_epoch, 1);
        assert_eq!(r.items[6].keyset_epoch, 1);
        assert!(r.items[2].reason.as_deref().unwrap().contains("threshold"), "{:?}", r.items[2].reason);
        assert_eq!(r.items[2].signers.len(), 2);
        assert_eq!(r.summary.authorized, 5);
        assert_eq!(r.summary.expectation_mismatches, 0);
        let csv = r.to_csv();
        assert_eq!(csv.lines().count(), 11);
        assert!(csv.starts_with(WorkloadEvaluation::CSV_HEADER));
    }

    #[test]
    fn initial_balance_is_honoured() {
        let params = EvalParams { initial_balance: 100, ..fast() };
        let r = run(
            "{\"type\":\"transfer\",\"amount\":60,\"expect\":\"authorized\"}
{\"type\":\"transfer\",\"amount\":60,\"expect\":\"rejected\"}
",
            &params,
        );
        assert_eq!(r.summary.expectation_mismatches, 0, "{:?}", r.items.iter().map(|i| &i.reason).collect::<Vec<_>>());
        assert!(r.items[1].reason.as_deref().unwrap().contains("insufficient balance"));
        assert_eq!(r.params.initial_balance, 100);
    }

    #[test]
    fn default_signers_rotate_and_respect_count() {
        let mut c = SigningCommittee::generate(5, 3, SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa44), Some(1)).unwrap();
        let mut item = WorkloadItem::new("qstate", "transfer");
        assert_eq!(SignerHandle::new(&mut c, None, &item, 0, false).default_signers(), vec![0, 1, 2]);
        assert_eq!(SignerHandle::new(&mut c, None, &item, 4, false).default_signers(), vec![0, 1, 4]);
        item.signers = Some(9);
        assert_eq!(SignerHandle::new(&mut c, None, &item, 0, false).default_signers().len(), 5);
    }

    #[test]
    fn invalid_params_and_unknown_chain() {
        let mut p = fast();
        p.threshold = 6;
        assert!(p.validate().is_err());
        let w = parse_workload("{\"chain\":\"nope\",\"type\":\"x\"}", "t").unwrap();
        let mut reg = Registry::builtin(&fast()).unwrap();
        let e = evaluate_with(&w, &fast(), &mut reg).unwrap_err().to_string();
        assert!(e.contains("unknown chain `nope`"), "{e}");
    }

    #[test]
    fn params_round_trip_json() {
        let p: EvalParams = serde_json::from_str(r#"{"nodes":4,"threshold":2,"suite":"mldsa65","seed":9}"#).unwrap();
        assert_eq!(p.suite, SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa65));
        assert_eq!(p.chain_id, 7001);
        assert!(serde_json::from_str::<EvalParams>(r#"{"nodez":4}"#).is_err());
    }
}
