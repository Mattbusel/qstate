//! Runtime configuration of a lab network.
//!
//! Every field has a documented default and can be changed: structural fields (node count,
//! threshold, suite, chain id, resources) by a network reset, everything else live through
//! `PUT /api/v1/config`. No security or performance setting is fixed in code.

use qstate::SignatureSuite;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Largest committee the lab accepts. Shamir indices are bytes (1..=255); the lab caps lower so a
/// single machine stays responsive. A sanity bound, not a security parameter.
pub const MAX_NODES: u8 = 128;

/// Everything a running network can be configured with.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct LabConfig {
    /// Committee shape, suite and protocol cadence.
    pub network: NetworkConfig,
    /// Latency, jitter and loss injected by the internal HTTP client.
    pub latency: LatencyConfig,
    /// The simulated adversary's automatic compromise schedule and capabilities.
    pub adversary: AdversaryConfig,
    /// Resource settings (recorded with results; enforced only where the platform allows).
    pub resources: ResourceConfig,
}

/// Committee shape, suite and protocol cadence.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// Number of nodes `n` (default 5). Structural: changing it needs a reset.
    pub nodes: u8,
    /// Authorization and custody threshold `t` (default 3). Structural.
    pub threshold: u8,
    /// Signature suite of every node key (default `mldsa87+slh-shake-256f`). Structural.
    pub suite: SignatureSuite,
    /// Custody refresh period in milliseconds (default 1000; 0 = manual refresh only).
    pub refresh_interval_ms: u64,
    /// Key-set rotation every this many refreshes (default 10; 0 = never automatically).
    pub rotation_every_refreshes: u64,
    /// Chain id of the synthetic ledger (default 9001). Structural.
    pub chain_id: u64,
    /// Which nodes are asked to sign a transaction (default `all` alive nodes).
    pub sign_fanout: SignFanout,
    /// Synthetic opening balance of the network's treasury account (default 10^12). Structural.
    pub initial_balance: u64,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        NetworkConfig {
            nodes: 5,
            threshold: 3,
            suite: SignatureSuite::DEFAULT,
            refresh_interval_ms: 1000,
            rotation_every_refreshes: 10,
            chain_id: 9001,
            sign_fanout: SignFanout::All,
            initial_balance: 1_000_000_000_000,
        }
    }
}

/// Signing request fan-out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignFanout {
    /// Ask every alive node; keep the first `t` valid authorizations by arrival.
    All,
    /// Ask exactly `t` alive nodes (round-robin start); fails if any of them refuses.
    Threshold,
}

/// Network simulation applied by the internal HTTP client to every message leg.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LatencyConfig {
    /// Mean one-way delay per message leg in milliseconds (default 0).
    pub mean_ms: f64,
    /// Uniform jitter: each delay is `mean +- jitter`, clamped at 0 (default 0).
    pub jitter_ms: f64,
    /// Probability that a request leg is dropped and has to be retried (default 0, max 0.9).
    pub loss: f64,
    /// Attempts per message before the send fails (default 8).
    pub max_attempts: u32,
    /// Simulated timeout before a dropped message is retried, in milliseconds (default 50).
    pub retry_timeout_ms: u64,
}

impl Default for LatencyConfig {
    fn default() -> Self {
        LatencyConfig { mean_ms: 0.0, jitter_ms: 0.0, loss: 0.0, max_attempts: 8, retry_timeout_ms: 50 }
    }
}

/// Automatic compromise schedule of the simulated adversary (live commands work regardless).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdversaryConfig {
    /// Compromise `nodes_per_compromise` nodes after every this many refreshes (default 0 = off).
    pub auto_every_refreshes: u64,
    /// Nodes compromised per automatic step (default 1).
    pub nodes_per_compromise: u8,
    /// How automatic targets are chosen (default `random`).
    pub strategy: AdversaryStrategy,
    /// Targets for the `fixed` strategy (node ids).
    pub fixed_nodes: Vec<u8>,
    /// What a compromise reads (default `read-shares` + `read-seed`).
    pub capabilities: Vec<Capability>,
    /// Seed of the target-selection RNG (default 1), so runs repeat.
    pub seed: u64,
    /// In lab mode, prove a signing capability by forging a transaction with the stolen keys and
    /// running it through `Ledger::validate` (never applied). Default true.
    pub prove_with_signatures: bool,
}

impl Default for AdversaryConfig {
    fn default() -> Self {
        AdversaryConfig {
            auto_every_refreshes: 0,
            nodes_per_compromise: 1,
            strategy: AdversaryStrategy::Random,
            fixed_nodes: Vec::new(),
            capabilities: vec![Capability::ReadShares, Capability::ReadSeed],
            seed: 1,
            prove_with_signatures: true,
        }
    }
}

/// Target selection for automatic compromises.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdversaryStrategy {
    /// Distinct alive nodes uniformly at random.
    Random,
    /// The next `k` node ids after the previous step's targets (wrapping).
    SlidingWindow,
    /// Always `fixed_nodes`.
    Fixed,
}

/// What a simulated compromise reads from a node's memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Capability {
    /// The node's current custody shares of every owner's seed.
    ReadShares,
    /// The node's own master seed (and so its current signing key).
    ReadSeed,
    /// A structural inventory of what the node's memory holds (which epochs are present).
    MemorySnapshot,
}

/// Resource settings. Recorded with every result; `worker_threads` is applied when the process
/// starts, `memory_limit_mb` only by Docker.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ResourceConfig {
    /// CPU allocation of this process: tokio workers, blocking pool and rayon pool sizes, applied
    /// at process start (0 = one per logical core).
    pub worker_threads: usize,
    /// Memory limit in MiB (0 = none). Enforced in Docker (`mem_limit`); recorded elsewhere.
    pub memory_limit_mb: u64,
}

impl LabConfig {
    /// Check every bound; the message names the offending field.
    pub fn validate(&self) -> Result<(), String> {
        let n = &self.network;
        if n.nodes == 0 || n.nodes > MAX_NODES {
            return Err(format!("network.nodes must be 1..={MAX_NODES}, got {}", n.nodes));
        }
        if n.threshold == 0 || n.threshold > n.nodes {
            return Err(format!("network.threshold must be 1..=nodes ({}), got {}", n.nodes, n.threshold));
        }
        let l = &self.latency;
        if !(l.mean_ms.is_finite() && (0.0..=60_000.0).contains(&l.mean_ms)) {
            return Err("latency.mean_ms must be 0..=60000".into());
        }
        if !(l.jitter_ms.is_finite() && (0.0..=60_000.0).contains(&l.jitter_ms)) {
            return Err("latency.jitter_ms must be 0..=60000".into());
        }
        if !(l.loss.is_finite() && (0.0..=0.9).contains(&l.loss)) {
            return Err("latency.loss must be 0.0..=0.9".into());
        }
        if l.max_attempts == 0 || l.max_attempts > 100 {
            return Err("latency.max_attempts must be 1..=100".into());
        }
        if l.retry_timeout_ms > 60_000 {
            return Err("latency.retry_timeout_ms must be <= 60000".into());
        }
        let a = &self.adversary;
        if a.nodes_per_compromise == 0 || a.nodes_per_compromise > n.nodes {
            return Err(format!("adversary.nodes_per_compromise must be 1..=nodes ({})", n.nodes));
        }
        if a.strategy == AdversaryStrategy::Fixed {
            if a.fixed_nodes.is_empty() {
                return Err("adversary.strategy = fixed needs adversary.fixed_nodes".into());
            }
            if let Some(bad) = a.fixed_nodes.iter().find(|&&id| id == 0 || id > n.nodes) {
                return Err(format!("adversary.fixed_nodes: node {bad} does not exist (1..={})", n.nodes));
            }
        }
        if a.capabilities.is_empty() {
            return Err("adversary.capabilities must not be empty".into());
        }
        Ok(())
    }

    /// Fields that only a network reset may change, with their values.
    fn structural(&self) -> (u8, u8, SignatureSuite, u64, u64, &ResourceConfig) {
        let n = &self.network;
        (n.nodes, n.threshold, n.suite, n.chain_id, n.initial_balance, &self.resources)
    }

    /// True if `other` differs from `self` in a field that needs a reset.
    pub fn structural_change(&self, other: &LabConfig) -> bool {
        self.structural() != other.structural()
    }

    /// Apply a JSON merge patch (RFC 7396) and validate the result.
    pub fn patched(&self, patch: Value) -> Result<LabConfig, String> {
        let mut doc = serde_json::to_value(self).map_err(|e| e.to_string())?;
        merge_patch(&mut doc, patch);
        let cfg: LabConfig = serde_json::from_value(doc).map_err(|e| format!("invalid config: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }
}

/// RFC 7396 JSON merge patch: objects merge recursively, `null` deletes (here: restores the
/// default, because every field has one), anything else replaces.
pub fn merge_patch(target: &mut Value, patch: Value) {
    match patch {
        Value::Object(map) => {
            if !target.is_object() {
                *target = Value::Object(Default::default());
            }
            let obj = target.as_object_mut().expect("object");
            for (k, v) in map {
                if v.is_null() {
                    obj.remove(&k);
                } else {
                    merge_patch(obj.entry(k).or_insert(Value::Null), v);
                }
            }
        }
        other => *target = other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_validate_and_round_trip() {
        let c = LabConfig::default();
        c.validate().unwrap();
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(v["network"]["suite"], "mldsa87+slh-shake-256f");
        assert_eq!(serde_json::from_value::<LabConfig>(v).unwrap(), c);
    }

    #[test]
    fn patch_merges_and_detects_structural_changes() {
        let c = LabConfig::default();
        let p = c.patched(json!({"latency": {"mean_ms": 5.0}, "network": {"refresh_interval_ms": 250}})).unwrap();
        assert_eq!(p.latency.mean_ms, 5.0);
        assert_eq!(p.latency.max_attempts, 8);
        assert_eq!(p.network.refresh_interval_ms, 250);
        assert!(!c.structural_change(&p));
        let s = c.patched(json!({"network": {"suite": "mldsa65"}})).unwrap();
        assert!(c.structural_change(&s));
        // null restores the default
        let back = p.patched(json!({"latency": {"mean_ms": null}})).unwrap();
        assert_eq!(back.latency.mean_ms, 0.0);
    }

    #[test]
    fn bounds_are_enforced() {
        let c = LabConfig::default();
        assert!(c.patched(json!({"network": {"threshold": 6}})).is_err());
        assert!(c.patched(json!({"network": {"nodes": 0}})).is_err());
        assert!(c.patched(json!({"latency": {"loss": 0.95}})).is_err());
        assert!(c.patched(json!({"network": {"suite": "rsa2048"}})).is_err());
        assert!(c.patched(json!({"bogus": 1})).is_err());
        assert!(c.patched(json!({"adversary": {"strategy": "fixed"}})).is_err());
        assert!(c.patched(json!({"adversary": {"strategy": "fixed", "fixed_nodes": [9]}})).is_err());
    }
}
