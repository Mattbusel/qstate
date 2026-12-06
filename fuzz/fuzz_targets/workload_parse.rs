//! Synthetic-workload JSON Lines, on arbitrary text: the qstate-adapters loader (`parse_workload`,
//! then per-chain validation through every built-in adapter: qstate ledger, Bitcoin, Ethereum,
//! Solana, custody) and the qstate-node upload line format (`WorkItem`).
//!
//! Nothing panics; a parsed workload's digest is the SHA-256 of the input; a node work item that
//! deserializes serializes back to an equal item.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qstate_adapters::workload::sha256_hex;
use qstate_adapters::{EvalParams, Registry, parse_workload};
use qstate_node::workload::WorkItem;

thread_local! {
    /// Built once: the built-in adapters derive their synthetic keys at construction.
    static REGISTRY: Registry = Registry::builtin(&EvalParams::default()).expect("built-in registry");
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };

    if let Ok(workload) = parse_workload(text, "fuzz") {
        assert_eq!(workload.sha256, sha256_hex(text.as_bytes()));
        assert!(!workload.is_empty(), "an accepted workload has items");
        REGISTRY.with(|r| {
            let _ = workload.validate(r);
        });
    }

    // The node's upload/eval parser (lab format plus the qstate-ledger subset of the adapters'
    // schema): never panics, and every accepted item round-trips.
    if let Ok(items) = qstate_node::workload::parse_items(text) {
        for item in items {
            let json = serde_json::to_string(&item).expect("serializes");
            let back: WorkItem = serde_json::from_str(&json).expect("own output deserializes");
            assert_eq!(back, item);
        }
    }

    for line in text.lines().take(64) {
        if let Ok(item) = serde_json::from_str::<WorkItem>(line.trim()) {
            let json = serde_json::to_string(&item).expect("serializes");
            let back: WorkItem = serde_json::from_str(&json).expect("own output deserializes");
            assert_eq!(back, item);
        }
    }
});
