//! End-to-end protocol tests over the public API of an in-process lab (real localhost HTTP between
//! coordinator and nodes). Run with `--release`: the hybrid test signs with SLH-DSA.
//!
//! Adversary checks here are simulated operational attacks (classical simulation; no quantum
//! cryptanalysis performed).

mod common;

use common::{Api, ids, start_lab};
use serde_json::json;

const LABEL: &str = "simulated operational attack (classical simulation; no quantum cryptanalysis performed)";

fn assessment(v: &serde_json::Value) -> &serde_json::Value {
    &v["assessment"]
}

/// n = 5, t = 3, ML-DSA-44 only, manual refresh and rotation so every step is deterministic.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_of_three_protocol_and_security_boundaries() {
    let lab = start_lab(5, 3, "mldsa44", 0, 0).await;
    let api = Api::new(&lab);

    let net = api.get("/api/v1/network").await;
    assert_eq!(net["phase"]["phase"], "ready", "{net}");
    assert_eq!((net["nodes"].as_u64(), net["threshold"].as_u64()), (Some(5), Some(3)));
    assert_eq!(net["key_epoch"], 0);
    assert_eq!(net["custody_epoch"], 0);
    assert_eq!(ids(&net["alive"]), vec![1, 2, 3, 4, 5]);

    // Refresh happens: custody shares move to epoch 1.
    let r = api.post("/api/v1/epochs/refresh", json!({})).await;
    assert_eq!((r["custody_epoch_from"].as_u64(), r["custody_epoch_to"].as_u64()), (Some(0), Some(1)));
    assert_eq!(ids(&r["dealers"]), vec![1, 2, 3, 4, 5]);

    // A transaction is authorized t-of-n and applied; replaying it is rejected by the ledger.
    let tx = api.post("/api/v1/transactions", json!({"type": "transfer", "amount": 7})).await;
    assert_eq!(tx["outcome"], "authorized", "{tx}");
    assert_eq!(tx["signers"].as_array().unwrap().len(), 3);
    let replay = api.post("/api/v1/transactions", json!({"type": "replay", "seq": tx["seq"]})).await;
    assert_eq!(replay["outcome"], "rejected", "{replay}");
    assert!(replay["reason"].as_str().unwrap().contains("nonce"), "{replay}");
    let data = api.post("/api/v1/transactions", json!({"type": "data", "bytes": 300})).await;
    assert_eq!(data["outcome"], "authorized", "{data}");

    // Custody boundary within ONE custody epoch (shares only): t-1 holders reveal nothing, t do.
    let shares_only = json!({"capabilities": ["read-shares"]});
    for node in [1, 2] {
        let c = api.post(&format!("/api/v1/nodes/{node}/compromise"), shares_only.clone()).await;
        assert_eq!(c["label"], LABEL);
        assert_eq!(assessment(&c)["can_sign"], false, "{c}");
        assert!(assessment(&c)["seed_exposures"].as_array().unwrap().is_empty(), "{c}");
    }
    let c = api.post("/api/v1/nodes/4/compromise", shares_only.clone()).await;
    let a = assessment(&c);
    assert_eq!(a["evidence"], "lab-proof");
    let exposures = a["seed_exposures"].as_array().unwrap();
    assert_eq!(exposures.len(), 5, "{c}");
    assert!(exposures.iter().all(|e| e["proven"] == true && e["custody_epoch"] == 1), "{c}");
    assert_eq!(a["can_sign"], true, "{c}");
    assert_eq!(a["proof"]["ledger_validate_accepted"], true, "{c}");

    // Mobile adversary across refreshes (shares only): one holder per custody epoch. Same-epoch
    // reconstruction is impossible and mixing shares of different epochs gives no real key.
    api.post("/api/v1/adversary/reset", json!({})).await;
    for (i, node) in [1, 2, 4].into_iter().enumerate() {
        if i > 0 {
            api.post("/api/v1/epochs/refresh", json!({})).await;
        }
        api.post(&format!("/api/v1/nodes/{node}/compromise"), shares_only.clone()).await;
    }
    let adv = api.get("/api/v1/adversary").await;
    let a = &adv["assessment"];
    assert!(a["seed_exposures"].as_array().unwrap().is_empty(), "{adv}");
    let cross = a["cross_epoch_attempts"].as_array().unwrap();
    assert_eq!(cross.len(), 5, "{adv}");
    assert!(cross.iter().all(|x| x["matched_real_key"] == false), "{adv}");
    assert_eq!(a["can_sign"], false);

    // Signing boundary (seeds only): t-1 current keys cannot sign; the t-th, read after a custody
    // refresh but in the same key epoch, can (custody refresh does not change signing keys).
    api.post("/api/v1/adversary/reset", json!({})).await;
    let seed_only = json!({"capabilities": ["read-seed"]});
    for node in [1, 2] {
        let c = api.post(&format!("/api/v1/nodes/{node}/compromise"), seed_only.clone()).await;
        assert_eq!(assessment(&c)["can_sign"], false, "{c}");
    }
    api.post("/api/v1/epochs/refresh", json!({})).await;
    let c = api.post("/api/v1/nodes/3/compromise", seed_only.clone()).await;
    let a = assessment(&c);
    assert_eq!(a["can_sign"], true, "{c}");
    assert_eq!(ids(&a["keys_held_current"]), vec![1, 2, 3]);
    assert_eq!(a["proof"]["ledger_validate_accepted"], true, "{c}");
    let adv = api.get("/api/v1/adversary").await;
    let windows = adv["windows"].as_array().unwrap();
    assert_eq!(windows.len(), 1, "{adv}");
    assert!(windows[0]["closed_ts_ms"].is_null());

    // Rotation (endorsed by t current keys on the ledger) closes the window.
    let rot = api.post("/api/v1/epochs/rotate", json!({})).await;
    assert_eq!((rot["key_epoch_from"].as_u64(), rot["key_epoch_to"].as_u64()), (Some(0), Some(1)), "{rot}");
    let adv = api.get("/api/v1/adversary").await;
    assert!(adv["windows"][0]["closed_ts_ms"].as_u64().is_some(), "{adv}");
    assert_eq!(adv["windows"][0]["refreshes_during"], 0);
    assert_eq!(adv["assessment"]["can_sign"], false, "{adv}");
    assert_eq!(adv["assessment"]["key_epoch"], 1);
    let net = api.get("/api/v1/network").await;
    assert_eq!(net["key_epoch"], 1);
    let ledger = api.get("/api/v1/ledger").await;
    let treasury = ledger["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["role"].as_str().unwrap().starts_with("treasury"))
        .unwrap();
    assert_eq!(treasury["key_epoch"], 1, "{ledger}");

    // The stale signed transaction is now rejected for its key-set epoch as well as its nonce.
    let stale = api.post("/api/v1/transactions", json!({"type": "replay", "seq": tx["seq"]})).await;
    assert_eq!(stale["outcome"], "rejected");

    // Crash and recover.
    let crash = api.post("/api/v1/nodes/2/crash", json!({})).await;
    assert_eq!(ids(&crash["alive"]), vec![1, 3, 4, 5]);
    assert_eq!(crash["can_sign"], true);
    let tx2 = api.post("/api/v1/transactions", json!({"amount": 2})).await;
    assert_eq!(tx2["outcome"], "authorized", "{tx2}");
    assert!(!ids(&tx2["signers"]).contains(&2));
    let (code, _) = api.post_status("/api/v1/epochs/rotate", json!({})).await;
    assert_eq!(code, 409, "rotation must wait for every node");
    api.post("/api/v1/epochs/refresh", json!({})).await; // the four survivors keep refreshing
    let rec = api.post("/api/v1/nodes/2/recover", json!({})).await;
    assert_eq!(rec["key_epoch"], 1, "{rec}");
    assert_eq!(rec["shares_used"], 4);
    assert_eq!(rec["commitments_checked"], 4);
    assert_eq!(rec["custody_redealt"], true);
    let nodes = api.get("/api/v1/nodes").await;
    assert!(nodes.as_array().unwrap().iter().all(|n| n["status"] == "alive" && n["has_custody"] == true), "{nodes}");
    let tx3 = api.post("/api/v1/transactions", json!({"amount": 3})).await;
    assert_eq!(tx3["outcome"], "authorized");

    // Liveness boundary: n - t + 1 = 3 crashes leave 2 < t alive. Nothing can be signed, refresh is
    // skipped, and a crashed node's seed can no longer be rebuilt.
    for node in [1, 3, 4] {
        api.post(&format!("/api/v1/nodes/{node}/crash"), json!({})).await;
    }
    let net = api.get("/api/v1/network").await;
    assert_eq!(net["can_sign"], false);
    assert_eq!(net["can_refresh"], false);
    let dead = api.post("/api/v1/transactions", json!({"amount": 1})).await;
    assert_eq!(dead["outcome"], "failed", "{dead}");
    let (code, v) = api.post_status("/api/v1/epochs/refresh", json!({})).await;
    assert_eq!(code, 409, "{v}");
    let (code, v) = api.post_status("/api/v1/nodes/1/recover", json!({})).await;
    assert_eq!(code, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("liveness lost"), "{v}");

    // Metrics come from recorded samples.
    let m = api.get("/api/v1/metrics").await;
    let tx_lat = &m["latency_ms"]["tx_latency"];
    assert!(tx_lat["count"].as_u64().unwrap() >= 4, "{m}");
    for k in ["p50_ms", "p95_ms", "p99_ms"] {
        assert!(tx_lat[k].as_f64().unwrap() > 0.0, "{k}: {m}");
    }
    assert!(tx_lat["p50_ms"].as_f64() <= tx_lat["p99_ms"].as_f64());
    assert!(m["bytes"]["per_transaction"].as_f64().unwrap() > 0.0);
    assert!(m["bytes"]["per_refresh"].as_f64().unwrap() > 0.0);
    assert!(
        m["bytes"]["by_kind"]["refresh-contrib"]["messages"].as_u64().unwrap() > 0,
        "node-to-node traffic is counted"
    );
    assert!(m["process"]["coordinator"]["rss_bytes"].as_u64().unwrap() > 0);
    assert_eq!(m["counters"]["rotations"], 1);
    let samples = api.get("/api/v1/metrics/samples").await;
    assert_eq!(samples["series"]["tx_latency"].as_array().unwrap().len() as u64, tx_lat["count"].as_u64().unwrap());

    lab.shutdown().await;
}

/// n = 3, t = 2, ML-DSA-65 only, timed refresh with automatic rotation; then live reconfiguration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_of_two_timed_refresh_rotation_and_recovery() {
    let lab = start_lab(3, 2, "mldsa65", 100, 3).await;
    let api = Api::new(&lab);

    // Refreshes run on the timer and every third one triggers a rotation.
    let net = api
        .wait_for("/api/v1/network", 60, "3 refreshes and a rotation", |v| {
            v["refreshes_total"].as_u64() >= Some(3) && v["rotations"].as_u64() >= Some(1)
        })
        .await;
    assert!(net["key_epoch"].as_u64().unwrap() >= 1, "{net}");
    let ep = api.get("/api/v1/epochs").await;
    let kinds: Vec<&str> = ep["history"].as_array().unwrap().iter().map(|h| h["kind"].as_str().unwrap()).collect();
    assert!(kinds.contains(&"refresh") && kinds.contains(&"rotation"), "{ep}");

    // Stop automatic rotation live (no reset); refreshes continue.
    let cfg = api.put("/api/v1/config", json!({"network": {"rotation_every_refreshes": 0}})).await;
    assert_eq!(cfg["network"]["rotation_every_refreshes"], 0);
    let (code, _) = api.call("PUT", "/api/v1/config", Some(json!({"network": {"threshold": 3}}))).await;
    assert_eq!(code, 409, "structural changes need a reset");

    let tx = api.post("/api/v1/transactions", json!({"amount": 1})).await;
    assert_eq!(tx["outcome"], "authorized", "{tx}");

    // Crash + recover while refreshes keep running.
    api.post("/api/v1/nodes/3/crash", json!({})).await;
    let tx = api.post("/api/v1/transactions", json!({"amount": 1})).await;
    assert_eq!(tx["outcome"], "authorized", "{tx}");
    assert_eq!(ids(&tx["signers"]).len(), 2);
    let rec = api.post("/api/v1/nodes/3/recover", json!({})).await;
    assert_eq!(rec["shares_used"], 2, "{rec}");

    // One compromised node (< t) cannot sign; a second one in the same key epoch can.
    api.post("/api/v1/adversary/reset", json!({})).await;
    let c = api.post("/api/v1/nodes/1/compromise", json!({})).await;
    assert_eq!(assessment(&c)["can_sign"], false, "{c}");
    let c = api.post("/api/v1/nodes/2/compromise", json!({})).await;
    assert_eq!(assessment(&c)["can_sign"], true, "{c}");
    assert_eq!(assessment(&c)["proof"]["ledger_validate_accepted"], true, "{c}");

    // Reset to a different shape at runtime.
    let net = api.post("/api/v1/network/reset", json!({"nodes": 4, "threshold": 2, "refresh_interval_ms": 0})).await;
    assert_eq!((net["nodes"].as_u64(), net["threshold"].as_u64()), (Some(4), Some(2)));
    assert_eq!(net["phase"]["phase"], "ready");
    let tx = api.post("/api/v1/transactions", json!({"amount": 1})).await;
    assert_eq!(tx["outcome"], "authorized", "{tx}");
    let adv = api.get("/api/v1/adversary").await;
    assert_eq!(adv["compromises"], 0, "a reset starts a fresh adversary");

    lab.shutdown().await;
}

/// The default hybrid suite (ML-DSA-87 + SLH-DSA-SHAKE-256f), n = 3, t = 2. Release builds only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(debug_assertions, ignore = "SLH-DSA signing is very slow in debug builds; run with --release")]
async fn hybrid_default_suite_end_to_end() {
    let lab = start_lab(3, 2, "mldsa87+slh-shake-256f", 0, 0).await;
    let api = Api::new(&lab);
    let net = api.get("/api/v1/network").await;
    assert_eq!(net["suite"], "mldsa87+slh-shake-256f");
    assert_eq!(net["nist_category"], 5);
    api.post("/api/v1/epochs/refresh", json!({})).await;
    let tx = api.post("/api/v1/transactions", json!({"amount": 9})).await;
    assert_eq!(tx["outcome"], "authorized", "{tx}");
    let rot = api.post("/api/v1/epochs/rotate", json!({})).await;
    assert_eq!(rot["key_epoch_to"], 1, "{rot}");
    let tx = api.post("/api/v1/transactions", json!({"type": "data", "bytes": 64})).await;
    assert_eq!(tx["outcome"], "authorized", "{tx}");
    api.post("/api/v1/nodes/1/crash", json!({})).await;
    let rec = api.post("/api/v1/nodes/1/recover", json!({})).await;
    assert_eq!(rec["key_epoch"], 1, "{rec}");
    let c = api.post("/api/v1/nodes/1/compromise", json!({})).await;
    assert_eq!(assessment(&c)["can_sign"], false);
    let c = api.post("/api/v1/nodes/3/compromise", json!({})).await;
    assert_eq!(assessment(&c)["can_sign"], true, "{c}");
    assert_eq!(assessment(&c)["proof"]["ledger_validate_accepted"], true, "{c}");
    let m = api.get("/api/v1/metrics").await;
    assert!(m["latency_ms"]["node_sign"]["count"].as_u64().unwrap() >= 6, "{m}");
    lab.shutdown().await;
}
