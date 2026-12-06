//! Regression tests for the Dec 6 review findings on the lab network: custody stays consistent when
//! a deal or a refresh commit is lost, stale shares are erased, a node that lost its memory outside
//! the crash API is detected and recovered, refresh cannot wedge on orphaned rounds, and the public
//! API refuses cross-site and rebinding requests.

mod common;

use common::{Api, ids, start_lab};
use qstate_node::net::Kind;
use serde_json::{Value, json};

fn custody_map(ep: &Value) -> Vec<(u64, u64)> {
    ep["custody_to_key_epoch"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["custody_epoch"].as_u64().unwrap(), e["key_epoch"].as_u64().unwrap()))
        .collect()
}

/// A rotation commits, then its custody re-deal fails: the bookkeeping still runs, the shares of
/// the erased seeds are dropped (not kept as if they could recover anyone), the re-deal is retried
/// after the next refresh, refresh carries each sharing's own key epoch, and recovery works again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotation_whose_redeal_fails_keeps_custody_honest() {
    let lab = start_lab(3, 2, "mldsa44", 0, 0).await;
    let api = Api::new(&lab);
    api.post("/api/v1/epochs/refresh", json!({})).await;

    lab.coordinator.inject_loss(Kind::CustodyDeal, 1);
    let rot = api.post("/api/v1/epochs/rotate", json!({})).await;
    assert_eq!(rot["key_epoch_to"], 1, "{rot}");
    assert!(rot["custody"].as_str().unwrap().starts_with("re-deal pending"), "{rot}");
    let net = api.get("/api/v1/network").await;
    assert_eq!(net["key_epoch"], 1);
    assert_eq!(net["rotations"], 1, "the rotation is counted even though the re-deal failed: {net}");
    assert_eq!(net["redeal_pending"], true, "{net}");
    assert_eq!(net["can_refresh"], false, "no node holds shares of a current seed: {net}");
    for n in api.get("/api/v1/nodes").await.as_array().unwrap() {
        assert_eq!(n["has_custody"], false, "{n}");
    }
    // Nodes really erased the stale sharing.
    let c = api.post("/api/v1/nodes/1/compromise", json!({"capabilities": ["read-shares", "memory-snapshot"]})).await;
    assert!(ids(&c["capture"]["share_owners"]).is_empty(), "{c}");
    assert!(ids(&c["capture"]["memory"]["custody_epochs_present"]).is_empty(), "{c}");
    let history = api.get("/api/v1/epochs").await;
    assert!(history["history"].as_array().unwrap().iter().any(|h| h["kind"] == "rotation"), "{history}");
    // A crash now cannot be recovered (and says why) instead of rebuilding an erased seed.
    api.post("/api/v1/adversary/reset", json!({})).await;

    // The next refresh attempt has no dealers, but the pending re-deal runs after it.
    let (code, _) = api.post_status("/api/v1/epochs/refresh", json!({})).await;
    assert_eq!(code, 409);
    let net = api.get("/api/v1/network").await;
    assert_eq!(net["redeal_pending"], false, "re-deal retried after the refresh attempt: {net}");
    assert_eq!(net["can_refresh"], true, "{net}");
    let ep = api.post("/api/v1/epochs/refresh", json!({})).await;
    assert!(ep["stale_nodes"].as_array().unwrap().is_empty());
    let map = custody_map(&api.get("/api/v1/epochs?limit=1000").await);
    let (last_c, last_k) = *map.last().unwrap();
    assert_eq!(last_k, 1, "custody epoch {last_c} shares the key-epoch-1 seeds: {map:?}");
    assert!(map.iter().all(|&(_, k)| k <= 1));

    api.post("/api/v1/nodes/1/crash", json!({})).await;
    let rec = api.post("/api/v1/nodes/1/recover", json!({})).await;
    assert_eq!(rec["key_epoch"], 1, "{rec}");
    assert_eq!(rec["custody_redealt"], true, "{rec}");
    lab.shutdown().await;
}

/// The custody epoch recorded for a refresh is the sharing's own key epoch even before the re-deal
/// (no refresh can run then, but a partial finalize leaves holders of the new sharing).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partial_finalize_keeps_the_new_sharing_on_the_nodes_that_finalized() {
    let lab = start_lab(4, 2, "mldsa44", 0, 0).await;
    let api = Api::new(&lab);
    lab.coordinator.inject_loss(Kind::CustodyFinalize, 1);
    let rot = api.post("/api/v1/epochs/rotate", json!({})).await;
    assert!(rot["custody"].as_str().unwrap().starts_with("re-deal pending"), "{rot}");
    let nodes = api.get("/api/v1/nodes").await;
    let holders: Vec<&Value> = nodes.as_array().unwrap().iter().filter(|n| n["has_custody"] == true).collect();
    assert_eq!(holders.len(), 3, "{nodes}");
    let ep = api.get("/api/v1/epochs").await;
    let (c, k) = *custody_map(&ep).last().unwrap();
    assert_eq!((c, k), (ep["custody_epoch"].as_u64().unwrap(), 1), "{ep}");
    let net = api.get("/api/v1/network").await;
    assert!(ids(&net["stale_custody_nodes"]).is_empty(), "the node that missed finalize erased: {net}");
    // The three holders of the new sharing can recover a crashed member right away.
    let lost = nodes.as_array().unwrap().iter().find(|n| n["has_custody"] == false).unwrap()["id"].as_u64().unwrap();
    let other = (1..=4).find(|i| *i != lost).unwrap();
    api.post(&format!("/api/v1/nodes/{other}/crash"), json!({})).await;
    let rec = api.post(&format!("/api/v1/nodes/{other}/recover"), json!({})).await;
    assert_eq!(rec["key_epoch"], 1, "{rec}");
    lab.shutdown().await;
}

/// A node whose refresh commit is lost keeps nothing from the old epoch: it is told to erase, and a
/// memory read of it later finds no custody shares to combine with older captures.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_that_missed_a_refresh_commit_erases_its_old_shares() {
    let lab = start_lab(4, 2, "mldsa44", 0, 0).await;
    let api = Api::new(&lab);
    lab.coordinator.inject_loss(Kind::RefreshCommit, 1);
    let r = api.post("/api/v1/epochs/refresh", json!({})).await;
    let stale = ids(&r["stale_nodes"]);
    assert_eq!(stale.len(), 1, "{r}");
    let net = api.get("/api/v1/network").await;
    assert!(ids(&net["stale_custody_nodes"]).is_empty(), "erasure confirmed: {net}");
    let c = api
        .post(
            &format!("/api/v1/nodes/{}/compromise", stale[0]),
            json!({"capabilities": ["read-shares", "memory-snapshot"]}),
        )
        .await;
    // The pending re-deal ran right after the refresh (every node alive), so the node holds the
    // new sharing only: nothing of the epoch it missed the commit of.
    let old = r["custody_epoch_from"].as_u64().unwrap();
    let current = api.get("/api/v1/network").await["custody_epoch"].as_u64().unwrap();
    assert!(current > old + 1, "re-dealt at a fresh custody epoch");
    let mem = &c["capture"]["memory"];
    assert_eq!(ids(&mem["custody_epochs_present"]), vec![current], "{c}");
    assert_eq!(c["capture"]["custody_epoch"], current, "{c}");
    assert_eq!(mem["open_refresh_rounds"], 0, "{c}");
    let nodes = api.get("/api/v1/nodes").await;
    assert!(nodes.as_array().unwrap().iter().all(|n| n["has_custody"] == true), "{nodes}");
    lab.shutdown().await;
}

/// Refresh rounds that keep failing (lost aborts, stragglers) can no longer fill the nodes' round
/// buffers: after the network heals, refresh works again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_rounds_do_not_wedge_refresh() {
    let lab = start_lab(3, 2, "mldsa44", 0, 0).await;
    let api = Api::new(&lab);
    for _ in 0..20 {
        // Validation is lost on one node and so is that node's abort: its round stays buffered.
        lab.coordinator.inject_loss(Kind::RefreshValidate, 1);
        lab.coordinator.inject_loss(Kind::RefreshAbort, 1);
        let (code, v) = api.post_status("/api/v1/epochs/refresh", json!({})).await;
        assert_eq!(code, 409, "{v}");
    }
    let net = api.get("/api/v1/network").await;
    assert_eq!(net["refresh_stalled"], true, "{net}");
    assert_eq!(net["can_refresh"], false, "{net}");
    let r = api.post("/api/v1/epochs/refresh", json!({})).await;
    assert_eq!(r["custody_epoch_to"], 1, "{r}");
    let net = api.get("/api/v1/network").await;
    assert_eq!((net["refresh_stalled"].as_bool(), net["refresh_failures_in_row"].as_u64()), (Some(false), Some(0)));
    for id in 1..=3 {
        let c = api.post(&format!("/api/v1/nodes/{id}/compromise"), json!({"capabilities": ["memory-snapshot"]})).await;
        assert_eq!(c["capture"]["memory"]["open_refresh_rounds"], 0, "{c}");
    }
    lab.shutdown().await;
}

/// A node that loses its memory outside the crash API (a restarted process) is found by the health
/// probe, treated as crashed, recovered from custody shares, and refresh resumes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_that_lost_its_memory_is_detected_and_recovered() {
    let lab = start_lab(3, 2, "mldsa44", 0, 0).await;
    let api = Api::new(&lab);
    api.post("/api/v1/epochs/refresh", json!({})).await;
    let session = api.get("/api/v1/network").await["session"].as_u64().unwrap();
    let url = api.get("/api/v1/nodes").await[2]["url"].as_str().unwrap().to_string();
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let r = http
        .post(format!("{url}/internal/v1/reset"))
        .header("content-type", "application/json")
        .body(json!({"from": 0, "session": session}).to_string())
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());

    // The next refresh fails on the blank node; the probe that follows marks it lost.
    let (code, _) = api.post_status("/api/v1/epochs/refresh", json!({})).await;
    assert_eq!(code, 409);
    let net = api.get("/api/v1/network").await;
    assert_eq!(ids(&net["crashed"]), vec![3], "{net}");
    let rec = api.post("/api/v1/nodes/3/recover", json!({})).await;
    assert_eq!(rec["key_epoch"], 0, "{rec}");
    assert_eq!(rec["custody_redealt"], true, "{rec}");
    api.post("/api/v1/epochs/refresh", json!({})).await;
    let tx = api.post("/api/v1/transactions", json!({"amount": 1})).await;
    assert_eq!(tx["outcome"], "authorized", "{tx}");
    lab.shutdown().await;
}

/// The public API refuses what a web page in the researcher's browser could send (cross-site
/// simple requests, foreign origins) and requests for another host name (DNS rebinding), and
/// rejects a workload rate that used to panic the workload task.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_api_refuses_cross_site_and_rebinding_requests() {
    let lab = start_lab(3, 2, "mldsa44", 0, 0).await;
    let api = Api::new(&lab);
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let send = |method: reqwest::Method, path: &str, headers: Vec<(&'static str, String)>, body: &str| {
        let mut rb = http.request(method, api.url(path)).body(body.to_string());
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        rb.send()
    };
    let text = send(reqwest::Method::POST, "/api/v1/network/reset", vec![("content-type", "text/plain".into())], "{}")
        .await
        .unwrap();
    assert_eq!(text.status().as_u16(), 415);
    let evil = send(
        reqwest::Method::POST,
        "/api/v1/workload/start",
        vec![("content-type", "application/json".into()), ("origin", "http://evil.example".into())],
        r#"{"count":2}"#,
    )
    .await
    .unwrap();
    assert_eq!(evil.status().as_u16(), 403);
    let rebinding = send(reqwest::Method::GET, "/api/v1/network", vec![("host", "attacker.example:8080".into())], "")
        .await
        .unwrap();
    assert_eq!(rebinding.status().as_u16(), 403);
    // Same-origin browser requests and plain clients still work.
    let own = format!("http://{}", lab.public_addr);
    let ok = send(
        reqwest::Method::POST,
        "/api/v1/transactions",
        vec![("content-type", "application/json".into()), ("origin", own), ("sec-fetch-site", "same-origin".into())],
        r#"{"amount":1}"#,
    )
    .await
    .unwrap();
    assert_eq!(ok.status().as_u16(), 200);
    let wl = api.call("GET", "/api/v1/workload", None).await.1;
    assert_eq!(wl["running"], false, "the refused cross-origin workload never started: {wl}");

    let (code, v) = api.post_status("/api/v1/workload/start", json!({"count": 3, "rate_per_s": 1e-300})).await;
    assert_eq!(code, 400, "{v}");

    // Raw samples are paged.
    let s = api.get("/api/v1/metrics/samples?series=tx_latency&limit=0").await;
    assert_eq!(s["total"]["tx_latency"], 1, "{s}");
    assert!(s["series"]["tx_latency"].as_array().unwrap().is_empty());
    lab.shutdown().await;
}
