//! Secret-leak test (EVAL_DESIGN.md honesty rule 4).
//!
//! Starts a lab in-process, drives every public endpoint (plus a scenario that exercises refresh,
//! transactions, workloads, replay, crash, recovery, rotation, every compromise capability, live
//! reconfiguration and a reset), records every response body, the SSE stream and every log line, and
//! asserts that no secret appears anywhere: node seeds, custody shares (raw data and encodings),
//! commitment salts, buffered deal / refresh / recovery material, and the signing-key material
//! derived from the seeds (ML-DSA seed `xi`, expanded ML-DSA signing key and its secret `K`, SLH-DSA
//! `SK.seed`, `SK.prf` and the full SLH-DSA signing-key encoding). Each secret is searched raw, as
//! lowercase and uppercase hex, as standard and URL-safe base64 at every byte alignment, and as a
//! decimal JSON array.
//!
//! The secrets come from `Lab::secret_snapshot`, an in-process test hook that no API exposes; it is
//! sampled after every step so material that later gets erased (old seeds, old shares) is covered.

mod common;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Api, start_lab};
use qstate::hash::shake256_ds_secret32;
use qstate::keys::{HybridSecretKey, MasterSeed};
use qstate::{MlDsaLevel, SignatureSuite, SlhDsaParams};
use serde_json::json;

/// (label, secret bytes) pairs sampled from the lab.
type Labelled = Vec<(String, Vec<u8>)>;

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 of the complete 3-byte groups of `b` (the part that appears verbatim inside any longer
/// base64 text that is aligned with `b`'s start).
fn b64_groups(b: &[u8], alphabet: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() / 3 * 4);
    for c in b.as_chunks::<3>().0 {
        let n = (c[0] as u32) << 16 | (c[1] as u32) << 8 | c[2] as u32;
        for s in [18, 12, 6, 0] {
            out.push(alphabet[((n >> s) & 63) as usize]);
        }
    }
    out
}

/// Every textual form under which `secret` could leak.
fn variants(secret: &[u8]) -> Vec<Vec<u8>> {
    let hex = qstate::hash::to_hex(secret);
    let mut v = vec![secret.to_vec(), hex.clone().into_bytes(), hex.to_uppercase().into_bytes()];
    for k in 0..3 {
        if secret.len() >= k + 12 {
            for a in [B64_STD, B64_URL] {
                v.push(b64_groups(&secret[k..], a));
            }
        }
    }
    let dec: Vec<String> = secret.iter().map(|b| b.to_string()).collect();
    v.push(dec.join(",").into_bytes());
    v.push(dec.join(", ").into_bytes());
    v
}

/// Window index over the collected output: a needle can only occur if its first 12 bytes do.
struct Corpus {
    text: Vec<u8>,
    windows: HashSet<[u8; 12]>,
}

impl Corpus {
    fn new(text: Vec<u8>) -> Self {
        let windows = text.windows(12).map(|w| w.try_into().unwrap()).collect();
        Corpus { text, windows }
    }
    fn contains(&self, needle: &[u8]) -> bool {
        if needle.len() < 12 {
            return false;
        }
        let head: [u8; 12] = needle[..12].try_into().unwrap();
        self.windows.contains(&head) && self.text.windows(needle.len()).any(|w| w == needle)
    }
}

/// Signing-key material derived from a node seed exactly as `qstate::keys` derives it (checked
/// against the real public key by `derived_material_matches_the_real_keys`).
fn derived(seed: &[u8], suite: SignatureSuite) -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    if let Some(level) = suite.ml_dsa() {
        let xi = shake256_ds_secret32("mldsa-xi", &[level.name().as_bytes(), seed]);
        out.push(("ml-dsa xi", xi.to_vec()));
        let seed_arr = ml_dsa::Seed::from(*xi);
        #[allow(deprecated)]
        let (sk, vk) = match level {
            MlDsaLevel::MlDsa44 => {
                let k = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&seed_arr);
                (k.expanded_key().to_expanded().to_vec(), k.expanded_key().verifying_key().encode().to_vec())
            }
            MlDsaLevel::MlDsa65 => {
                let k = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed_arr);
                (k.expanded_key().to_expanded().to_vec(), k.expanded_key().verifying_key().encode().to_vec())
            }
            MlDsaLevel::MlDsa87 => {
                let k = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&seed_arr);
                (k.expanded_key().to_expanded().to_vec(), k.expanded_key().verifying_key().encode().to_vec())
            }
        };
        out.push(("ml-dsa K (secret part of the signing key)", sk[32..64].to_vec()));
        out.push(("ml-dsa expanded signing key", sk));
        out.push(("PUBLIC ml-dsa vk", vk));
    }
    if let Some(p) = suite.slh_dsa() {
        let n = p.n();
        let alg = p.name().as_bytes();
        let sk_seed = shake256_ds_secret32("slh-sk-seed", &[alg, seed]);
        let sk_prf = shake256_ds_secret32("slh-sk-prf", &[alg, seed]);
        let pk_seed = shake256_ds_secret32("slh-pk-seed", &[alg, seed]);
        out.push(("slh-dsa SK.seed", sk_seed[..n].to_vec()));
        out.push(("slh-dsa SK.prf", sk_prf[..n].to_vec()));
        if p == SlhDsaParams::Shake128f {
            let k = slh_dsa::SigningKey::<slh_dsa::Shake128f>::slh_keygen_internal(
                &sk_seed[..n],
                &sk_prf[..n],
                &pk_seed[..n],
            );
            out.push(("slh-dsa signing key encoding", k.to_bytes().to_vec()));
            let vk: &slh_dsa::VerifyingKey<slh_dsa::Shake128f> = k.as_ref();
            out.push(("PUBLIC slh-dsa vk", vk.to_bytes().to_vec()));
        }
    }
    out
}

fn suite() -> SignatureSuite {
    // Release: a hybrid, so both signing-key halves are covered. Debug: ML-DSA only (SLH-DSA
    // signing is far too slow unoptimized).
    if cfg!(debug_assertions) { "mldsa44".parse().unwrap() } else { "mldsa44+slh-shake-128f".parse().unwrap() }
}

#[test]
fn scanner_finds_every_encoding() {
    let secret: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
    for (k, v) in variants(&secret).into_iter().enumerate() {
        let mut text = b"{\"x\":\"".to_vec();
        text.extend_from_slice(&v);
        text.extend_from_slice(b"\"}");
        assert!(Corpus::new(text).contains(&v), "variant {k}");
    }
    // Base64 of a longer blob in which the secret starts at offset 1 and 2.
    for off in 1..3 {
        let mut blob = vec![0xAAu8; off];
        blob.extend_from_slice(&secret);
        blob.extend_from_slice(&[0x55; 5]);
        let text = b64_groups(&blob, B64_STD);
        let corpus = Corpus::new(text);
        assert!(variants(&secret).iter().any(|v| corpus.contains(v)), "offset {off}");
    }
    assert!(!Corpus::new(b"nothing to see here at all".to_vec()).contains(&variants(&secret)[1]));
}

#[test]
fn derived_material_matches_the_real_keys() {
    let seed = [42u8; 32];
    for s in ["mldsa44", "mldsa44+slh-shake-128f"] {
        let suite: SignatureSuite = s.parse().unwrap();
        let pk = HybridSecretKey::from_seed(&MasterSeed::from_slice(&seed).unwrap(), suite).public_key().clone();
        let d = derived(&seed, suite);
        let get = |l: &str| d.iter().find(|(k, _)| *k == l).map(|(_, v)| v.clone()).unwrap();
        assert_eq!(get("PUBLIC ml-dsa vk"), pk.ml_dsa_bytes(), "{s}");
        if suite.slh_dsa().is_some() {
            assert_eq!(get("PUBLIC slh-dsa vk"), pk.slh_dsa_bytes(), "{s}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_secret_reaches_any_api_response_event_or_log() {
    let suite = suite();
    let lab = start_lab(4, 2, &suite.id(), 0, 0).await;
    // Evaluation endpoints: an empty reports directory and no qstate-eval binary, so the run
    // endpoints answer 503 deterministically and never start a child process here (the end-to-end
    // evaluation API test with the real binary is crates/qstate-eval/tests/api_eval.rs).
    let reports = std::env::temp_dir().join(format!("qstate-node-leak-reports-{}", std::process::id()));
    lab.coordinator.eval_jobs().configure(qstate_node::evaljobs::EvalSettings {
        binary: Some(reports.join("no-such-qstate-eval-binary")),
        reports_dir: reports.clone(),
        max_run: None,
    });
    let api = Api::new(&lab);
    let secrets: Arc<Mutex<Labelled>> = Arc::new(Mutex::new(Vec::new()));
    let snap = |lab: &qstate_node::Lab| {
        let mut s = secrets.lock().unwrap();
        for (label, bytes) in lab.secret_snapshot() {
            if label == "seed" {
                for (l, b) in derived(&bytes, suite) {
                    if !l.starts_with("PUBLIC") {
                        s.push((format!("{l} (from a node seed)"), b));
                    }
                }
            }
            s.push((label.to_string(), bytes.to_vec()));
        }
    };

    // SSE: record the whole stream from the start (with replay) until the end of the test.
    let sse = Arc::new(Mutex::new(Vec::new()));
    let sse_buf = sse.clone();
    let sse_url = api.url("/api/v1/events?replay=2000");
    let reader = tokio::spawn(async move {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut r = client.get(sse_url).send().await.unwrap();
        while let Ok(Some(chunk)) = r.chunk().await {
            sse_buf.lock().unwrap().extend_from_slice(&chunk);
        }
    });
    snap(&lab);

    // Scenario.
    api.post("/api/v1/epochs/refresh", json!({})).await;
    snap(&lab);
    let tx = api.post("/api/v1/transactions", json!({"type": "transfer", "amount": 3})).await;
    assert_eq!(tx["outcome"], "authorized", "{tx}");
    api.post("/api/v1/transactions", json!({"type": "data", "hex": "00112233445566778899"})).await;
    api.post("/api/v1/transactions", json!({"type": "replay", "seq": tx["seq"]})).await;
    snap(&lab);
    let all_caps = json!({"capabilities": ["read-shares", "read-seed", "memory-snapshot"]});
    for node in 1..=4 {
        let c = api.post(&format!("/api/v1/nodes/{node}/compromise"), all_caps.clone()).await;
        assert!(c["capture"]["memory"]["salts_held"].as_u64().unwrap() > 0, "{c}");
    }
    snap(&lab);
    let (s, b) = api
        .raw(
            "POST",
            "/api/v1/workload/upload",
            Some(
                b"{\"type\":\"data\",\"bytes\":20}
{\"type\":\"transfer\",\"amount\":4}
"
                .to_vec(),
            ),
        )
        .await;
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&b));
    api.post("/api/v1/workload/start", json!({"source": "uploaded", "count": 4})).await;
    api.wait_for("/api/v1/workload", 120, "uploaded workload", |v| v["running"] == false && v["submitted"] == 4).await;
    snap(&lab);
    api.post("/api/v1/nodes/2/crash", json!({})).await;
    api.post("/api/v1/epochs/refresh", json!({})).await;
    snap(&lab);
    api.post("/api/v1/nodes/2/recover", json!({})).await;
    snap(&lab);
    api.post("/api/v1/epochs/rotate", json!({})).await;
    snap(&lab);
    api.post("/api/v1/workload/start", json!({"count": 6, "payload": "data", "payload_bytes": 48})).await;
    api.wait_for("/api/v1/workload", 120, "workload", |v| v["running"] == false && v["submitted"] == 6).await;
    snap(&lab);
    api.put(
        "/api/v1/config",
        json!({"latency": {"mean_ms": 1.0, "jitter_ms": 0.5, "loss": 0.05}, "adversary": {"auto_every_refreshes": 1}}),
    )
    .await;
    api.post("/api/v1/epochs/refresh", json!({})).await; // automatic compromise fires after it
    snap(&lab);
    api.put(
        "/api/v1/config",
        json!({"latency": {"mean_ms": 0.0, "jitter_ms": 0.0, "loss": 0.0}, "adversary": {"auto_every_refreshes": 0}}),
    )
    .await;

    // Every route at least once (the reset last). No route may fall through to "no such route".
    let jsonl = b"{\"type\":\"transfer\",\"amount\":2}\n# comment\n{\"type\":\"data\",\"bytes\":32}\n".to_vec();
    let routes = qstate_node::api::route_list();
    for (method, path) in routes.iter().copied().filter(|(_, p)| *p != "/api/v1/network/reset") {
        let concrete = path.replace("{id}", "3").replace("{file}", "r1.json");
        if path == "/api/v1/events" {
            continue; // being read by the SSE task
        }
        let body = match (method, path) {
            ("PUT", "/api/v1/config") => Some(br#"{"network":{"sign_fanout":"threshold"}}"#.to_vec()),
            ("POST", "/api/v1/workload/upload") => Some(jsonl.clone()),
            ("POST", "/api/v1/workload/start") => Some(br#"{"source":"uploaded","count":3}"#.to_vec()),
            ("POST", "/api/v1/nodes/{id}/compromise") => {
                Some(br#"{"capabilities":["read-seed","memory-snapshot"]}"#.to_vec())
            }
            ("POST", "/api/v1/transactions") => Some(br#"{"type":"transfer","amount":1}"#.to_vec()),
            ("POST", _) => Some(b"{}".to_vec()),
            _ => None,
        };
        let (status, bytes) = api.raw(method, &concrete, body).await;
        let text = String::from_utf8_lossy(&bytes);
        assert!(!(status == 404 && text.contains("no such route")), "{method} {path} is not routed");
        if path.starts_with("/api/v1/sim") || path.starts_with("/api/v1/bench") {
            assert_eq!(status, 503, "{method} {path}: no qstate-eval binary is configured here: {text}");
            assert!(text.contains("qstate-eval binary was not found"), "{text}");
        } else if path == "/api/v1/reports" {
            assert_eq!(status, 200, "{text}");
        } else if path.starts_with("/api/v1/reports/") {
            assert_eq!(status, 404, "{method} {path}: {text}");
        }
        snap(&lab);
    }
    api.wait_for("/api/v1/workload", 120, "uploaded workload", |v| v["running"] == false).await;
    let (s, _) = api.raw("GET", "/api/v1/nope", None).await;
    assert_eq!(s, 404);
    snap(&lab);
    let net = api.post("/api/v1/network/reset", json!({"nodes": 3, "threshold": 2})).await;
    assert_eq!(net["phase"]["phase"], "ready");
    snap(&lab);
    api.post("/api/v1/transactions", json!({})).await;
    api.post("/api/v1/nodes/1/compromise", all_caps.clone()).await;
    for p in
        ["/api/v1/network", "/api/v1/nodes", "/api/v1/adversary", "/api/v1/metrics", "/api/v1/ledger", "/api/v1/epochs"]
    {
        api.get(p).await;
    }
    snap(&lab);

    tokio::time::sleep(Duration::from_millis(300)).await;
    reader.abort();
    let sse_bytes = sse.lock().unwrap().clone();
    let sse_text = String::from_utf8_lossy(&sse_bytes).to_string();
    for ty in [
        "refresh",
        "tx",
        "compromise",
        "rotation",
        "crash",
        "recovery",
        "window-opened",
        "config-changed",
        "network-ready",
    ] {
        assert!(sse_text.contains(&format!("event: {ty}\n")), "SSE stream has no {ty} event");
    }

    let mut corpus = api.seen.lock().unwrap().clone();
    corpus.extend_from_slice(&sse_bytes);
    let logs = lab.log_lines();
    assert!(!logs.is_empty());
    for l in &logs {
        corpus.extend_from_slice(l.as_bytes());
        corpus.push(b'\n');
    }
    let corpus = Corpus::new(corpus);

    let checked_count = {
        let secrets = secrets.lock().unwrap();
        let labels: HashSet<&str> = secrets.iter().map(|(l, _)| l.as_str()).collect();
        for needed in ["seed", "share", "share-encoding", "salt"] {
            assert!(labels.contains(needed), "snapshot never held a {needed}");
        }
        assert!(labels.iter().any(|l| l.starts_with("ml-dsa expanded signing key")));
        if suite.slh_dsa().is_some() {
            assert!(labels.iter().any(|l| l.starts_with("slh-dsa signing key encoding")));
        }
        let mut checked = HashSet::new();
        for (label, secret) in secrets.iter() {
            if !checked.insert(secret.clone()) {
                continue;
            }
            for v in variants(secret) {
                assert!(
                    !corpus.contains(&v),
                    "secret ({label}, {} bytes) found in API output, SSE or logs",
                    secret.len()
                );
            }
        }
        checked.len()
    };
    eprintln!(
        "secret-leak test: {checked_count} distinct secrets x {} encodings checked against {} bytes of responses, SSE and logs",
        variants(&[0u8; 32]).len(),
        corpus.text.len()
    );
    lab.shutdown().await;
}
