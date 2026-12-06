//! The lab's evaluation endpoints with the real `qstate-eval` binary: `POST /api/v1/sim/run` and
//! `POST /api/v1/bench/run` start runs (child processes) from the live network's shape, `GET
//! /api/v1/reports` lists them, and every report format downloads. Run with `--release`.
#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use qstate_node::config::LabConfig;
use qstate_node::evaljobs::EvalSettings;
use qstate_node::{Lab, LabOptions};
use serde_json::{Value, json};

struct Api {
    http: reqwest::Client,
    base: String,
}

impl Api {
    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Vec<u8>, String) {
        let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let mut rb = self.http.request(m, format!("{}{path}", self.base));
        if let Some(b) = body {
            rb = rb.header("content-type", "application/json").body(serde_json::to_vec(&b).unwrap());
        }
        let r = rb.send().await.unwrap_or_else(|e| panic!("{method} {path}: {e}"));
        let status = r.status().as_u16();
        let ctype = r.headers().get("content-type").map(|v| v.to_str().unwrap_or("").to_string()).unwrap_or_default();
        (status, r.bytes().await.unwrap().to_vec(), ctype)
    }

    async fn json(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let (s, b, _) = self.call(method, path, body).await;
        (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
    }

    /// Poll the reports listing until job `id` is no longer running.
    async fn wait_job(&self, id: &str, secs: u64) -> Value {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            let (s, v) = self.json("GET", "/api/v1/reports", None).await;
            assert_eq!(s, 200);
            let job = v["jobs"].as_array().unwrap().iter().find(|j| j["id"] == id).cloned().expect("job listed");
            if job["status"] != "running" {
                return job;
            }
            assert!(Instant::now() < deadline, "run {id} did not finish: {job}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

#[test]
fn api_runs_list_and_downloads() {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    rt.block_on(async {
        let mut config = LabConfig::default();
        config.network.nodes = 4;
        config.network.threshold = 2;
        config.network.suite = "mldsa44".parse().unwrap();
        config.network.refresh_interval_ms = 0;
        let lab = Lab::start(LabOptions {
            public_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            internal_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            config,
            echo_logs: false,
        })
        .await
        .unwrap();
        let reports = std::env::temp_dir().join(format!("qstate-eval-api-{}", std::process::id()));
        let bin = PathBuf::from(env!("CARGO_BIN_EXE_qstate-eval"));
        lab.coordinator.eval_jobs().configure(EvalSettings {
            binary: Some(bin),
            reports_dir: reports.clone(),
            max_run: None,
        });
        let api = Api {
            http: reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(120)).build().unwrap(),
            base: lab.public_url(),
        };

        // Refusals.
        let (s, v) = api.json("POST", "/api/v1/bench/run", Some(json!({"kind": "nope"}))).await;
        assert_eq!(s, 400, "{v}");
        let (s, v) =
            api.json("POST", "/api/v1/sim/run", Some(json!({"config": {"report": {"out_dir": "/tmp/x"}}}))).await;
        assert_eq!(s, 400, "{v}");
        let (s, v) =
            api.json("POST", "/api/v1/sim/run", Some(json!({"config": {"workload": {"file": "secret.txt"}}}))).await;
        assert_eq!(s, 400, "{v}");
        let (s, v) = api.json("POST", "/api/v1/sim/run", Some(json!({"set": ["report.out_dir=/tmp"]}))).await;
        assert_eq!(s, 400, "{v}");
        let (s, v) = api.json("POST", "/api/v1/sim/run", Some(json!({"config": {"network": {"threshold": 9}}}))).await;
        assert_eq!(s, 400, "invalid scenario must be refused before starting: {v}");
        let (s, v) = api.json("GET", "/api/v1/reports", None).await;
        assert_eq!(s, 200);
        assert_eq!(v["runs"].as_array().unwrap().len(), 0, "{v}");

        // A security run on the live network's shape (4 nodes, t = 2, mldsa44).
        let (s, v) = api
            .json(
                "POST",
                "/api/v1/sim/run",
                Some(json!({"config": {"adversary": {"runs": 2, "epochs": 10}}, "only": ["replay"]})),
            )
            .await;
        assert_eq!(s, 202, "{v}");
        assert!(v["label"].as_str().unwrap().contains("simulated operational attack"));
        let id = v["job"]["id"].as_str().unwrap().to_string();
        assert!(id.starts_with("security-"), "{id}");
        // One run at a time.
        let (s, v2) = api.json("POST", "/api/v1/bench/run", Some(json!({}))).await;
        assert_eq!(s, 409, "{v2}");
        let job = api.wait_job(&id, 120).await;
        assert_eq!(job["status"], "succeeded", "{job}");

        let (s, list) = api.json("GET", "/api/v1/reports", None).await;
        assert_eq!(s, 200);
        let run =
            list["runs"].as_array().unwrap().iter().find(|r| r["id"] == id.as_str()).cloned().expect("run listed");
        assert_eq!(run["kind"], "security");
        assert_eq!(run["checks"]["fail"], 0, "{run}");

        // Every format.
        let (s, b, ct) = api.call("GET", &format!("/api/v1/reports/{id}.json"), None).await;
        assert_eq!((s, ct.as_str()), (200, "application/json"));
        let r: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(r["metadata"]["config"]["network"]["nodes"], 4, "the run used the lab's shape");
        assert_eq!(r["metadata"]["config"]["network"]["suite"], "mldsa44");
        // The reports directory is absolute (and under the OS user's temp folder); the recorded
        // command line must not carry it.
        let cmd = r["metadata"]["command_line"].to_string();
        let abs = reports.display().to_string().replace('\\', "\\\\");
        assert!(!cmd.contains(&abs) && !cmd.contains(&reports.display().to_string()), "absolute path recorded: {cmd}");
        let (s, b, ct) = api.call("GET", &format!("/api/v1/reports/{id}.html"), None).await;
        assert_eq!(s, 200);
        assert!(ct.starts_with("text/html"));
        assert!(String::from_utf8_lossy(&b).contains("Not production-certified"));
        let (s, b, _) = api.call("GET", &format!("/api/v1/reports/{id}.md"), None).await;
        assert_eq!(s, 200);
        assert!(String::from_utf8_lossy(&b).starts_with("# qstate security evaluation"));
        let (s, b, _) = api.call("GET", &format!("/api/v1/reports/{id}.toml"), None).await;
        assert_eq!(s, 200);
        assert!(String::from_utf8_lossy(&b).contains("[network]"));
        let (s, b, ct) = api.call("GET", &format!("/api/v1/reports/{id}.csv"), None).await;
        assert_eq!(s, 200);
        assert!(ct.starts_with("text/csv"));
        let index = String::from_utf8_lossy(&b).to_string();
        assert!(index.contains("checks,"), "{index}");
        let (s, b, _) = api.call("GET", &format!("/api/v1/reports/{id}.csv?table=checks"), None).await;
        assert_eq!(s, 200);
        assert!(String::from_utf8_lossy(&b).contains("\nid,title,category,status"));
        let (s, _, _) = api.call("GET", &format!("/api/v1/reports/{id}.csv?table=../x"), None).await;
        assert_eq!(s, 400);
        let (s, _, _) = api.call("GET", "/api/v1/reports/nope-1.json", None).await;
        assert_eq!(s, 404);
        let (s, _, _) = api.call("GET", &format!("/api/v1/reports/{id}.exe"), None).await;
        assert_eq!(s, 400);

        // A small benchmark run.
        let body = json!({"kind": "bench", "config": {"bench": {
            "iterations": 2, "warmup": 0, "threads": [1], "scaling_batch": 2, "scaling_reps": 1,
            "refresh_nodes": [3], "cpu_window_ms": 50}}});
        let (s, v) = api.json("POST", "/api/v1/bench/run", Some(body)).await;
        assert_eq!(s, 202, "{v}");
        let bid = v["job"]["id"].as_str().unwrap().to_string();
        let job = api.wait_job(&bid, 300).await;
        assert_eq!(job["status"], "succeeded", "{job}");
        let (_, list) = api.json("GET", "/api/v1/reports", None).await;
        let run = list["runs"].as_array().unwrap().iter().find(|r| r["id"] == bid.as_str()).cloned().unwrap();
        assert_eq!(run["kind"], "bench");
        assert!(run["sections"].as_array().unwrap().iter().all(|s| s["completed"] == true), "{run}");

        lab.shutdown().await;
        let _ = std::fs::remove_dir_all(&reports);
    });
}
