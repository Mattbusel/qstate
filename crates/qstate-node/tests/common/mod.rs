//! Shared helpers for the lab integration tests: start an in-process lab on ephemeral ports and
//! talk to its public API over real HTTP.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use qstate_node::config::LabConfig;
use qstate_node::lab::{Lab, LabOptions};
use serde_json::{Value, json};

/// Start a lab with `n` nodes, threshold `t`, suite `suite`, refresh period `refresh_ms` (0 =
/// manual) and rotation every `rotate_every` refreshes (0 = manual).
pub async fn start_lab(n: u8, t: u8, suite: &str, refresh_ms: u64, rotate_every: u64) -> Lab {
    let mut config = LabConfig::default();
    config.network.nodes = n;
    config.network.threshold = t;
    config.network.suite = suite.parse().expect("suite id");
    config.network.refresh_interval_ms = refresh_ms;
    config.network.rotation_every_refreshes = rotate_every;
    Lab::start(LabOptions {
        public_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        internal_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        config,
        echo_logs: false,
    })
    .await
    .expect("lab starts")
}

/// Minimal JSON client for the public API that also keeps every response body it saw.
pub struct Api {
    http: reqwest::Client,
    base: String,
    pub seen: std::sync::Mutex<Vec<u8>>,
}

impl Api {
    pub fn new(lab: &Lab) -> Self {
        Api {
            http: reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(300)).build().unwrap(),
            base: lab.public_url(),
            seen: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    pub async fn raw(&self, method: &str, path: &str, body: Option<Vec<u8>>) -> (u16, Vec<u8>) {
        let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let mut rb = self.http.request(m, self.url(path));
        if let Some(b) = body {
            rb = rb.header("content-type", "application/json").body(b);
        }
        let r = rb.send().await.unwrap_or_else(|e| panic!("{method} {path}: {e}"));
        let status = r.status().as_u16();
        let bytes = r.bytes().await.unwrap().to_vec();
        let mut seen = self.seen.lock().unwrap();
        seen.extend_from_slice(&bytes);
        seen.push(b'\n');
        (status, bytes)
    }

    pub async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let (s, b) = self.raw(method, path, body.map(|v| serde_json::to_vec(&v).unwrap())).await;
        let v = serde_json::from_slice(&b).unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&b) }));
        (s, v)
    }

    pub async fn get(&self, path: &str) -> Value {
        let (s, v) = self.call("GET", path, None).await;
        assert_eq!(s, 200, "GET {path}: {v}");
        v
    }

    pub async fn post(&self, path: &str, body: Value) -> Value {
        let (s, v) = self.call("POST", path, Some(body)).await;
        assert_eq!(s, 200, "POST {path}: {v}");
        v
    }

    pub async fn post_status(&self, path: &str, body: Value) -> (u16, Value) {
        self.call("POST", path, Some(body)).await
    }

    pub async fn put(&self, path: &str, body: Value) -> Value {
        let (s, v) = self.call("PUT", path, Some(body)).await;
        assert_eq!(s, 200, "PUT {path}: {v}");
        v
    }

    /// Poll `GET path` until `pred` holds (panics after `secs`).
    pub async fn wait_for(&self, path: &str, secs: u64, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            let v = self.get(path).await;
            if pred(&v) {
                return v;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}: {v}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

pub fn ids(v: &Value) -> Vec<u64> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_u64()).collect()).unwrap_or_default()
}
