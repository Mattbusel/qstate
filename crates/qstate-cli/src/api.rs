//! Blocking HTTP client for the public API.

use std::io::{BufRead, BufReader};
use std::time::Duration;

use serde_json::Value;

/// A failure with its process exit code.
#[derive(Debug)]
pub struct CliError {
    /// 1 = the API (or a verification) said no, 2 = usage.
    pub code: u8,
    /// What to print.
    pub message: String,
}

impl CliError {
    /// Exit code 2.
    pub fn usage(m: impl Into<String>) -> Self {
        CliError { code: 2, message: m.into() }
    }
    /// Exit code 1.
    pub fn failed(m: impl Into<String>) -> Self {
        CliError { code: 1, message: m.into() }
    }
}

/// API client.
pub struct Client {
    base: String,
    http: reqwest::blocking::Client,
    compact: bool,
}

impl Client {
    /// Client for `base` (`http://host:port`).
    pub fn new(base: &str, compact: bool) -> Result<Self, CliError> {
        let http = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(900))
            .build()
            .map_err(|e| CliError::usage(e.to_string()))?;
        Ok(Client { base: base.trim_end_matches('/').to_string(), http, compact })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn finish(&self, what: &str, r: reqwest::blocking::Response) -> Result<Value, CliError> {
        let status = r.status();
        let body = r.bytes().map_err(|e| CliError::failed(format!("{what}: {e}")))?;
        let v: Value = serde_json::from_slice(&body)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&body).into_owned()));
        if status.is_success() {
            Ok(v)
        } else {
            let msg = v.get("error").and_then(|e| e.as_str()).map(str::to_string).unwrap_or_else(|| v.to_string());
            Err(CliError::failed(format!("{what}: HTTP {}: {msg}", status.as_u16())))
        }
    }

    /// GET a JSON resource.
    pub fn get(&self, path: &str) -> Result<Value, CliError> {
        let r = self.http.get(self.url(path)).send().map_err(|e| CliError::failed(format!("GET {path}: {e}")))?;
        self.finish(&format!("GET {path}"), r)
    }

    /// GET raw bytes (report downloads).
    pub fn get_bytes(&self, path: &str) -> Result<Vec<u8>, CliError> {
        let r = self.http.get(self.url(path)).send().map_err(|e| CliError::failed(format!("GET {path}: {e}")))?;
        if !r.status().is_success() {
            return self.finish(&format!("GET {path}"), r).map(|_| Vec::new());
        }
        r.bytes().map(|b| b.to_vec()).map_err(|e| CliError::failed(format!("GET {path}: {e}")))
    }

    /// Send a JSON body (or none).
    pub fn send(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, CliError> {
        let bytes = serde_json::to_vec(&body.unwrap_or_else(|| serde_json::json!({}))).expect("JSON");
        self.send_raw(method, path, bytes, "application/json")
    }

    /// Send raw bytes.
    pub fn send_raw(&self, method: &str, path: &str, body: Vec<u8>, content_type: &str) -> Result<Value, CliError> {
        let m = reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| CliError::usage(e.to_string()))?;
        let r = self
            .http
            .request(m, self.url(path))
            .header("content-type", content_type)
            .body(body)
            .send()
            .map_err(|e| CliError::failed(format!("{method} {path}: {e}")))?;
        self.finish(&format!("{method} {path}"), r)
    }

    /// Print a JSON value.
    pub fn print(&self, v: Value) -> Result<(), CliError> {
        let s = if self.compact { serde_json::to_string(&v) } else { serde_json::to_string_pretty(&v) };
        println!("{}", s.expect("JSON"));
        Ok(())
    }

    /// Follow `/api/v1/events`: one line per event (`<seq> <type> <json>`).
    pub fn tail(&self, replay: usize, count: Option<usize>) -> Result<(), CliError> {
        let http = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(None)
            .build()
            .map_err(|e| CliError::usage(e.to_string()))?;
        let path = format!("/api/v1/events?replay={replay}");
        let r = http.get(self.url(&path)).send().map_err(|e| CliError::failed(format!("GET {path}: {e}")))?;
        if !r.status().is_success() {
            return self.finish(&format!("GET {path}"), r).map(|_| ());
        }
        let mut seen = 0usize;
        let (mut event, mut data) = (String::new(), String::new());
        for line in BufReader::new(r).lines() {
            let line = line.map_err(|e| CliError::failed(format!("event stream: {e}")))?;
            if let Some(v) = line.strip_prefix("event:") {
                event = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("data:") {
                data.push_str(v.trim_start());
            } else if line.is_empty() && !data.is_empty() {
                let seq = serde_json::from_str::<Value>(&data).ok().and_then(|v| v["seq"].as_u64()).unwrap_or(0);
                println!("{seq} {event} {data}");
                data.clear();
                seen += 1;
                if count.is_some_and(|c| seen >= c) {
                    break;
                }
            }
        }
        Ok(())
    }
}
