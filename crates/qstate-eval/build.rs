//! Records, at build time, the exact versions of the crates the evaluation runs on (read from the
//! workspace Cargo.lock), the rustc version, the build profile and the target, so every report can
//! state them without anyone typing a number by hand.
use std::path::Path;
use std::process::Command;

const CRATES: [&str; 20] = [
    "qstate",
    "qstate-eval",
    "qstate-node",
    "ml-dsa",
    "slh-dsa",
    "sha3",
    "shake",
    "rand",
    "rand_core",
    "rayon",
    "subtle",
    "zeroize",
    "serde_json",
    "sysinfo",
    "toml",
    "tokio",
    "axum",
    "hyper",
    "reqwest",
    "cap",
];

fn main() {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let lock = Path::new(&manifest).join("..").join("..").join("Cargo.lock");
    println!("cargo:rerun-if-changed={}", lock.display());
    println!("cargo:rerun-if-changed=build.rs");

    let mut found: Vec<(String, String)> = Vec::new();
    if let Ok(text) = std::fs::read_to_string(&lock) {
        let mut name: Option<String> = None;
        for line in text.lines() {
            let line = line.trim();
            if line == "[[package]]" {
                name = None;
            } else if let Some(v) = line.strip_prefix("name = ") {
                name = Some(v.trim_matches('"').to_string());
            } else if let Some(v) = line.strip_prefix("version = ")
                && let Some(n) = name.take()
                && CRATES.contains(&n.as_str())
            {
                found.push((n, v.trim_matches('"').to_string()));
            }
        }
    }
    found.sort();
    found.dedup();
    let versions: Vec<String> = found.iter().map(|(n, v)| format!("{n}={v}")).collect();
    println!("cargo:rustc-env=QSTATE_EVAL_CRATE_VERSIONS={}", versions.join(";"));

    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let rustc_version = Command::new(rustc)
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=QSTATE_EVAL_RUSTC={rustc_version}");
    println!("cargo:rustc-env=QSTATE_EVAL_PROFILE={}", std::env::var("PROFILE").unwrap_or_default());
    println!("cargo:rustc-env=QSTATE_EVAL_TARGET={}", std::env::var("TARGET").unwrap_or_default());
    let opt = std::env::var("OPT_LEVEL").unwrap_or_default();
    println!("cargo:rustc-env=QSTATE_EVAL_OPT_LEVEL={opt}");
}
