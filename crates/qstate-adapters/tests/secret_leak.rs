//! No secret reaches an evaluation result: run every sample workload with a seed, re-derive every
//! secret that run created (committee seeds before and after the rotation, rotation entropy, the
//! Bitcoin co-signer key, the custody audit key seed, the ledger payee seed) and search the JSON and
//! CSV outputs for each, as lower-case hex, upper-case hex and standard / URL-safe base64.

use std::path::PathBuf;

use qstate::{MlDsaLevel, SignatureSuite};
use qstate_adapters::gate::{SeedRoot, SigningCommittee};
use qstate_adapters::{EvalParams, evaluate_workload};
use rand_core::TryRng;

fn b64(bytes: &[u8], url: bool) -> String {
    let table: &[u8; 64] = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for k in 0..=chunk.len() {
            out.push(table[((n >> (18 - 6 * k)) & 63) as usize] as char);
        }
    }
    out
}

/// Encodings of `secret` worth searching for (a 16-byte window of each, so partial copies count).
fn needles(secret: &[u8]) -> Vec<String> {
    let mut v = Vec::new();
    for window in [&secret[..16], &secret[16..]] {
        let h = qstate::hash::to_hex(window);
        v.push(h.clone());
        v.push(h.to_ascii_uppercase());
    }
    // Base64 of the whole secret at every alignment (drop the edge characters that depend on
    // neighbouring bytes).
    for shift in 0..3 {
        let mut padded = vec![0u8; shift];
        padded.extend_from_slice(secret);
        for url in [false, true] {
            let s = b64(&padded, url);
            v.push(s[4..s.len() - 4].to_string());
        }
    }
    v
}

fn take32(root: &SeedRoot, label: &str, ids: &[&[u8]]) -> Vec<u8> {
    let mut b = vec![0u8; 32];
    root.stream(label, ids).try_fill_bytes(&mut b).unwrap();
    b
}

#[test]
fn evaluation_outputs_contain_no_secret_material() {
    let seed = 77;
    let params = EvalParams {
        suite: SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa65),
        seed: Some(seed),
        threads: 2,
        ..EvalParams::default()
    };
    let root = SeedRoot::new(Some(seed));

    let mut secrets: Vec<(String, Vec<u8>)> = Vec::new();
    let mut c = SigningCommittee::generate(params.nodes, params.threshold, params.suite, params.seed).unwrap();
    for i in 0..params.nodes {
        secrets.push((format!("seed node {i} epoch 0"), c.node(i).unwrap().seed().expose_secret().to_vec()));
        secrets
            .push((format!("rotation entropy {i}"), take32(&root, "committee-rotate", &[&0u64.to_le_bytes(), &[i]])));
    }
    let pending = c.prepare_rotation().unwrap();
    c.commit_rotation(pending).unwrap();
    for i in 0..params.nodes {
        secrets.push((format!("seed node {i} epoch 1"), c.node(i).unwrap().seed().expose_secret().to_vec()));
    }
    secrets.push(("bitcoin co-signer key".into(), take32(&root, "bitcoin-cosigner-key", &[])));
    secrets.push(("custody audit key seed".into(), take32(&root, "custody-audit-key", &[])));
    secrets.push(("ledger payee seed".into(), take32(&root, "ledger-payee", &[])));

    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../workloads");
    let mut scanned = 0usize;
    for name in [
        "payments-small.jsonl",
        "custody-mixed.jsonl",
        "bitcoin-psbt-like.jsonl",
        "ethereum-eip712.jsonl",
        "solana-messages.jsonl",
    ] {
        let r = evaluate_workload(dir.join(name), &params).unwrap();
        if name == "payments-small.jsonl" {
            assert_eq!(r.final_keyset_epoch, 1, "the run must reach the rotated keys the test re-derived");
        }
        let outputs = [serde_json::to_string(&r).unwrap(), serde_json::to_string_pretty(&r).unwrap(), r.to_csv()];
        for out in &outputs {
            scanned += out.len();
            for (what, secret) in &secrets {
                for n in needles(secret) {
                    assert!(!out.contains(&n), "{name}: {what} found in the output");
                }
            }
        }
    }
    assert!(scanned > 10_000);
}

#[test]
fn needle_encodings_find_planted_secrets() {
    // Positive control: the search would notice each encoding.
    let secret: Vec<u8> = (0u8..32).map(|b| b.wrapping_mul(37).wrapping_add(11)).collect();
    let planted = format!(
        "x{}y{}z{}",
        qstate::hash::to_hex(&secret),
        qstate::hash::to_hex(&secret).to_ascii_uppercase(),
        b64(&secret, false)
    );
    for n in needles(&secret).iter().take(5) {
        assert!(planted.contains(n), "{n}");
    }
}
