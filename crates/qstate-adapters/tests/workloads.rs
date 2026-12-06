//! The sample workloads, the schema, the evaluation hook and a custom chain adapter.

use std::path::PathBuf;

use qstate::{MlDsaLevel, SignatureSuite};
use qstate_adapters::eval::{SignerHandle, evaluate_with};
use qstate_adapters::gate::{PolicyGate, adapter_context, adapter_message};
use qstate_adapters::workload::{Outcome, SCHEMA_JSON, WorkloadItem, parse_workload};
use qstate_adapters::{
    Accepted, AdapterError, ChainAdapter, EvalParams, IntegrationLevel, Registry, Rejected, evaluate_items,
    evaluate_workload, load_workload,
};
use serde_json::Value;

const SAMPLES: [&str; 5] = [
    "payments-small.jsonl",
    "custody-mixed.jsonl",
    "bitcoin-psbt-like.jsonl",
    "ethereum-eip712.jsonl",
    "solana-messages.jsonl",
];

fn workloads_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../workloads")
}

fn fast(seed: u64) -> EvalParams {
    EvalParams {
        suite: SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa44),
        seed: Some(seed),
        threads: 2,
        ..EvalParams::default()
    }
}

#[test]
fn every_sample_meets_its_expectations_and_digests() {
    for name in SAMPLES {
        let path = workloads_dir().join(name);
        let w = load_workload(&path).unwrap();
        let expected_digests = w.items.iter().filter(|i| i.expect_digest.is_some()).count();
        let r = evaluate_workload(&path, &fast(1)).unwrap();
        assert_eq!(r.items.len(), w.items.len(), "{name}");
        for i in &r.items {
            assert_eq!(
                i.matches_expectation,
                Some(true),
                "{name} line {} ({}): {:?} {:?}",
                i.line,
                i.id,
                i.outcome,
                i.reason
            );
            assert_ne!(
                i.digest_matches,
                Some(false),
                "{name} {}: digest {:?} expected {:?}",
                i.id,
                i.digest,
                i.expected_digest
            );
            if i.outcome == Outcome::Rejected {
                assert!(i.reason.is_some());
            }
        }
        let matched = r.items.iter().filter(|i| i.digest_matches == Some(true)).count();
        assert_eq!(matched, expected_digests, "{name}: every expect_digest line must be checked");
        assert_eq!(r.summary.expectation_mismatches, 0);
        assert_eq!(r.summary.items, r.summary.authorized + r.summary.rejected);
        assert!(r.label.contains("application-level") && r.label.contains("no quantum"));
        assert_eq!(r.disclaimer, qstate_adapters::DISCLAIMER);
        // CSV: header + one row per item.
        assert_eq!(r.to_csv().lines().count(), r.items.len() + 1);
    }
}

#[test]
fn rejection_reasons_name_the_policy_that_refused() {
    let r = evaluate_workload(workloads_dir().join("custody-mixed.jsonl"), &fast(2)).unwrap();
    let reason = |id: &str| r.items.iter().find(|i| i.id == id).unwrap().reason.clone().unwrap_or_default();
    assert!(reason("wd-medium-locked").contains("time-locked"), "{}", reason("wd-medium-locked"));
    assert!(reason("wd-medium-no-quorum").contains("quorum not reached"));
    assert!(reason("wd-not-allowlisted").contains("allowlist"));
    assert!(reason("wd-above-tiers").contains("above the largest tier"));
    assert!(reason("wd-tampered").contains("does not verify"));
    assert!(reason("wd-replay").starts_with("replay"));
    assert!(reason("settle-replay").starts_with("replay"));

    let r = evaluate_workload(workloads_dir().join("payments-small.jsonl"), &fast(3)).unwrap();
    let reason = |id: &str| r.items.iter().find(|i| i.id == id).unwrap().reason.clone().unwrap_or_default();
    assert!(reason("short-quorum").contains("threshold not met"), "{}", reason("short-quorum"));
    assert!(reason("replay-pay-1").contains("bad nonce"));
    assert!(reason("overspend").contains("insufficient balance"));
    assert!(reason("replay-pre-rotation").contains("epoch mismatch"));
    assert_eq!(r.final_keyset_epoch, 1);
}

#[test]
fn seeded_runs_are_reproducible_except_timings() {
    let path = workloads_dir().join("ethereum-eip712.jsonl");
    let a = evaluate_workload(&path, &fast(9)).unwrap();
    let b = evaluate_workload(&path, &fast(9)).unwrap();
    assert_eq!(a.initial_keyset, b.initial_keyset);
    let strip = |r: &qstate_adapters::WorkloadEvaluation| {
        r.items.iter().map(|i| (i.id.clone(), i.outcome, i.digest.clone(), i.signers.clone())).collect::<Vec<_>>()
    };
    assert_eq!(strip(&a), strip(&b));
    let c = evaluate_workload(&path, &fast(10)).unwrap();
    assert_ne!(a.initial_keyset, c.initial_keyset);
}

/// The hybrid default suite (ML-DSA-87 + SLH-DSA-SHAKE-256f) end to end. Slow in debug builds.
#[test]
#[cfg_attr(debug_assertions, ignore = "SLH-DSA signing: run with --release")]
fn payments_with_the_default_hybrid_suite() {
    let params = EvalParams { seed: Some(4), ..EvalParams::default() };
    assert_eq!(params.suite, SignatureSuite::DEFAULT);
    let r = evaluate_workload(workloads_dir().join("payments-small.jsonl"), &params).unwrap();
    assert_eq!(r.summary.expectation_mismatches, 0);
    assert_eq!(r.params.suite, "mldsa87+slh-shake-256f");
    // Three authorizations of 1 + 2 + 4627 + 49856 bytes each for a default transfer.
    let first = &r.items[0];
    assert_eq!(first.authorization_bytes, 3 * (1 + 2 + 4627 + 49856));
}

#[test]
fn schema_matches_the_rust_validator() {
    let schema: Value = serde_json::from_str(SCHEMA_JSON).unwrap();
    // Every property in the schema is a WorkloadItem field and vice versa.
    let mut item = WorkloadItem::new("bitcoin", "psbt-like");
    item.id = Some("x".into());
    item.amount = Some(1);
    item.bytes = Some(1);
    item.hex = Some("00".into());
    item.to = Some("t".into());
    item.asset = Some("a".into());
    item.signers = Some(1);
    item.wait_s = Some(1);
    item.replay_of = Some("y".into());
    item.tamper = Some(true);
    item.typed_data = Some(Value::Null);
    item.message = Some("m".into());
    item.input = Some(0);
    item.prevouts = Some(vec![]);
    item.sighash_type = Some("all".into());
    item.expect = Some(Outcome::Authorized);
    item.expect_digest = Some("00".into());
    item.note = Some("n".into());
    let fields: Vec<String> = serde_json::to_value(&item).unwrap().as_object().unwrap().keys().cloned().collect();
    let mut props: Vec<String> = schema["properties"].as_object().unwrap().keys().cloned().collect();
    let mut fields_sorted = fields.clone();
    fields_sorted.sort();
    props.sort();
    assert_eq!(fields_sorted, props);

    // Per-chain type enums equal the adapters' item types.
    let reg = Registry::builtin(&EvalParams::default()).unwrap();
    for rule in schema["allOf"].as_array().unwrap() {
        let chain = rule["if"]["properties"]["chain"]["const"].as_str().unwrap();
        let mut types: Vec<String> = rule["then"]["properties"]["type"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap().to_string())
            .collect();
        let mut ours: Vec<String> = reg.get(chain).unwrap().item_types().iter().map(|s| s.to_string()).collect();
        types.sort();
        ours.sort();
        assert_eq!(types, ours, "chain {chain}");
    }
    assert_eq!(schema["allOf"].as_array().unwrap().len(), reg.chains().len());
}

#[test]
fn validation_errors_carry_line_numbers_and_fields() {
    let text = "{\"chain\":\"bitcoin\",\"type\":\"p2wpkh\"}\n\
                {\"chain\":\"ethereum\",\"type\":\"eip712\",\"typed_data\":{\"types\":{},\"primaryType\":\"X\",\"domain\":{},\"message\":{}}}\n\
                {\"chain\":\"solana\",\"type\":\"message\",\"hex\":\"0000\"}\n\
                {\"chain\":\"custody\",\"type\":\"withdrawal\",\"amount\":1}\n\
                {\"type\":\"data\",\"bytes\":70000}\n\
                {\"chain\":\"bitcoin\",\"type\":\"psbt-like\",\"hex\":\"00\",\"input\":0,\"prevouts\":[]}\n";
    let w = parse_workload(text, "t").unwrap();
    let err = w.validate(&Registry::builtin(&EvalParams::default()).unwrap()).unwrap_err();
    let AdapterError::Workload(errs) = err else { panic!("{err}") };
    let lines: Vec<usize> = errs.iter().map(|e| e.line).collect();
    assert_eq!(lines, vec![1, 2, 3, 4, 5, 6]);
    assert!(errs[0].message.contains("`amount`"), "{}", errs[0]);
    assert!(errs[1].message.contains("EIP-712"), "{}", errs[1]);
    assert!(errs[2].message.contains("solana message"), "{}", errs[2]);
    assert!(errs[3].message.contains("`asset`") && errs[3].message.contains("`to`"), "{}", errs[3]);
    assert!(errs[4].message.contains("exceeds 65536"), "{}", errs[4]);
    assert!(errs[5].message.contains("transaction"), "{}", errs[5]);
}

/// A minimal custom chain: digests are SHA3-256 of "acme" ‖ payload; the gate releases them.
struct AcmeLedger {
    gate: PolicyGate,
}

impl ChainAdapter for AcmeLedger {
    fn chain(&self) -> &str {
        "acme-ledger"
    }
    fn integration_level(&self) -> IntegrationLevel {
        IntegrationLevel::ApplicationLevel
    }
    fn item_types(&self) -> Vec<&'static str> {
        vec!["payment"]
    }
    fn validate(&self, item: &WorkloadItem) -> Result<(), String> {
        item.require(&[("amount", item.amount.is_some())])
    }
    fn evaluate(
        &mut self,
        item: &WorkloadItem,
        signer: &mut SignerHandle<'_>,
    ) -> qstate_adapters::Result<Result<Accepted, Rejected>> {
        let digest =
            qstate::hash::sha3_256_ds("acme/payment", &[&item.amount.unwrap_or(0).to_le_bytes(), signer.label()]);
        let msg = adapter_message("acme-ledger", "payment", &digest);
        let ctx = adapter_context("acme-ledger");
        let auths = signer.authorize(&msg, &ctx)?;
        let gate = &mut self.gate;
        Ok(signer
            .verify(|ks| gate.approve(ks, &msg, &ctx, &auths))
            .map(|_| Accepted { digest_hex: Some(qstate::hash::to_hex(&digest)), detail: None }))
    }
}

#[test]
fn custom_chain_adapters_plug_in() {
    let text = "{\"chain\":\"acme-ledger\",\"type\":\"payment\",\"amount\":5,\"expect\":\"authorized\"}\n\
                {\"chain\":\"acme-ledger\",\"type\":\"payment\",\"amount\":5,\"signers\":1,\"expect\":\"rejected\"}\n\
                {\"type\":\"transfer\",\"amount\":5,\"expect\":\"authorized\"}\n";
    let w = parse_workload(text, "custom").unwrap();
    let params = fast(5);
    let mut reg = Registry::builtin(&params).unwrap();
    assert!(w.validate(&reg).is_err(), "unknown before registration");
    reg.register(Box::new(AcmeLedger { gate: PolicyGate::new() })).unwrap();
    let r = evaluate_with(&w, &params, &mut reg).unwrap();
    assert_eq!(r.summary.expectation_mismatches, 0);
    assert_eq!(r.summary.per_chain["acme-ledger"].items, 2);
    assert!(reg.register(Box::new(BadName)).is_err());
}

struct BadName;
impl ChainAdapter for BadName {
    fn chain(&self) -> &str {
        "Bad Name"
    }
    fn integration_level(&self) -> IntegrationLevel {
        IntegrationLevel::ApplicationLevel
    }
    fn item_types(&self) -> Vec<&'static str> {
        vec![]
    }
    fn validate(&self, _: &WorkloadItem) -> Result<(), String> {
        Ok(())
    }
    fn evaluate(
        &mut self,
        _: &WorkloadItem,
        _: &mut SignerHandle<'_>,
    ) -> qstate_adapters::Result<Result<Accepted, Rejected>> {
        Ok(Err(Rejected("never".into())))
    }
}

#[test]
fn items_built_in_code_and_max_items() {
    let mut a = WorkloadItem::new("solana", "transfer");
    a.amount = Some(10);
    let mut b = WorkloadItem::new("qstate", "data");
    b.bytes = Some(32);
    let r = evaluate_items(&[a.clone(), b], &fast(6)).unwrap();
    assert_eq!(r.summary.authorized, 2);
    assert_eq!(r.source, "<items>");
    let r = evaluate_items(&[a.clone(), a], &EvalParams { max_items: Some(1), ..fast(6) }).unwrap();
    assert_eq!(r.items.len(), 1);
}

#[test]
fn missing_file_is_an_io_error() {
    let e = evaluate_workload(workloads_dir().join("does-not-exist.jsonl"), &fast(1)).unwrap_err();
    assert!(matches!(e, AdapterError::Io { .. }), "{e}");
}
