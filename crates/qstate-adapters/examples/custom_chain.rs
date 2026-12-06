//! Plug a custom chain into the evaluation hook: implement `ChainAdapter`, register it, and run a
//! workload whose lines say `"chain": "acme-ledger"` next to built-in chains.
//!
//! The toy "acme-ledger" signs SHA3-256 digests of its own canonical payment encoding; replace
//! `payment_digest` with your chain's real signing digest. Integration level stays application-level:
//! the qstate quorum gates the request off chain.
//!
//! Run: `cargo run --release -p qstate-adapters --example custom_chain`

use std::collections::HashSet;

use qstate::hash::{sha3_256_ds, to_hex};
use qstate::{MlDsaLevel, SignatureSuite};
use qstate_adapters::eval::{SignerHandle, evaluate_with};
use qstate_adapters::gate::{PolicyGate, adapter_context, adapter_message};
use qstate_adapters::workload::{WorkloadItem, parse_workload};
use qstate_adapters::{Accepted, ChainAdapter, EvalParams, IntegrationLevel, Registry, Rejected};

/// A custom chain with its own replay rule: every payment carries a unique `id`.
struct AcmeLedger {
    gate: PolicyGate,
    seen: HashSet<String>,
}

fn payment_digest(item: &WorkloadItem) -> [u8; 32] {
    let to = item.to.as_deref().unwrap_or("");
    sha3_256_ds(
        "acme-ledger/payment",
        &[item.label().as_bytes(), to.as_bytes(), &item.amount.unwrap_or(0).to_le_bytes()],
    )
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
        item.require(&[("amount", item.amount.is_some()), ("to", item.to.is_some())])?;
        item.forbid(&[("hex", item.hex.is_some()), ("typed_data", item.typed_data.is_some())])
    }

    fn evaluate(
        &mut self,
        item: &WorkloadItem,
        signer: &mut SignerHandle<'_>,
    ) -> qstate_adapters::Result<Result<Accepted, Rejected>> {
        if !self.seen.insert(item.to.clone().unwrap_or_default() + &item.label()) {
            return Ok(Err(Rejected("duplicate payment".into())));
        }
        let digest = payment_digest(item);
        let msg = adapter_message("acme-ledger", "payment", &digest);
        let ctx = adapter_context("acme-ledger");
        let auths = signer.authorize(&msg, &ctx)?; // timed as signing; honours `signers` and `tamper`
        let gate = &mut self.gate;
        let verdict = signer.verify(|keyset| gate.approve(keyset, &msg, &ctx, &auths)); // timed as verification
        Ok(verdict.map(|_| Accepted {
            digest_hex: Some(to_hex(&digest)),
            detail: Some("released to the acme signer".into()),
        }))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("{}\n", qstate_adapters::DISCLAIMER);
    let workload = parse_workload(
        r#"{"id":"acme-1","chain":"acme-ledger","type":"payment","amount":120,"to":"vendor-7","expect":"authorized"}
{"id":"acme-2","chain":"acme-ledger","type":"payment","amount":99,"to":"vendor-8","signers":2,"expect":"rejected"}
{"id":"acme-3","chain":"acme-ledger","type":"payment","amount":5,"to":"vendor-9","tamper":true,"expect":"rejected"}
{"id":"native-1","type":"transfer","amount":10,"expect":"authorized"}
"#,
        "inline",
    )?;
    let params =
        EvalParams { suite: SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa65), seed: Some(7), ..EvalParams::default() };
    let mut registry = Registry::builtin(&params)?;
    registry.register(Box::new(AcmeLedger { gate: PolicyGate::new(), seen: HashSet::new() }))?;
    let r = evaluate_with(&workload, &params, &mut registry)?;
    for i in &r.items {
        println!("{:<9} {:<12} {:<10} {}", i.id, i.chain, i.outcome.as_str(), i.reason.as_deref().unwrap_or(""));
    }
    assert_eq!(r.summary.expectation_mismatches, 0);
    println!("\nexpectation mismatches: 0 (chains: {:?})", r.summary.per_chain.keys().collect::<Vec<_>>());
    Ok(())
}
