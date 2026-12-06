//! Solana: a legacy transfer message authorized by a qstate quorum before the Ed25519 signer signs
//! it (application level), and why on-chain post-quantum verification does not fit today.
//!
//! Run: `cargo run --release -p qstate-adapters --example solana_message`

use qstate::hash::sha3_256_ds;
use qstate::{MlDsaLevel, SignatureSuite, SlhDsaParams};
use qstate_adapters::gate::{PolicyGate, SigningCommittee, adapter_message};
use qstate_adapters::solana::{
    DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT, ED25519_SIGNATURE_LEN, LegacyMessage, MAX_COMPUTE_UNIT_LIMIT,
    PACKET_DATA_SIZE, context, fits_in_one_transaction, system_transfer, transaction_size,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("{}\n", qstate_adapters::DISCLAIMER);
    let payer = sha3_256_ds("example/solana-payer", &[]);
    let payee = sha3_256_ds("example/solana-payee", &[]);
    let blockhash = sha3_256_ds("example/solana-blockhash", &[]);
    let msg = system_transfer(payer, payee, 1_500_000_000, blockhash);
    let bytes = msg.serialize()?;
    assert_eq!(LegacyMessage::parse(&bytes)?, msg);
    println!(
        "legacy System Program transfer: {} message bytes, {}-byte transaction with one Ed25519 signature (limit {PACKET_DATA_SIZE})",
        bytes.len(),
        transaction_size(bytes.len(), 1, ED25519_SIGNATURE_LEN)
    );

    let committee = SigningCommittee::generate(5, 3, SignatureSuite::DEFAULT, Some(1232))?;
    let mut gate = PolicyGate::new();
    let to_sign = adapter_message("solana", "legacy-message", &bytes);
    let auths = committee.authorize(&[2, 3, 4], &to_sign, &context(), b"sol")?;
    let ok = gate.approve(committee.keyset(), &to_sign, &context(), &auths)?;
    println!("3 of 5 approvals: message released to the Ed25519 signer (members {:?})", ok.approval.signers);

    // A one-lamport change is a different message: the approvals do not carry over.
    let altered = system_transfer(payer, payee, 1_500_000_001, blockhash).serialize()?;
    let altered_msg = adapter_message("solana", "legacy-message", &altered);
    assert!(gate.approve(committee.keyset(), &altered_msg, &context(), &auths).is_err());
    println!("altered amount: refused");
    assert!(gate.approve(committee.keyset(), &to_sign, &context(), &auths).is_err());
    println!("same message again: refused (released once)");

    println!("\nOn-chain verification of qstate signatures (requires a consensus/runtime change):");
    for (name, len) in [
        ("ML-DSA-44", MlDsaLevel::MlDsa44.signature_len()),
        ("ML-DSA-87", MlDsaLevel::MlDsa87.signature_len()),
        ("SLH-DSA-SHAKE-128s", SlhDsaParams::Shake128s.signature_len()),
        ("SLH-DSA-SHAKE-256f", SlhDsaParams::Shake256f.signature_len()),
    ] {
        let fits = fits_in_one_transaction(0, len);
        assert!(!fits);
        println!("  {name:<20} signature {len:>6} bytes: fits in one {PACKET_DATA_SIZE}-byte transaction? {fits}");
    }
    println!(
        "  compute budget: at most {MAX_COMPUTE_UNIT_LIMIT} CU per transaction, {DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT} CU per instruction by default; \
the CU cost of ML-DSA / SLH-DSA verification was not measured here."
    );
    Ok(())
}
