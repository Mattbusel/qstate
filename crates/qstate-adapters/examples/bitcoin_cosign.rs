//! Bitcoin co-signing policy, end to end with synthetic data (application level).
//!
//! A 3-of-5 qstate committee (default hybrid suite ML-DSA-87 + SLH-DSA-SHAKE-256f) gates a classical
//! secp256k1 hot key. For a synthetic P2WPKH spend (BIP-143 sighash, ECDSA) and a synthetic P2TR
//! key-path spend (BIP-341 sighash, Schnorr) the co-signer signs only after 3 members authorized the
//! exact sighash, and each sighash only once. The BIP-143 "Native P2WPKH" example is recomputed first.
//!
//! What this does NOT do: the spend is still authorized on chain by ECDSA / Schnorr over secp256k1,
//! which is not post-quantum. Bitcoin never sees the qstate signatures.
//!
//! Run: `cargo run --release -p qstate-adapters --example bitcoin_cosign`

use bitcoin::sighash::EcdsaSighashType;
use bitcoin::{Amount, ScriptBuf};
use qstate::SignatureSuite;
use qstate::hash::to_hex;
use qstate_adapters::bitcoin::{CoSigner, SpendKind, context, decode_transaction, p2wpkh_sighash, synthetic_spend};
use qstate_adapters::gate::{SeedRoot, SigningCommittee};
use qstate_adapters::workload::decode_hex;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("{}\n", qstate_adapters::DISCLAIMER);

    // 1. Conformance: BIP-143 Native P2WPKH example, input 1.
    let tx = decode_transaction(
        "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000",
    )?;
    let spk = ScriptBuf::from_bytes(decode_hex("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1")?);
    let h = p2wpkh_sighash(&tx, 1, &spk, Amount::from_sat(600_000_000), EcdsaSighashType::All)?;
    assert_eq!(to_hex(&h), "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670");
    println!("BIP-143 example sighash reproduced: {}", to_hex(&h));

    // 2. Committee and co-signer (synthetic keys from a seed).
    let committee = SigningCommittee::generate(5, 3, SignatureSuite::DEFAULT, Some(2026))?;
    let mut cosigner = CoSigner::generate(&mut SeedRoot::new(Some(2026)).stream("example-cosigner", &[]))?;
    println!(
        "committee: 3-of-5, suite {}, key set {}",
        committee.suite().id(),
        to_hex(&committee.keyset().fingerprint()[..8])
    );

    for (kind, amount) in [(SpendKind::P2wpkh, 150_000u64), (SpendKind::P2trKeyPath, 2_000_000)] {
        let spend = synthetic_spend(&cosigner, kind, amount, format!("example-{amount}").as_bytes())?;
        let req = &spend.request;
        println!("\n{:?} spend of {amount} sats, {} sighash {}", kind, kind.tag(), to_hex(&req.sighash));

        // Two approvals: the gate refuses and the classical key never signs.
        let two = committee.authorize(&[0, 1], &req.message(), &context(), b"two")?;
        let refused = cosigner.authorize_and_sign(committee.keyset(), req, &two).unwrap_err();
        println!("  2 of 3 approvals: refused ({refused})");

        // Three approvals: released, signed, verified.
        let three = committee.authorize(&[0, 2, 4], &req.message(), &context(), b"three")?;
        let (approval, sig) = cosigner.authorize_and_sign(committee.keyset(), req, &three)?;
        assert!(sig.verified);
        println!(
            "  3 of 3 approvals (members {:?}): released; classical signature verified; witness items {}",
            approval.approval.signers,
            sig.witness.len()
        );

        // The same sighash is released only once.
        let again = cosigner.authorize_and_sign(committee.keyset(), req, &three).unwrap_err();
        assert!(again.0.starts_with("replay"));
        println!("  same request again: refused ({again})");
    }
    println!("\nOn-chain authorization of these spends is still secp256k1 ECDSA / Schnorr (not post-quantum).");
    Ok(())
}
