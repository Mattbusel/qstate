//! Ethereum: EIP-712 and EIP-191 digests authorized off chain by a qstate quorum (application level).
//!
//! Computes the EIP-712 "Mail" example digest (checked against the EIP's reference values), has a
//! 3-of-5 committee authorize it, and shows the policy gate refusing short quorums, replays and
//! digests of different typed data. The released digest would then go to the existing ECDSA signer
//! (an EOA, an MPC signer, or the co-signing service of a smart account): the chain itself still
//! verifies only ECDSA.
//!
//! Run: `cargo run --release -p qstate-adapters --example ethereum_eip712`

use qstate::SignatureSuite;
use qstate::hash::to_hex;
use qstate_adapters::ethereum::{TypedData, context, personal_message_hash};
use qstate_adapters::gate::{PolicyGate, SigningCommittee, adapter_message};
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("{}\n", qstate_adapters::DISCLAIMER);
    let mail = json!({
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}
            ],
            "Person": [{"name": "name", "type": "string"}, {"name": "wallet", "type": "address"}],
            "Mail": [{"name": "from", "type": "Person"}, {"name": "to", "type": "Person"}, {"name": "contents", "type": "string"}]
        },
        "primaryType": "Mail",
        "domain": {"name": "Ether Mail", "version": "1", "chainId": 1, "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"},
        "message": {
            "from": {"name": "Cow", "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
            "to": {"name": "Bob", "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},
            "contents": "Hello, Bob!"
        }
    });
    let td = TypedData::from_value(&mail)?;
    println!("encodeType(Mail) = {}", td.encode_type("Mail")?);
    let digest = td.digest()?;
    assert_eq!(to_hex(&digest), "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
    println!("EIP-712 digest    = 0x{} (matches the EIP's reference)", to_hex(&digest));

    let committee = SigningCommittee::generate(5, 3, SignatureSuite::DEFAULT, Some(712))?;
    let mut gate = PolicyGate::new();
    let ctx = context();
    let msg = adapter_message("ethereum", "eip712-digest", &digest);

    let short = committee.authorize(&[1, 3], &msg, &ctx, b"short")?;
    let r = gate.approve(committee.keyset(), &msg, &ctx, &short).unwrap_err();
    println!("2 of 3 approvals: refused ({r})");

    let auths = committee.authorize(&[0, 1, 3], &msg, &ctx, b"ok")?;
    let ok = gate.approve(committee.keyset(), &msg, &ctx, &auths)?;
    println!("3 of 3 approvals: released (members {:?}, request {})", ok.approval.signers, &ok.request_hash[..16]);
    assert!(gate.approve(committee.keyset(), &msg, &ctx, &auths).is_err());
    println!("same digest again: refused (released once)");

    // The approvals do not carry over to different typed data.
    let mut other = mail.clone();
    other["message"]["contents"] = json!("Hello, Mallory!");
    let other_digest = TypedData::from_value(&other)?.digest()?;
    let other_msg = adapter_message("ethereum", "eip712-digest", &other_digest);
    assert!(gate.approve(committee.keyset(), &other_msg, &ctx, &auths).is_err());
    println!("approvals presented for different typed data: refused");

    // EIP-191 personal_sign digest (ethers v6.17.0 documentation value).
    let h = personal_message_hash(b"Hello World");
    assert_eq!(to_hex(&h), "a1de988600a42c4b4ab089b619297c17d53cffae5d5120d82d8a92d0bb3b78f2");
    println!("EIP-191 personal_sign(\"Hello World\") = 0x{}", to_hex(&h));

    println!(
        "\nOn chain, Ethereum still verifies ECDSA only. ML-DSA precompiles exist only as draft proposals \
(EIP-8051, EIP-8355); signatures here are {} bytes per member.",
        qstate::HybridSignature::encoded_len(SignatureSuite::DEFAULT)
    );
    Ok(())
}
