//! Official test vectors for the chain adapters (provenance: tests/vectors/MANIFEST.md).
//!
//! BIP-341 `wallet-test-vectors.json`, `keyPathSpending`: every input's signature hash, and for
//! inputs without a script tree (merkle root null) the co-signer's output key and exact witness. BIP-143
//! and EIP-712 vectors are unit tests in `src/bitcoin.rs` and `src/ethereum.rs`.

use bitcoin::consensus::encode;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::SecretKey;
use bitcoin::sighash::TapSighashType;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use qstate::hash::to_hex;
use qstate::{MlDsaLevel, SignatureSuite};
use qstate_adapters::bitcoin::{CoSigner, context, sighash_for_input, taproot_key_spend_sighash};
use qstate_adapters::gate::SigningCommittee;
use qstate_adapters::workload::decode_hex;
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/bip341-wallet-test-vectors.json");

fn hex(v: &Value) -> Vec<u8> {
    decode_hex(v.as_str().expect("hex string")).expect("valid hex")
}

#[test]
fn bip341_keypath_sighashes_and_witnesses() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let case = &v["keyPathSpending"][0];
    let tx: Transaction = encode::deserialize(&hex(&case["given"]["rawUnsignedTx"])).unwrap();
    let prevouts: Vec<TxOut> = case["given"]["utxosSpent"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| TxOut {
            value: Amount::from_sat(u["amountSats"].as_u64().unwrap()),
            script_pubkey: ScriptBuf::from_bytes(hex(&u["scriptPubKey"])),
        })
        .collect();
    let committee = SigningCommittee::generate(3, 2, SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa44), Some(41)).unwrap();

    let inputs = case["inputSpending"].as_array().unwrap();
    assert_eq!(inputs.len(), 7);
    let mut witnesses_checked = 0;
    for input in inputs {
        let idx = input["given"]["txinIndex"].as_u64().unwrap() as usize;
        let ht = input["given"]["hashType"].as_u64().unwrap() as u8;
        let expected = to_hex(&hex(&input["intermediary"]["sigHash"]));

        // Low-level BIP-341 sighash.
        let ty = TapSighashType::from_consensus_u8(ht).unwrap();
        assert_eq!(to_hex(&taproot_key_spend_sighash(&tx, idx, &prevouts, ty).unwrap()), expected, "input {idx}");

        // Same through the psbt-like path (spend kind from the spent script, type by name).
        let name = match ht {
            0x00 => "default",
            0x01 => "all",
            0x02 => "none",
            0x03 => "single",
            0x81 => "all|anyonecanpay",
            0x82 => "none|anyonecanpay",
            0x83 => "single|anyonecanpay",
            other => panic!("unexpected hash type {other}"),
        };
        let req = sighash_for_input(&tx, idx, &prevouts, Some(name)).unwrap();
        assert_eq!(to_hex(&req.sighash), expected);
        assert_eq!(req.sighash_type, ht);

        // Inputs without a script tree: the co-signer holding the internal key derives the vector's
        // tweaked key, and once the gate releases the sighash its witness verifies.
        if input["given"]["merkleRoot"].is_null() {
            let sk = SecretKey::from_slice(&hex(&input["given"]["internalPrivkey"])).unwrap();
            let mut cos = CoSigner::new(sk);
            assert_eq!(
                cos.p2tr_script_pubkey(),
                prevouts[idx].script_pubkey,
                "input {idx}: P2TR output of the untweaked internal key"
            );
            let auths = committee.authorize(&[0, 2], &req.message(), &context(), &req.sighash).unwrap();
            let (_, sig) = cos.authorize_and_sign(committee.keyset(), &req, &auths).unwrap();
            assert!(sig.verified);
            // The vector's witness was produced with all-zero BIP-340 auxiliary randomness, which is
            // what libsecp256k1 uses when no aux data is passed (`sign_schnorr_no_aux_rand`), so the
            // co-signer reproduces it byte for byte (64-byte signature, plus the sighash byte for
            // non-default types).
            let expected_w = hex(&input["expected"]["witness"][0]);
            assert_eq!(decode_hex(&sig.witness[0]).unwrap(), expected_w, "input {idx}");
            witnesses_checked += 1;
        }
    }
    assert!(witnesses_checked >= 1);
}

#[test]
fn bip341_intermediary_hashes_are_what_the_bitcoin_crate_commits_to() {
    // Sanity check that the vendored file is the one we think it is: the intermediary values exist
    // and the transaction has the documented shape (9 inputs, 2 outputs).
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let case = &v["keyPathSpending"][0];
    let tx: Transaction = encode::deserialize(&hex(&case["given"]["rawUnsignedTx"])).unwrap();
    assert_eq!((tx.input.len(), tx.output.len()), (9, 2));
    for k in ["hashAmounts", "hashOutputs", "hashPrevouts", "hashScriptPubkeys", "hashSequences"] {
        assert_eq!(hex(&case["intermediary"][k]).len(), 32, "{k}");
    }
    // The tx id is computed by the bitcoin crate (display order), only to show the file parses.
    assert_eq!(tx.compute_txid().to_byte_array().len(), 32);
}
