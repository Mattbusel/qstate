//! Embedding the qstate ledger in an application (native Rust integration example).
//!
//! A treasury account controlled by a 2-of-3 key set pays a 1-of-1 account. A block of
//! transactions is applied with `Ledger::apply_block` (parallel pre-verification, sequential
//! application); replays and stale epochs are rejected with structured reasons; the key set rotates
//! through a `RotateKeySet` transaction. For the long walk-through (every replay vector, a mobile
//! adversary) see `examples/blockchain_auth.rs`.
//!
//! Run: `cargo run --release --example ledger_integration`

use qstate::chain::{Ledger, Payload, Rejection, SignedTransaction, Transaction};
use qstate::hash::to_hex;
use qstate::policy::{KeySet, KeySetTransition};
use qstate::ratchet::NodeKeyState;
use qstate::{HybridSecretKey, SignatureSuite};

fn main() -> qstate::Result<()> {
    let suite = SignatureSuite::DEFAULT;
    let nodes = (0..3).map(|_| NodeKeyState::generate(suite)).collect::<qstate::Result<Vec<_>>>()?;
    let treasury_keys = KeySet::new(0, 2, nodes.iter().map(|n| n.public_key().clone()).collect())?;
    let payee_key = HybridSecretKey::generate(suite)?;

    let mut ledger = Ledger::new(42);
    let treasury = ledger.create_account(treasury_keys.clone(), 1_000_000).map_err(qstate::Error::from)?;
    let payee = ledger
        .create_account(KeySet::new(0, 1, vec![payee_key.public_key().clone()])?, 0)
        .map_err(qstate::Error::from)?;
    println!("chain 42: treasury {treasury} (2-of-3), payee {payee} (1-of-1)");

    let tx = |nonce: u64, epoch: u64, payload: Payload| Transaction {
        chain_id: 42,
        account: treasury,
        nonce,
        epoch,
        expiry_height: 100,
        payload,
    };
    let sign = |t: Transaction, ks: &KeySet, who: &[usize], keys: &[NodeKeyState]| {
        let signers: Vec<(u8, &HybridSecretKey)> = who.iter().map(|&i| (i as u8, keys[i].secret_key())).collect();
        SignedTransaction::sign(t, ks, &signers)
    };

    // A block: two payments, a data record, and a replay of the first payment.
    let pay1 = sign(tx(0, 0, Payload::Transfer { to: payee, amount: 250 }), &treasury_keys, &[0, 1], &nodes)?;
    let pay2 = sign(tx(1, 0, Payload::Transfer { to: payee, amount: 750 }), &treasury_keys, &[1, 2], &nodes)?;
    let memo = sign(tx(2, 0, Payload::Data(b"invoice 7 (synthetic)".to_vec())), &treasury_keys, &[0, 2], &nodes)?;
    let results = ledger.apply_block(&[pay1.clone(), pay2, memo, pay1.clone()]);
    for (i, r) in results.iter().enumerate() {
        match r {
            Ok(receipt) => {
                println!("  tx {i}: applied at height {}, txid {}", receipt.height, to_hex(&receipt.txid[..8]))
            }
            Err(e) => println!("  tx {i}: rejected ({e})"),
        }
    }
    assert!(results[..3].iter().all(Result::is_ok));
    assert!(matches!(results[3], Err(Rejection::BadNonce { .. })));
    assert_eq!(ledger.account(&payee).unwrap().balance(), 1_000);
    println!(
        "payee balance {}, state root {}",
        ledger.account(&payee).unwrap().balance(),
        to_hex(&ledger.state_root()[..8])
    );

    // One signature is not enough.
    let lone = sign(tx(3, 0, Payload::Transfer { to: payee, amount: 1 }), &treasury_keys, &[2], &nodes)?;
    println!("1 of 2 signatures: rejected ({})", ledger.apply(&lone).unwrap_err());

    // A transaction signed now, under epoch 0, but submitted only after the rotation below.
    let late = sign(tx(4, 0, Payload::Transfer { to: payee, amount: 1 }), &treasury_keys, &[0, 1], &nodes)?;

    // Rotate: every node ratchets its key; t current keys sign the RotateKeySet transaction.
    let mut statements = Vec::new();
    let mut pending = Vec::new();
    for n in &nodes {
        let p = n.prepare_evolve(b"synthetic fresh entropy (use the OS RNG in practice)")?;
        statements.push(*p.statement());
        pending.push(p);
    }
    let new_keys = pending.iter().map(|p| p.next_public_key().clone()).collect();
    let transition = KeySetTransition::from_rotations(&treasury_keys, &statements, new_keys)?;
    let rotate = sign(tx(3, 0, Payload::RotateKeySet(transition.clone())), &treasury_keys, &[0, 2], &nodes)?;
    ledger.apply(&rotate).map_err(qstate::Error::from)?;
    let nodes: Vec<NodeKeyState> =
        nodes.into_iter().zip(pending).map(|(n, p)| n.commit(p)).collect::<qstate::Result<_>>()?;
    let new_set = transition.new_keyset().clone();
    println!("rotated to key set epoch {} ({})", new_set.epoch(), to_hex(&new_set.fingerprint()[..8]));

    // Epoch-0 transactions are now stale; epoch-1 keys work.
    let stale = ledger.apply(&late).unwrap_err();
    assert!(matches!(stale, Rejection::EpochMismatch { .. }));
    println!("transaction signed under epoch 0, submitted after the rotation: rejected ({stale})");
    let fresh = sign(tx(4, 1, Payload::Transfer { to: payee, amount: 5 }), &new_set, &[1, 2], &nodes)?;
    ledger.apply(&fresh).map_err(qstate::Error::from)?;
    assert_eq!(ledger.account(&payee).unwrap().balance(), 1_005);
    println!("epoch-1 payment applied; payee balance {}", ledger.account(&payee).unwrap().balance());
    Ok(())
}
