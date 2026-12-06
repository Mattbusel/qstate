//! Blockchain transaction authorization walk-through.
//!
//! Alice's account is controlled by a 3-of-5 committee of independent hybrid (ML-DSA-87 +
//! SLH-DSA-SHAKE-256f) keys, one per node; Bob's by a single key. The example walks through
//! normal payments, every replay vector the ledger defends against, a mobile adversary that steals
//! keys across epochs, and a key rotation in which every node ratchets its key forward with fresh
//! entropy and erases the old one.
//!
//! Every expected outcome is asserted: the example panics if any attack is accepted or any honest
//! transaction is rejected. Timings are single-run wall-clock readings on whatever machine runs it,
//! printed for orientation only (the benchmark suite is the place for measurements).
//!
//! Run with: `cargo run --release --example blockchain_auth`

use std::time::Instant;

use qstate::chain::{AccountId, CHAIN_TX_CTX, Ledger, Payload, Receipt, Rejection, SignedTransaction, Transaction};
use qstate::hash::to_hex;
use qstate::policy::{Authorization, KeySet, KeySetTransition};
use qstate::ratchet::{NodeKeyState, RotationStatement};
use qstate::{HybridSecretKey, MasterSeed, SlhParams};
use rand::rngs::SysRng;
use rand_core::TryRng;
use zeroize::Zeroizing;

const P: SlhParams = SlhParams::Shake256f;
const CHAIN: u64 = 7001;
const OTHER_CHAIN: u64 = 7002;
const FAR: u64 = 10_000;

fn short(b: &[u8]) -> String {
    to_hex(&b[..8.min(b.len())])
}

fn step(title: &str) {
    println!("\n== {title}");
}

fn accept(label: &str, r: Result<Receipt, Rejection>) -> Receipt {
    match r {
        Ok(rc) => {
            println!(
                "  [accepted] {label}: nonce {} at height {}, signers {:?}",
                rc.nonce, rc.height, rc.approval.signers
            );
            rc
        }
        Err(e) => panic!("{label}: honest transaction rejected: {e}"),
    }
}

/// Expect a rejection of the given kind; panics if the transaction is accepted or is rejected for
/// a different reason (so a demo attack cannot "pass" because of an unrelated rule).
fn reject(label: &str, r: Result<Receipt, Rejection>, kind: fn(&Rejection) -> bool) {
    match r {
        Ok(_) => panic!("{label}: ATTACK ACCEPTED"),
        Err(e) if kind(&e) => println!("  [rejected] {label}: {e}"),
        Err(e) => panic!("{label}: rejected for an unexpected reason: {e}"),
    }
}

fn bad_nonce(e: &Rejection) -> bool {
    matches!(e, Rejection::BadNonce { .. })
}

fn unauthorized(e: &Rejection) -> bool {
    matches!(e, Rejection::Unauthorized(_))
}

fn signers<'a>(nodes: &'a [NodeKeyState], who: &[u8]) -> Vec<(u8, &'a HybridSecretKey)> {
    who.iter().map(|&i| (i, nodes[i as usize].secret_key())).collect()
}

fn pay(ledger: &Ledger, from: AccountId, to: AccountId, amount: u64, expiry_height: u64) -> Transaction {
    let acct = ledger.account(&from).expect("account exists");
    Transaction {
        chain_id: ledger.chain_id(),
        account: from,
        nonce: acct.nonce(),
        epoch: acct.epoch(),
        expiry_height,
        payload: Payload::Transfer { to, amount },
    }
}

fn balances(ledger: &Ledger, alice: AccountId, bob: AccountId) -> String {
    format!(
        "alice {} (nonce {}, epoch {}), bob {} (nonce {})",
        ledger.account(&alice).unwrap().balance(),
        ledger.account(&alice).unwrap().nonce(),
        ledger.account(&alice).unwrap().epoch(),
        ledger.account(&bob).unwrap().balance(),
        ledger.account(&bob).unwrap().nonce(),
    )
}

fn main() -> qstate::Result<()> {
    println!("qstate blockchain authorization walk-through");
    println!("hybrid = ML-DSA-87 AND {}; every authorization must pass both", P.name());

    step("1. Key generation: Alice's 3-of-5 committee, Bob's single key");
    let t0 = Instant::now();
    let mut alice_nodes: Vec<NodeKeyState> =
        (0..5).map(|_| NodeKeyState::generate(P)).collect::<qstate::Result<_>>()?;
    let bob_node = NodeKeyState::generate(P)?;
    println!("  6 hybrid key pairs from fresh OS-random seeds in {:.1?}", t0.elapsed());
    for (i, n) in alice_nodes.iter().enumerate() {
        println!("  alice node {i}: epoch {}, public key {}", n.epoch(), short(&n.fingerprint()));
    }
    let alice_ks0 = KeySet::new(0, 3, alice_nodes.iter().map(|n| n.public_key().clone()).collect())?;
    let bob_ks = KeySet::new(0, 1, vec![bob_node.public_key().clone()])?;
    println!("  alice key set: {alice_ks0:?}");
    println!(
        "  public key size {} bytes each, key set encoding {} bytes",
        qstate::keys::PUBLIC_KEY_LEN,
        alice_ks0.to_bytes().len()
    );

    step("2. Genesis");
    let mut ledger = Ledger::new(CHAIN);
    let alice = ledger.create_account(alice_ks0.clone(), 1_000)?;
    let bob = ledger.create_account(bob_ks.clone(), 100)?;
    println!("  chain {CHAIN}: alice account {alice}, bob account {bob}");
    println!("  {}", balances(&ledger, alice, bob));

    step("3. Alice pays Bob 250 (nodes 0, 2, 4 sign in parallel)");
    let tx = pay(&ledger, alice, bob, 250, FAR);
    println!("  sighash (SHAKE256, 64 B) {}..", short(&tx.sighash()));
    let t0 = Instant::now();
    let pay1 = SignedTransaction::sign(tx, &alice_ks0, &signers(&alice_nodes, &[0, 2, 4]))?;
    let sign_time = t0.elapsed();
    let t0 = Instant::now();
    ledger.validate(&pay1)?;
    let verify_time = t0.elapsed();
    println!(
        "  signed transaction: {} bytes ({} authorizations); 3 signatures in {sign_time:.1?}, threshold check in {verify_time:.1?}",
        pay1.encoded_len(),
        pay1.auths.len()
    );
    accept("payment", ledger.apply(&pay1));
    println!("  {}", balances(&ledger, alice, bob));

    step("4. Replay and forgery attempts");
    reject("same transaction submitted again", ledger.apply(&pay1), bad_nonce);

    let mut other = Ledger::new(OTHER_CHAIN);
    other.create_account(alice_ks0.clone(), 1_000)?;
    other.create_account(bob_ks.clone(), 100)?;
    reject("replay on another chain (same accounts exist there)", other.apply(&pay1), |e| {
        matches!(e, Rejection::WrongChain { .. })
    });
    let mut rewritten = pay1.clone();
    rewritten.tx.chain_id = OTHER_CHAIN;
    reject("same signatures, chain id field rewritten to the other chain", other.apply(&rewritten), unauthorized);

    let tx = pay(&ledger, alice, bob, 500, FAR);
    let two = SignedTransaction::sign(tx.clone(), &alice_ks0, &signers(&alice_nodes, &[1, 3]))?;
    reject("only 2 of the required 3 signatures", ledger.apply(&two), unauthorized);

    let mut dup = SignedTransaction::sign(tx.clone(), &alice_ks0, &signers(&alice_nodes, &[0, 1]))?;
    dup.auths.push(tx.authorize(&alice_ks0, 0, alice_nodes[0].secret_key())?);
    reject("node 0 signs twice to fake a third signer", ledger.apply(&dup), unauthorized);

    let mut tampered = SignedTransaction::sign(tx, &alice_ks0, &signers(&alice_nodes, &[0, 1, 2]))?;
    tampered.tx.payload = Payload::Transfer { to: bob, amount: 700 };
    reject("amount changed from 500 to 700 after signing", ledger.apply(&tampered), unauthorized);

    let base = ledger.account(&alice).unwrap().nonce();
    let mk = |nonce: u64, amount: u64| Transaction {
        chain_id: CHAIN,
        account: alice,
        nonce,
        epoch: 0,
        expiry_height: FAR,
        payload: Payload::Transfer { to: bob, amount },
    };
    let first = SignedTransaction::sign(mk(base, 10), &alice_ks0, &signers(&alice_nodes, &[0, 1, 2]))?;
    let second = SignedTransaction::sign(mk(base + 1, 20), &alice_ks0, &signers(&alice_nodes, &[2, 3, 4]))?;
    reject("nonce n+1 submitted before nonce n", ledger.apply(&second), bad_nonce);
    accept("nonce n", ledger.apply(&first));
    accept("nonce n+1, now in order", ledger.apply(&second));

    let height = ledger.height();
    let short_lived = SignedTransaction::sign(
        pay(&ledger, alice, bob, 5, height + 2),
        &alice_ks0,
        &signers(&alice_nodes, &[0, 3, 4]),
    )?;
    ledger.advance_height(3)?;
    let label = format!("valid through height {}, submitted at height {}", height + 2, ledger.height());
    reject(&label, ledger.apply(&short_lived), |e| matches!(e, Rejection::Expired { .. }));
    println!("  {}", balances(&ledger, alice, bob));

    step("5. Mobile adversary, epoch 0: steals the memory of nodes 0 and 1 (2 < t = 3)");
    let stolen0 = MasterSeed::from_slice(alice_nodes[0].seed().expose_secret())?;
    let stolen1 = MasterSeed::from_slice(alice_nodes[1].seed().expose_secret())?;
    let stolen_states = [NodeKeyState::new(stolen0, 0, P), NodeKeyState::new(stolen1, 0, P)];
    let theft = pay(&ledger, alice, bob, 700, FAR);
    let attempt = SignedTransaction::sign(
        theft.clone(),
        &alice_ks0,
        &[(0, stolen_states[0].secret_key()), (1, stolen_states[1].secret_key())],
    )?;
    reject("attacker signs with the 2 stolen keys", ledger.apply(&attempt), unauthorized);
    // The attacker also obtains (e.g. from a careless coordinator) a fully signed epoch-0
    // transaction for the NEXT-but-one nonce, which becomes valid as soon as the next nonce is used.
    let mut future = pay(&ledger, alice, bob, 300, FAR);
    future.nonce += 1;
    let held = SignedTransaction::sign(future, &alice_ks0, &signers(&alice_nodes, &[2, 3, 4]))?;
    println!("  attacker also holds a fully signed, unsubmitted epoch-0 transaction with nonce {}", held.tx.nonce);

    step("6. Key rotation: each node ratchets its key forward with 32 bytes of fresh OS entropy");
    let pending: Vec<_> = alice_nodes
        .iter()
        .map(|n| {
            let mut fresh = Zeroizing::new([0u8; 32]);
            SysRng.try_fill_bytes(fresh.as_mut_slice()).map_err(|_| qstate::Error::Rng)?;
            n.prepare_evolve(fresh.as_slice())
        })
        .collect::<qstate::Result<_>>()?;
    let statements: Vec<RotationStatement> = pending.iter().map(|p| *p.statement()).collect();
    for (i, st) in statements.iter().enumerate() {
        println!(
            "  node {i}: epoch {} key {} -> epoch {} key {}",
            st.from_epoch,
            short(&st.old_fingerprint),
            st.to_epoch,
            short(&st.new_fingerprint)
        );
    }
    let transition = KeySetTransition::from_rotations(
        &alice_ks0,
        &statements,
        pending.iter().map(|p| p.next_public_key().clone()).collect(),
    )?;
    let alice_ks1 = transition.new_keyset().clone();
    let rotate_tx = Transaction {
        chain_id: CHAIN,
        account: alice,
        nonce: ledger.account(&alice).unwrap().nonce(),
        epoch: 0,
        expiry_height: FAR,
        payload: Payload::RotateKeySet(transition),
    };
    let weak_rotation = SignedTransaction::sign(
        rotate_tx.clone(),
        &alice_ks0,
        &[(0, stolen_states[0].secret_key()), (1, stolen_states[1].secret_key())],
    )?;
    reject("attacker tries to rotate the keys with its 2 stolen keys", ledger.apply(&weak_rotation), unauthorized);
    // The OLD keys (still live until commit) authorize the transition.
    let rotation = SignedTransaction::sign(rotate_tx, &alice_ks0, &signers(&alice_nodes, &[1, 2, 3]))?;
    println!("  rotation transaction: {} bytes", rotation.encoded_len());
    accept("rotation signed by 3 current (epoch-0) keys", ledger.apply(&rotation));
    // Commit: every node erases its epoch-0 seed and key.
    alice_nodes = alice_nodes.into_iter().zip(pending).map(|(n, p)| n.commit(p)).collect::<qstate::Result<_>>()?;
    println!("  nodes committed; epoch-0 seeds and keys zeroized. alice key set now {alice_ks1:?}");

    step("7. Mobile adversary after the rotation");
    reject("held epoch-0 transaction submitted after the rotation", ledger.apply(&held), |e| {
        matches!(e, Rejection::EpochMismatch { .. })
    });
    let mut relabelled = held.clone();
    relabelled.tx.epoch = 1;
    reject("held transaction relabelled as epoch 1", ledger.apply(&relabelled), unauthorized);
    // The attacker ratchets its stolen epoch-0 seeds forward, but never saw the fresh entropy.
    for (i, s) in stolen_states.iter().enumerate() {
        let guess = s.prepare_evolve(b"")?;
        let real = alice_ks1.member(i as u8).unwrap().fingerprint();
        assert_ne!(guess.next_public_key().fingerprint(), real);
        println!(
            "  stolen node {i} seed ratcheted without the fresh entropy: key {} != real epoch-1 key {}",
            short(&guess.next_public_key().fingerprint()),
            short(&real)
        );
    }
    // It now also compromises node 2 at epoch 1: 2 stale (epoch-0) keys + 1 current key, 3 in total.
    let stolen2_now = NodeKeyState::new(MasterSeed::from_slice(alice_nodes[2].seed().expose_secret())?, 1, P);
    let theft1 = pay(&ledger, alice, bob, 700, FAR);
    let mut mixed =
        SignedTransaction::new(theft1.clone(), vec![theft1.authorize(&alice_ks1, 2, stolen2_now.secret_key())?]);
    // The API refuses to sign for a key set the key is not in, so the attacker builds the
    // epoch-1 authorization messages by hand and signs them with the stolen epoch-0 keys.
    assert!(theft1.authorize(&alice_ks1, 0, stolen_states[0].secret_key()).is_err());
    for (i, s) in stolen_states.iter().enumerate() {
        let msg = alice_ks1.authorization_message(i as u8, &theft1.sighash());
        mixed.auths.push(Authorization {
            signer_index: i as u8,
            sig: qstate::hybrid::sign(s.secret_key(), &msg, CHAIN_TX_CTX)?,
        });
    }
    reject("1 current key + 2 stolen epoch-0 keys", ledger.apply(&mixed), unauthorized);
    println!("  usable compromise window closed at the rotation: the adversary never held 3 keys of one epoch");

    step("8. Honest payment with the new keys (nodes 0, 3, 4)");
    let pay2 =
        SignedTransaction::sign(pay(&ledger, alice, bob, 100, FAR), &alice_ks1, &signers(&alice_nodes, &[0, 3, 4]))?;
    accept("epoch-1 payment", ledger.apply(&pay2));
    println!("  {}", balances(&ledger, alice, bob));

    step("9. A block of 5 transactions, signatures pre-verified in parallel");
    let n = ledger.account(&alice).unwrap().nonce();
    let bob_nonce = ledger.account(&bob).unwrap().nonce();
    let mk1 = |nonce: u64, amount: u64| Transaction {
        chain_id: CHAIN,
        account: alice,
        nonce,
        epoch: 1,
        expiry_height: FAR,
        payload: Payload::Transfer { to: bob, amount },
    };
    let bob_tx = Transaction {
        chain_id: CHAIN,
        account: bob,
        nonce: bob_nonce,
        epoch: 0,
        expiry_height: FAR,
        payload: Payload::Data(b"invoice #42 settled".to_vec()),
    };
    let block = vec![
        SignedTransaction::sign(mk1(n, 1), &alice_ks1, &signers(&alice_nodes, &[0, 1, 2]))?,
        SignedTransaction::sign(mk1(n + 1, 2), &alice_ks1, &signers(&alice_nodes, &[1, 2, 3]))?,
        pay2.clone(),
        SignedTransaction::sign(mk1(n + 2, 3), &alice_ks1, &signers(&alice_nodes, &[2, 3, 4]))?,
        SignedTransaction::sign(bob_tx, &bob_ks, &[(0, bob_node.secret_key())])?,
    ];
    let t0 = Instant::now();
    let results = ledger.apply_block(&block);
    println!("  block applied in {:.1?} (single run)", t0.elapsed());
    for (i, r) in results.iter().enumerate() {
        match r {
            Ok(rc) => println!("  tx {i}: accepted, {:?}", rc.effect),
            Err(e) => println!("  tx {i}: rejected, {e}"),
        }
    }
    assert_eq!(results.iter().map(|r| r.is_ok()).collect::<Vec<_>>(), vec![true, true, false, true, true]);

    step("Final state");
    println!("  {}", balances(&ledger, alice, bob));
    println!("  height {}, state root {}", ledger.height(), to_hex(&ledger.state_root()));
    assert_eq!(ledger.account(&alice).unwrap().balance(), 1_000 - 250 - 10 - 20 - 100 - 1 - 2 - 3);
    println!("\nall expected acceptances and rejections observed");
    Ok(())
}
