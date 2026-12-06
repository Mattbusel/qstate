use proptest::prelude::*;

use super::*;
use crate::Error;
use crate::keys::{HybridSecretKey, MasterSeed, SlhParams};
use crate::policy::Authorization;
use crate::policy::{KeySet, KeySetTransition};
use crate::suite::{MlDsaLevel, SignatureSuite, SlhDsaParams};

const CHAIN: u64 = 7;
const OTHER_CHAIN: u64 = 8;
const FAR: u64 = 1_000;

fn key(b: u8) -> HybridSecretKey {
    HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [b; 32]), SlhParams::Shake256f)
}

fn keyset(epoch: u64, t: u8, keys: &[HybridSecretKey]) -> KeySet {
    KeySet::new(epoch, t, keys.iter().map(|k| k.public_key().clone()).collect()).unwrap()
}

/// Alice: 2-of-3 (seeds 1..=3), balance 1000. Bob: 1-of-1 (seed 9), balance 50.
struct Fx {
    ledger: Ledger,
    alice_keys: Vec<HybridSecretKey>,
    alice_ks: KeySet,
    alice: AccountId,
    bob_keys: Vec<HybridSecretKey>,
    bob_ks: KeySet,
    bob: AccountId,
}

fn genesis(chain_id: u64) -> Fx {
    let alice_keys: Vec<_> = (1..=3).map(key).collect();
    let bob_keys = vec![key(9)];
    let alice_ks = keyset(0, 2, &alice_keys);
    let bob_ks = keyset(0, 1, &bob_keys);
    let mut ledger = Ledger::new(chain_id);
    let alice = ledger.create_account(alice_ks.clone(), 1000).unwrap();
    let bob = ledger.create_account(bob_ks.clone(), 50).unwrap();
    Fx { ledger, alice_keys, alice_ks, alice, bob_keys, bob_ks, bob }
}

fn sign(tx: Transaction, ks: &KeySet, keys: &[HybridSecretKey], who: &[u8]) -> SignedTransaction {
    let signers: Vec<(u8, &HybridSecretKey)> = who.iter().map(|&i| (i, &keys[i as usize])).collect();
    SignedTransaction::sign(tx, ks, &signers).unwrap()
}

fn transfer(fx: &Fx, nonce: u64, epoch: u64, amount: u64, expiry: u64) -> Transaction {
    Transaction {
        chain_id: fx.ledger.chain_id(),
        account: fx.alice,
        nonce,
        epoch,
        expiry_height: expiry,
        payload: Payload::Transfer { to: fx.bob, amount },
    }
}

fn balances(fx: &Fx) -> (u64, u64) {
    (fx.ledger.account(&fx.alice).unwrap().balance(), fx.ledger.account(&fx.bob).unwrap().balance())
}

#[test]
fn transfer_applies() {
    let mut fx = genesis(CHAIN);
    let stx = sign(transfer(&fx, 0, 0, 100, FAR), &fx.alice_ks, &fx.alice_keys, &[0, 2]);
    let root_before = fx.ledger.state_root();
    let r = fx.ledger.apply(&stx).unwrap();
    assert_eq!(r.approval.signers, vec![0, 2]);
    assert_eq!(r.effect, Effect::Transferred { to: fx.bob, amount: 100 });
    assert_eq!(r.txid, stx.tx.txid());
    assert_eq!(balances(&fx), (900, 150));
    assert_eq!(fx.ledger.account(&fx.alice).unwrap().nonce(), 1);
    assert_ne!(fx.ledger.state_root(), root_before);
    // Bob (1-of-1) pays back.
    let back = Transaction {
        chain_id: CHAIN,
        account: fx.bob,
        nonce: 0,
        epoch: 0,
        expiry_height: FAR,
        payload: Payload::Transfer { to: fx.alice, amount: 30 },
    };
    fx.ledger.apply(&sign(back, &fx.bob_ks, &fx.bob_keys, &[0])).unwrap();
    assert_eq!(balances(&fx), (930, 120));
}

#[test]
fn replay_same_tx_twice_rejected() {
    let mut fx = genesis(CHAIN);
    let stx = sign(transfer(&fx, 0, 0, 100, FAR), &fx.alice_ks, &fx.alice_keys, &[0, 1]);
    fx.ledger.apply(&stx).unwrap();
    let root = fx.ledger.state_root();
    assert_eq!(fx.ledger.apply(&stx).unwrap_err(), Rejection::BadNonce { expected: 1, found: 0 });
    // Also inside a block, and a block containing the same transaction twice.
    let results = fx.ledger.apply_block(std::slice::from_ref(&stx));
    assert_eq!(results[0], Err(Rejection::BadNonce { expected: 1, found: 0 }));
    let fresh = sign(transfer(&fx, 1, 0, 5, FAR), &fx.alice_ks, &fx.alice_keys, &[1, 2]);
    let results = fx.ledger.apply_block(&[fresh.clone(), fresh]);
    assert!(results[0].is_ok());
    assert_eq!(results[1], Err(Rejection::BadNonce { expected: 2, found: 1 }));
    assert_eq!(balances(&fx), (895, 155));
    assert_ne!(fx.ledger.state_root(), root);
}

#[test]
fn cross_chain_replay_rejected() {
    let mut a = genesis(CHAIN);
    let mut b = genesis(OTHER_CHAIN);
    assert_eq!(a.alice, b.alice, "same genesis key set gives the same account id on both chains");
    let stx = sign(transfer(&a, 0, 0, 100, FAR), &a.alice_ks, &a.alice_keys, &[0, 1]);
    assert_eq!(b.ledger.apply(&stx).unwrap_err(), Rejection::WrongChain { expected: OTHER_CHAIN, found: CHAIN });
    // Rewriting the chain id field breaks the signatures (the sighash binds chain_id).
    let mut rewritten = stx.clone();
    rewritten.tx.chain_id = OTHER_CHAIN;
    assert!(matches!(b.ledger.apply(&rewritten), Err(Rejection::Unauthorized(_))));
    assert_eq!(balances(&b), (1000, 50));
    // The original still works on its own chain, and a transaction signed for chain 8 works there.
    a.ledger.apply(&stx).unwrap();
    let for_b = sign(transfer(&b, 0, 0, 1, FAR), &b.alice_ks, &b.alice_keys, &[0, 1]);
    b.ledger.apply(&for_b).unwrap();
    assert_ne!(stx.tx.sighash(), for_b.tx.sighash());
}

/// Rotate Alice from key set epoch 0 (seeds 1..=3) to epoch 1 (seeds 11..=13), signed by `who`.
fn rotation(fx: &Fx, nonce: u64, who: &[u8]) -> (SignedTransaction, Vec<HybridSecretKey>, KeySet) {
    let new_keys: Vec<_> = (11..=13).map(key).collect();
    let t = KeySetTransition::new(&fx.alice_ks, 2, new_keys.iter().map(|k| k.public_key().clone()).collect()).unwrap();
    let new_ks = t.new_keyset().clone();
    let tx = Transaction {
        chain_id: fx.ledger.chain_id(),
        account: fx.alice,
        nonce,
        epoch: fx.alice_ks.epoch(),
        expiry_height: FAR,
        payload: Payload::RotateKeySet(t),
    };
    (sign(tx, &fx.alice_ks, &fx.alice_keys, who), new_keys, new_ks)
}

#[test]
fn old_epoch_tx_rejected_after_rotation() {
    let mut fx = genesis(CHAIN);
    // Signed before the rotation, held back by an attacker.
    let held = sign(transfer(&fx, 1, 0, 400, FAR), &fx.alice_ks, &fx.alice_keys, &[0, 1]);
    let (rot, new_keys, new_ks) = rotation(&fx, 0, &[0, 2]);
    let r = fx.ledger.apply(&rot).unwrap();
    assert_eq!(r.effect, Effect::KeySetRotated { from_epoch: 0, to_epoch: 1, new_fingerprint: new_ks.fingerprint() });
    let acct = fx.ledger.account(&fx.alice).unwrap();
    assert_eq!((acct.epoch(), acct.nonce()), (1, 1));
    assert_eq!(acct.keyset(), &new_ks);

    // 1. The held transaction now fails the epoch rule.
    assert_eq!(fx.ledger.apply(&held).unwrap_err(), Rejection::EpochMismatch { current: 1, found: 0 });
    // 2. Relabelling it as epoch 1 breaks its signatures.
    let mut relabelled = held.clone();
    relabelled.tx.epoch = 1;
    assert!(matches!(fx.ledger.apply(&relabelled), Err(Rejection::Unauthorized(_))));
    // 3. The old keys (as if stolen before erasure) cannot sign a fresh epoch-1 transaction.
    let fresh = transfer(&fx, 1, 1, 400, FAR);
    let forged = SignedTransaction::new(
        fresh.clone(),
        (0u8..2)
            .map(|i| crate::policy::Authorization {
                signer_index: i,
                sig: crate::hybrid::sign(
                    &fx.alice_keys[i as usize],
                    &new_ks.authorization_message(i, &fresh.sighash()),
                    CHAIN_TX_CTX,
                )
                .unwrap(),
            })
            .collect(),
    );
    assert!(matches!(fx.ledger.apply(&forged), Err(Rejection::Unauthorized(_))));
    // And the API refuses to let an old key sign for the new key set at all.
    assert!(fresh.authorize(&new_ks, 0, &fx.alice_keys[0]).is_err());
    assert_eq!(balances(&fx), (1000, 50));
    // 4. The new keys work.
    fx.ledger.apply(&sign(fresh, &new_ks, &new_keys, &[1, 2])).unwrap();
    assert_eq!(balances(&fx), (600, 450));
}

#[test]
fn rotation_by_fewer_than_t_rejected() {
    let mut fx = genesis(CHAIN);
    let (rot, _, _) = rotation(&fx, 0, &[1]);
    assert_eq!(fx.ledger.apply(&rot).unwrap_err(), Rejection::Unauthorized(Error::ThresholdNotMet { need: 2, got: 1 }));
    // One member signing twice is still one member.
    let mut doubled = rot.clone();
    doubled.auths.push(rot.tx.authorize(&fx.alice_ks, 1, &fx.alice_keys[1]).unwrap());
    assert!(matches!(fx.ledger.apply(&doubled), Err(Rejection::Unauthorized(Error::Policy(_)))));
    assert_eq!(fx.ledger.account(&fx.alice).unwrap().keyset(), &fx.alice_ks);
    assert_eq!(fx.ledger.account(&fx.alice).unwrap().nonce(), 0);
}

#[test]
fn rotation_from_wrong_keyset_rejected() {
    let mut fx = genesis(CHAIN);
    // A transition prepared for Bob's key set, smuggled into Alice's transaction.
    let t = KeySetTransition::new(&fx.bob_ks, 1, vec![key(40).public_key().clone()]).unwrap();
    let tx = Transaction {
        chain_id: CHAIN,
        account: fx.alice,
        nonce: 0,
        epoch: 0,
        expiry_height: FAR,
        payload: Payload::RotateKeySet(t),
    };
    let stx = sign(tx, &fx.alice_ks, &fx.alice_keys, &[0, 1]);
    assert!(matches!(fx.ledger.apply(&stx), Err(Rejection::InvalidTransition(Error::Policy(_)))));
    // Applying a rotation twice: the second one starts from a retired epoch.
    let (rot, _, _) = rotation(&fx, 0, &[0, 1]);
    fx.ledger.apply(&rot).unwrap();
    let mut again = rot.clone();
    again.tx.nonce = 1;
    assert!(matches!(fx.ledger.apply(&again), Err(Rejection::EpochMismatch { current: 1, found: 0 })));
}

#[test]
fn expired_tx_rejected() {
    let mut fx = genesis(CHAIN);
    let stx = sign(transfer(&fx, 0, 0, 10, 5), &fx.alice_ks, &fx.alice_keys, &[0, 1]);
    fx.ledger.advance_height(6).unwrap();
    assert_eq!(fx.ledger.apply(&stx).unwrap_err(), Rejection::Expired { expiry_height: 5, height: 6 });
    // Boundary: valid at exactly its expiry height.
    let mut at_edge = genesis(CHAIN);
    at_edge.ledger.advance_height(5).unwrap();
    let r = at_edge.ledger.apply(&stx).unwrap();
    assert_eq!(r.height, 5);
}

#[test]
fn reordered_nonce_rejected() {
    let mut fx = genesis(CHAIN);
    let n0 = sign(transfer(&fx, 0, 0, 1, FAR), &fx.alice_ks, &fx.alice_keys, &[0, 1]);
    let n1 = sign(transfer(&fx, 1, 0, 2, FAR), &fx.alice_ks, &fx.alice_keys, &[1, 2]);
    assert_eq!(fx.ledger.apply(&n1).unwrap_err(), Rejection::BadNonce { expected: 0, found: 1 });
    fx.ledger.apply(&n0).unwrap();
    fx.ledger.apply(&n1).unwrap();
    assert_eq!(fx.ledger.apply(&n0).unwrap_err(), Rejection::BadNonce { expected: 2, found: 0 });
    // A gap is also refused (nonces are exactly sequential).
    let n5 = sign(transfer(&fx, 5, 0, 1, FAR), &fx.alice_ks, &fx.alice_keys, &[0, 2]);
    assert_eq!(fx.ledger.apply(&n5).unwrap_err(), Rejection::BadNonce { expected: 2, found: 5 });
    assert_eq!(balances(&fx), (997, 53));
}

#[test]
fn tampering_and_threshold_failures_change_nothing() {
    let mut fx = genesis(CHAIN);
    let good = sign(transfer(&fx, 0, 0, 100, FAR), &fx.alice_ks, &fx.alice_keys, &[0, 1]);
    let root = fx.ledger.state_root();
    for field in 0..4 {
        let mut bad = good.clone();
        match field {
            0 => bad.tx.payload = Payload::Transfer { to: fx.bob, amount: 999 },
            1 => bad.tx.expiry_height += 1,
            2 => bad.tx.payload = Payload::Transfer { to: fx.alice, amount: 100 },
            _ => bad.auths[1].sig.slh_dsa[0] ^= 1,
        }
        assert!(matches!(fx.ledger.apply(&bad), Err(Rejection::Unauthorized(_))), "field {field}");
    }
    let mut short = good.clone();
    short.auths.pop();
    assert_eq!(
        fx.ledger.apply(&short).unwrap_err(),
        Rejection::Unauthorized(Error::ThresholdNotMet { need: 2, got: 1 })
    );
    let mut dup = good.clone();
    dup.auths[1] = dup.auths[0].clone();
    assert!(matches!(fx.ledger.apply(&dup), Err(Rejection::Unauthorized(Error::Policy(_)))));
    // Bob's key cannot authorize Alice's account.
    let mut foreign = good.clone();
    foreign.auths[1] = good.tx.authorize(&fx.bob_ks, 0, &fx.bob_keys[0]).unwrap();
    assert!(matches!(fx.ledger.apply(&foreign), Err(Rejection::Unauthorized(_))));
    assert_eq!(fx.ledger.state_root(), root);
    fx.ledger.apply(&good).unwrap();
}

/// Regression for the review finding "strict threshold verification + unsigned authorization list":
/// appending one junk authorization keeps the `txid` but not the `wtxid`; the ledger rejects the junk
/// variant without changing state and the honest variant still applies afterwards.
#[test]
fn junk_authorization_keeps_txid_but_not_wtxid() {
    use crate::hybrid::HybridSignature;
    use crate::keys::{ML_DSA_87_SIG_LEN, SLH_SHAKE_256F_SIG_LEN};
    let mut fx = genesis(CHAIN);
    let tx = Transaction {
        chain_id: CHAIN,
        account: fx.alice,
        nonce: 0,
        epoch: 0,
        expiry_height: FAR,
        payload: Payload::Data(b"hello".to_vec()),
    };
    let good = sign(tx, &fx.alice_ks, &fx.alice_keys, &[0, 1]);
    let mut poisoned = good.clone();
    poisoned.auths.push(Authorization {
        signer_index: 2,
        sig: HybridSignature {
            suite: SignatureSuite::DEFAULT,
            ml_dsa: vec![0; ML_DSA_87_SIG_LEN],
            slh_dsa: vec![0; SLH_SHAKE_256F_SIG_LEN],
        },
    });
    assert_eq!(poisoned.tx.txid(), good.tx.txid());
    assert_ne!(poisoned.wtxid(), good.wtxid());
    assert_eq!(SignedTransaction::from_bytes(&good.to_bytes()).unwrap().wtxid(), good.wtxid());
    assert!(fx.ledger.validate(&good).is_ok());
    let root = fx.ledger.state_root();
    assert!(fx.ledger.validate(&poisoned).is_err());
    assert!(fx.ledger.apply(&poisoned).is_err());
    assert_eq!(fx.ledger.state_root(), root);
    fx.ledger.apply(&good).unwrap();
    assert!(fx.ledger.apply(&good).is_err(), "replay of the applied variant");
}

#[test]
fn payload_rules() {
    let mut fx = genesis(CHAIN);
    let too_much = sign(transfer(&fx, 0, 0, 1001, FAR), &fx.alice_ks, &fx.alice_keys, &[0, 1]);
    assert_eq!(fx.ledger.apply(&too_much).unwrap_err(), Rejection::InsufficientBalance { balance: 1000, needed: 1001 });
    let nobody = AccountId([0xAB; 32]);
    let mut tx = transfer(&fx, 0, 0, 1, FAR);
    tx.payload = Payload::Transfer { to: nobody, amount: 1 };
    assert_eq!(fx.ledger.check(&tx).unwrap_err(), Rejection::UnknownRecipient(nobody));
    let mut tx = transfer(&fx, 0, 0, 1, FAR);
    tx.account = nobody;
    assert_eq!(fx.ledger.check(&tx).unwrap_err(), Rejection::UnknownAccount(nobody));
    // Self-transfer and data payloads only bump the nonce.
    let mut tx = transfer(&fx, 0, 0, 1000, FAR);
    tx.payload = Payload::Transfer { to: fx.alice, amount: 1000 };
    fx.ledger.apply(&sign(tx, &fx.alice_ks, &fx.alice_keys, &[0, 1])).unwrap();
    let mut tx = transfer(&fx, 1, 0, 0, FAR);
    tx.payload = Payload::Data(b"anchor: sha3 of a document".to_vec());
    let r = fx.ledger.apply(&sign(tx, &fx.alice_ks, &fx.alice_keys, &[1, 2])).unwrap();
    assert_eq!(r.effect, Effect::DataRecorded { len: 26 });
    assert_eq!(balances(&fx), (1000, 50));
    let mut tx = transfer(&fx, 2, 0, 0, FAR);
    tx.payload = Payload::Data(vec![0; MAX_DATA_LEN + 1]);
    assert_eq!(fx.ledger.check(&tx).unwrap_err(), Rejection::InvalidPayload("data payload too long"));
    // Genesis account ids are unique.
    assert_eq!(fx.ledger.create_account(fx.alice_ks.clone(), 1), Err(Rejection::AccountExists(fx.alice)));
    // Rejections convert into the crate error.
    let e: Error = Rejection::Overflow.into();
    assert!(matches!(e, Error::Ledger(_)));
}

#[test]
fn block_matches_sequential_application() {
    let fx = genesis(CHAIN);
    let (rot, new_keys, new_ks) = rotation(&fx, 1, &[1, 2]);
    let txs = vec![
        sign(transfer(&fx, 0, 0, 10, FAR), &fx.alice_ks, &fx.alice_keys, &[0, 1]), // ok
        sign(transfer(&fx, 0, 0, 20, FAR), &fx.alice_ks, &fx.alice_keys, &[0, 2]), // nonce reused
        rot,                                                                       // ok: rotate to epoch 1
        sign(transfer(&fx, 2, 0, 30, FAR), &fx.alice_ks, &fx.alice_keys, &[0, 1]), // stale epoch
        sign(transfer(&fx, 2, 1, 40, FAR), &new_ks, &new_keys, &[0, 2]),           // ok: new keys
        sign(transfer(&fx, 3, 1, 50, 0), &new_ks, &new_keys, &[0, 1]),             // ok at height 0
    ];
    let mut seq = genesis(CHAIN).ledger;
    let seq_results: Vec<_> = txs.iter().map(|t| seq.apply(t)).collect();
    seq.advance_height(1).unwrap();
    let mut blk = genesis(CHAIN).ledger;
    let blk_results = blk.apply_block(&txs);
    assert_eq!(seq_results, blk_results);
    assert_eq!(seq.state_root(), blk.state_root());
    let oks: Vec<bool> = blk_results.iter().map(|r| r.is_ok()).collect();
    assert_eq!(oks, vec![true, false, true, false, true, true]);
    assert_eq!(blk.height(), 1);
    assert_eq!(blk.account(&fx.alice).unwrap().balance(), 1000 - 10 - 40 - 50);
    // The height moved past the last transaction's expiry: replaying it as a fresh block fails.
    let again = blk.apply_block(&txs[5..]);
    assert_eq!(again[0], Err(Rejection::Expired { expiry_height: 0, height: 1 }));
}

#[test]
fn sighash_binds_every_field() {
    let fx = genesis(CHAIN);
    let base = transfer(&fx, 3, 2, 100, 50);
    let h = base.sighash();
    let variants: Vec<Transaction> = vec![
        Transaction { chain_id: 8, ..base.clone() },
        Transaction { account: fx.bob, ..base.clone() },
        Transaction { nonce: 4, ..base.clone() },
        Transaction { epoch: 3, ..base.clone() },
        Transaction { expiry_height: 51, ..base.clone() },
        Transaction { payload: Payload::Transfer { to: fx.alice, amount: 100 }, ..base.clone() },
        Transaction { payload: Payload::Transfer { to: fx.bob, amount: 101 }, ..base.clone() },
        Transaction { payload: Payload::Data(vec![]), ..base.clone() },
    ];
    for (i, v) in variants.iter().enumerate() {
        assert_ne!(v.sighash(), h, "variant {i}");
        assert_ne!(v.txid(), base.txid(), "variant {i}");
    }
    assert_eq!(base.sighash(), transfer(&fx, 3, 2, 100, 50).sighash());
    assert_eq!(h.len(), SIGHASH_LEN);
}

#[test]
fn encodings_roundtrip_and_are_strict() {
    let fx = genesis(CHAIN);
    let (rot, _, _) = rotation(&fx, 0, &[0, 1]);
    let mut data_tx = transfer(&fx, 0, 0, 0, FAR);
    data_tx.payload = Payload::Data(vec![1, 2, 3]);
    for tx in [transfer(&fx, 1, 2, 3, 4), data_tx, rot.tx.clone()] {
        let b = tx.to_bytes();
        assert_eq!(Transaction::from_bytes(&b).unwrap(), tx);
        let mut long = b.clone();
        long.push(0);
        assert!(Transaction::from_bytes(&long).is_err());
        assert!(Transaction::from_bytes(&b[..b.len() - 1]).is_err());
        let mut bad_version = b.clone();
        bad_version[0] = 9;
        assert!(Transaction::from_bytes(&bad_version).is_err());
        // Payload tag sits right after the 65-byte header.
        let mut bad_tag = b.clone();
        bad_tag[1 + 8 + 32 + 8 + 8 + 8] = 0x7F;
        assert!(Transaction::from_bytes(&bad_tag).is_err());
    }
    let sb = rot.to_bytes();
    assert_eq!(sb.len(), rot.encoded_len());
    assert_eq!(SignedTransaction::from_bytes(&sb).unwrap(), rot);
    let mut long = sb.clone();
    long.push(0);
    assert!(SignedTransaction::from_bytes(&long).is_err());
    assert!(SignedTransaction::from_bytes(&sb[..sb.len() - 1]).is_err());
    assert!(SignedTransaction::from_bytes(&[]).is_err());
    // A decoded signed transaction still applies.
    let mut fresh = genesis(CHAIN);
    fresh.ledger.apply(&SignedTransaction::from_bytes(&sb).unwrap()).unwrap();
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn transaction_decoding_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = Transaction::from_bytes(&bytes);
        let _ = SignedTransaction::from_bytes(&bytes);
    }

    #[test]
    fn transfer_and_data_roundtrip(
        chain_id in any::<u64>(), account in any::<[u8; 32]>(), nonce in any::<u64>(), epoch in any::<u64>(),
        expiry in any::<u64>(), to in any::<[u8; 32]>(), amount in any::<u64>(),
        data in proptest::collection::vec(any::<u8>(), 0..64), is_data in any::<bool>(),
    ) {
        let payload = if is_data { Payload::Data(data) } else { Payload::Transfer { to: AccountId(to), amount } };
        let tx = Transaction { chain_id, account: AccountId(account), nonce, epoch, expiry_height: expiry, payload };
        let b = tx.to_bytes();
        prop_assert_eq!(Transaction::from_bytes(&b).unwrap(), tx.clone());
        let stx = SignedTransaction::new(tx, vec![]);
        prop_assert_eq!(SignedTransaction::from_bytes(&stx.to_bytes()).unwrap(), stx);
    }

    #[test]
    fn mutated_encoding_never_decodes_to_the_same_bytes(
        idx in any::<prop::sample::Index>(), flip in 1u8..=255,
    ) {
        // Flipping any byte of a canonical encoding either fails to decode or decodes to a
        // transaction whose re-encoding is the mutated bytes (canonical: one value, one encoding).
        let tx = Transaction {
            chain_id: 7, account: AccountId([1; 32]), nonce: 2, epoch: 3, expiry_height: 4,
            payload: Payload::Data(vec![5, 6, 7]),
        };
        let mut b = tx.to_bytes();
        let i = idx.index(b.len());
        b[i] ^= flip;
        if let Ok(decoded) = Transaction::from_bytes(&b) {
            prop_assert_eq!(decoded.to_bytes(), b);
            prop_assert_ne!(decoded, tx);
        }
    }
}

/// The ledger is suite-agnostic: accounts controlled by single-algorithm key sets transfer and
/// rotate, and an authorization made by a key of another suite (same seed, shared ML-DSA key) is
/// rejected without changing state.
#[test]
fn single_algorithm_accounts_transfer_and_rotate() {
    for suite in [SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa65), SignatureSuite::SlhDsaOnly(SlhDsaParams::Shake128f)] {
        let keys: Vec<HybridSecretKey> =
            (40..43).map(|b| HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [b; 32]), suite)).collect();
        let ks = keyset(0, 2, &keys);
        let bob_ks = keyset(0, 1, &[key(49)]);
        let mut ledger = Ledger::new(CHAIN);
        let acct = ledger.create_account(ks.clone(), 500).unwrap();
        let bob = ledger.create_account(bob_ks, 0).unwrap();
        let tx = Transaction {
            chain_id: CHAIN,
            account: acct,
            nonce: 0,
            epoch: 0,
            expiry_height: FAR,
            payload: Payload::Transfer { to: bob, amount: 25 },
        };
        let stx = sign(tx.clone(), &ks, &keys, &[0, 2]);
        assert!(stx.auths.iter().all(|a| a.sig.suite == suite));
        assert_eq!(SignedTransaction::from_bytes(&stx.to_bytes()).unwrap(), stx);
        assert_eq!(stx.encoded_len(), stx.to_bytes().len());

        // A hybrid key sharing member 0's key half (same seed) cannot stand in for it: neither its
        // signature as is, nor with the other half stripped and the suite relabelled.
        let twin_suite = match suite {
            SignatureSuite::MlDsaOnly(l) => SignatureSuite::Hybrid { ml_dsa: l, slh_dsa: SlhDsaParams::Shake256f },
            SignatureSuite::SlhDsaOnly(p) => SignatureSuite::Hybrid { ml_dsa: MlDsaLevel::MlDsa87, slh_dsa: p },
            SignatureSuite::Hybrid { .. } => unreachable!(),
        };
        let twin = HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [40; 32]), twin_suite);
        let mut twin_sig =
            crate::hybrid::sign(&twin, &ks.authorization_message(0, &tx.sighash()), CHAIN_TX_CTX).unwrap();
        let as_is = Authorization { signer_index: 0, sig: twin_sig.clone() };
        if suite.ml_dsa().is_some() {
            twin_sig.slh_dsa.clear();
        } else {
            twin_sig.ml_dsa.clear();
        }
        twin_sig.suite = suite;
        let stripped = Authorization { signer_index: 0, sig: twin_sig };
        let member2 = tx.authorize(&ks, 2, &keys[2]).unwrap();
        let root = ledger.state_root();
        for forged in [as_is, stripped] {
            let stx = SignedTransaction::new(tx.clone(), vec![forged, member2.clone()]);
            assert!(matches!(ledger.apply(&stx), Err(Rejection::Unauthorized(_))));
            assert_eq!(ledger.state_root(), root);
        }

        ledger.apply(&stx).unwrap();
        assert_eq!(ledger.account(&bob).unwrap().balance(), 25);

        // Rotate to evolved keys of the same suite.
        let new_keys: Vec<HybridSecretKey> =
            (50..53).map(|b| HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [b; 32]), suite)).collect();
        let transition =
            KeySetTransition::new(&ks, 2, new_keys.iter().map(|k| k.public_key().clone()).collect()).unwrap();
        let rot = Transaction {
            chain_id: CHAIN,
            account: acct,
            nonce: 1,
            epoch: 0,
            expiry_height: FAR,
            payload: Payload::RotateKeySet(transition),
        };
        let srot = sign(rot, &ks, &keys, &[1, 2]);
        assert_eq!(SignedTransaction::from_bytes(&srot.to_bytes()).unwrap(), srot);
        ledger.apply(&srot).unwrap();
        assert_eq!(ledger.account(&acct).unwrap().keyset().suite(), Some(suite));
        assert_eq!(ledger.account(&acct).unwrap().epoch(), 1);
    }
}

#[test]
fn size_limits_fit_every_suite() {
    let suites = SignatureSuite::list_all();
    let max_sig = suites.iter().map(|s| s.encoded_signature_len()).max().unwrap();
    assert_eq!(max_sig, 2 + 4627 + 49856);
    assert!(max_sig <= MAX_SIG_LEN);
    // A 255-member rotation of the largest public keys, plus generous room for every header.
    let max_pk = suites.iter().map(|s| s.encoded_public_key_len()).max().unwrap();
    assert_eq!(max_pk, crate::keys::PUBLIC_KEY_LEN);
    assert!(255 * max_pk + 1024 <= MAX_TX_LEN);
}
