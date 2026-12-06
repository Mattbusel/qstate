//! t-of-n authorization with independent post-quantum keys (native Rust integration example).
//!
//! A 3-of-5 `KeySet`: three members authorize a message, the strict verifier accepts exactly that,
//! and refuses t - 1 authorizations, a duplicated signer, an invalid extra authorization, another
//! message, and the same authorizations under the next key set epoch. The rayon verifier gives the
//! same verdicts. This is a policy threshold (t full signatures), not a threshold signature scheme.
//!
//! Run: `cargo run --release --example threshold_authorization`

use qstate::policy::{self, KeySet, KeySetTransition, TRANSITION_CTX};
use qstate::{Error, HybridSecretKey, SignatureSuite, parallel};

fn main() -> qstate::Result<()> {
    let suite = SignatureSuite::DEFAULT;
    let sks = (0..5).map(|_| HybridSecretKey::generate(suite)).collect::<qstate::Result<Vec<_>>>()?;
    let keyset = KeySet::new(0, 3, sks.iter().map(|k| k.public_key().clone()).collect())?;
    let ctx = b"qstate/example/threshold";
    let msg = b"release 250 units to cold-storage-1 (synthetic)";
    println!("key set: 3-of-5, suite {}, epoch {}", suite.id(), keyset.epoch());

    let auths = [0u8, 2, 4]
        .iter()
        .map(|&i| keyset.authorize(i, &sks[usize::from(i)], msg, ctx))
        .collect::<qstate::Result<Vec<_>>>()?;
    let approval = policy::verify_threshold(&keyset, msg, ctx, &auths)?;
    assert_eq!(approval.signers, vec![0, 2, 4]);
    assert_eq!(parallel::verify_threshold(&keyset, msg, ctx, &auths)?, approval);
    println!("members 0, 2, 4: approved (sequential and parallel verifiers agree)");

    let short = policy::verify_threshold(&keyset, msg, ctx, &auths[..2]);
    assert!(matches!(short, Err(Error::ThresholdNotMet { need: 3, got: 2 })));
    println!("2 authorizations: {}", short.unwrap_err());

    let dup = vec![auths[0].clone(), auths[0].clone(), auths[1].clone()];
    println!("duplicated signer: {}", policy::verify_threshold(&keyset, msg, ctx, &dup).unwrap_err());

    let mut with_junk = auths.clone();
    with_junk.push(keyset.authorize(1, &sks[1], b"something else", ctx)?);
    println!(
        "valid quorum plus one invalid extra (strict): {}",
        policy::verify_threshold(&keyset, msg, ctx, &with_junk).unwrap_err()
    );
    assert!(policy::verify_threshold(&keyset, b"release 9999 units", ctx, &auths).is_err());
    println!("same authorizations, other message: rejected");

    // A key set rotation (same members, next epoch) needs t current authorizations, and the old
    // authorizations do not carry over: they are bound to the key set's epoch and fingerprint.
    let transition = KeySetTransition::new(&keyset, 3, keyset.members().to_vec())?;
    let tr_auths = [1u8, 3, 4]
        .iter()
        .map(|&i| keyset.authorize(i, &sks[usize::from(i)], &transition.signing_message(), TRANSITION_CTX))
        .collect::<qstate::Result<Vec<_>>>()?;
    let next = keyset.apply_transition(&transition, &tr_auths)?;
    assert!(policy::verify_threshold(&next, msg, ctx, &auths).is_err());
    println!("key set epoch {} (same members): the epoch-0 authorizations are rejected", next.epoch());
    Ok(())
}
