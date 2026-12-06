//! Property-based tests over qstate's public API.
//!
//! Run in release mode (SLH-DSA signing is very slow in debug builds):
//! `cargo test --release --test properties`.
//!
//! Coverage:
//! * Shamir: round trip for random `1 <= t <= n <= 20` and secret lengths, `t - 1` shares refused,
//!   a corrupted share among `t + 1` detected, share encoding round trip.
//! * Proactive refresh: the secret is invariant over a random number of rounds, shares move.
//! * Cross-epoch mixes (raw API): `t` distinct shares from at least two epochs never reconstruct the
//!   secret, with the checked API (epoch mismatch), the unchecked one (wrong value) and after
//!   relabelling the epoch tags (wrong value, or `InconsistentShares` with an extra share).
//! * Hybrid ML-DSA-87 + SLH-DSA: sign/verify round trip and single-bit tamper rejection of the
//!   message, the context, each signature half and the encoded signature (few cases: signing is
//!   slow).
//! * Signature suites: for every one of the 51 suites, random public keys and signatures of the exact
//!   length decode, round-trip, and never verify; mutated ones never panic a decoder.
//! * Encodings: `decode(encode(x)) == x` for transactions and signed transactions; every public
//!   decoder (transaction, signed transaction, hybrid signature, public key, share, refresh
//!   contribution, key set, key set transition, rotation statement, authorization) never panics on
//!   arbitrary or mutated bytes, and anything it accepts re-encodes to exactly the input. Purely
//!   arbitrary inputs (up to 4095 bytes) only reach the length checks of the long encodings (hybrid
//!   signature 34-54 KB, authorization, public key, key set), so those also get a valid header plus an
//!   arbitrary body of exactly the expected length, which reaches the inner ML-DSA and SLH-DSA
//!   parsing and verification. These are the same decoders as the `fuzz/` targets, so they stay
//!   exercised where cargo-fuzz is not available.

use std::sync::OnceLock;

use proptest::prelude::*;
use proptest::sample::{Index, subsequence};
use rand::rngs::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};
use subtle::ConstantTimeEq;

use qstate::chain::{AccountId, Payload, SignedTransaction, Transaction};
use qstate::hash::sha3_256_ds;
use qstate::hybrid::{self, HybridSignature, SIGNATURE_VERSION};
use qstate::keys::{
    HybridPublicKey, HybridSecretKey, ML_DSA_87_SIG_LEN, MasterSeed, PUBLIC_KEY_LEN, PUBLIC_KEY_VERSION, SlhParams,
};
use qstate::policy::{Authorization, KEYSET_VERSION, KeySet, KeySetTransition};
use qstate::proactive::{Committee, ZeroShare};
use qstate::ratchet::RotationStatement;
use qstate::shamir::{self, Params, Share};
use qstate::{Error, SignatureSuite};

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

/// Deterministic key pool: four SLH-DSA-SHAKE-256f keys and two 256s keys, each from its own seed
/// (distinct seeds, so no two members share an ML-DSA key).
fn pool() -> &'static [HybridSecretKey] {
    static POOL: OnceLock<Vec<HybridSecretKey>> = OnceLock::new();
    POOL.get_or_init(|| {
        (0u8..6)
            .map(|i| {
                let mut bytes = [0xA0 ^ i; 32];
                bytes[0] = i;
                let seed = MasterSeed::from_bytes(&mut bytes);
                let params = if i < 4 { SlhParams::Shake256f } else { SlhParams::Shake256s };
                HybridSecretKey::from_seed(&seed, params)
            })
            .collect()
    })
}

fn pool_pk(i: usize) -> HybridPublicKey {
    pool()[i].public_key().clone()
}

/// Per-(dealer, epoch) refresh randomness derived from one test seed.
fn dealer_rng(seed: [u8; 32]) -> impl Fn(u8, u64) -> ChaCha20Rng + Sync {
    move |dealer, epoch| {
        ChaCha20Rng::from_seed(sha3_256_ds("test-dealer-rng", &[&seed, &[dealer], &epoch.to_le_bytes()]))
    }
}

/// `(t, n, picked indices)` with `t_min <= t <= n <= n_max` and `t` distinct indices from `1..=n`
/// in random order.
fn threshold_and_subset(t_min: u8, n_max: u8) -> impl Strategy<Value = (u8, u8, Vec<u8>)> {
    (t_min..=n_max).prop_flat_map(move |n| {
        (t_min..=n).prop_flat_map(move |t| {
            (Just(t), Just(n), subsequence((1..=n).collect::<Vec<u8>>(), t as usize).prop_shuffle())
        })
    })
}

fn flip_bit(bytes: &mut [u8], bit: usize) {
    bytes[bit / 8] ^= 1 << (bit % 8);
}

// ---------------------------------------------------------------------------------------------
// Shamir and proactive refresh
// ---------------------------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn shamir_round_trip(
        (t, n, picked) in threshold_and_subset(1, 20),
        secret in prop::collection::vec(any::<u8>(), 1..=96),
        seed in any::<[u8; 32]>(),
    ) {
        let params = Params::new(t, n).unwrap();
        let shares = shamir::split(&secret, &params, &mut ChaCha20Rng::from_seed(seed)).unwrap();
        prop_assert_eq!(shares.len(), n as usize);

        let subset: Vec<&Share> = picked.iter().map(|&i| &shares[i as usize - 1]).collect();
        let got = shamir::reconstruct(&subset).unwrap();
        prop_assert_eq!(got.as_slice(), &secret[..]);
        // All n shares: the n - t extra shares are checked against the interpolated polynomial.
        let got = shamir::reconstruct(&shares).unwrap();
        prop_assert_eq!(got.as_slice(), &secret[..]);
        if t > 1 {
            let short = shamir::reconstruct(&subset[..t as usize - 1]);
            prop_assert!(matches!(short, Err(Error::NotEnoughShares { .. })), "t - 1 shares: {:?}", short);
        }
        for s in &shares {
            let decoded = Share::from_bytes(&s.to_bytes()).unwrap();
            prop_assert!(bool::from(decoded.ct_eq(s)));
        }
    }

    #[test]
    fn corrupted_share_among_t_plus_one_is_detected(
        (t, n, picked) in threshold_and_subset(1, 19).prop_filter("need n > t", |(t, n, _)| n > t),
        secret in prop::collection::vec(any::<u8>(), 1..=64),
        seed in any::<[u8; 32]>(),
        victim in any::<Index>(),
        byte in any::<Index>(),
        delta in 1u8..=255,
    ) {
        let params = Params::new(t, n).unwrap();
        let shares = shamir::split(&secret, &params, &mut ChaCha20Rng::from_seed(seed)).unwrap();
        // t picked shares plus one more index not among them.
        let extra = (1..=n).find(|i| !picked.contains(i)).unwrap();
        let mut set: Vec<Share> = picked.iter().chain([&extra]).map(|&i| shares[i as usize - 1].clone()).collect();
        let v = victim.index(set.len());
        let s = &set[v];
        let mut data = s.expose_data().to_vec();
        let k = byte.index(data.len());
        data[k] ^= delta;
        set[v] = Share::new(s.index(), s.threshold(), s.epoch(), data).unwrap();
        prop_assert_eq!(shamir::reconstruct(&set), Err(Error::InconsistentShares));
    }

    #[test]
    fn refresh_preserves_secret(
        (t, n, picked) in threshold_and_subset(1, 20),
        secret in prop::collection::vec(any::<u8>(), 1..=64),
        rounds in 0u64..=12,
        seed in any::<[u8; 32]>(),
    ) {
        let params = Params::new(t, n).unwrap();
        let mut committee = Committee::deal(&secret, params, &mut ChaCha20Rng::from_seed(seed)).unwrap();
        let initial: Vec<Share> = committee.shares().to_vec();
        for r in 1..=rounds {
            prop_assert_eq!(committee.refresh_round_with(dealer_rng(seed)).unwrap(), r);
        }
        prop_assert_eq!(committee.epoch(), rounds);
        prop_assert!(committee.verify_integrity());
        let got = committee.reconstruct(&picked).unwrap();
        prop_assert_eq!(got.as_slice(), &secret[..]);
        // With t >= 2 every refresh moves every share to a fresh point. A 16-byte share keeps its
        // value only with probability 2^-128, so the check is not flaky.
        if t >= 2 && rounds >= 1 && secret.len() >= 16 {
            for (old, new) in initial.iter().zip(committee.shares()) {
                prop_assert_ne!(old.expose_data(), new.expose_data());
            }
        }
    }

    #[test]
    fn cross_epoch_mixes_never_reconstruct(
        (t, n, picked) in threshold_and_subset(2, 12),
        secret in prop::collection::vec(any::<u8>(), 16..=48),
        rounds in 1usize..=6,
        seed in any::<[u8; 32]>(),
        epoch_picks in prop::collection::vec(any::<Index>(), 12),
        extra_epoch in any::<Index>(),
    ) {
        let params = Params::new(t, n).unwrap();
        let mut committee = Committee::deal(&secret, params, &mut ChaCha20Rng::from_seed(seed)).unwrap();
        // history[e] = every share at epoch e (what an adversary copying nodes could hold).
        let mut history: Vec<Vec<Share>> = vec![committee.shares().to_vec()];
        for _ in 0..rounds {
            committee.refresh_round_with(dealer_rng(seed)).unwrap();
            history.push(committee.shares().to_vec());
        }
        let mut epochs: Vec<usize> = (0..t as usize).map(|i| epoch_picks[i].index(rounds + 1)).collect();
        if epochs.iter().all(|&e| e == epochs[0]) {
            epochs[0] = (epochs[0] + 1) % (rounds + 1);
        }
        let mix: Vec<&Share> = picked.iter().zip(&epochs).map(|(&i, &e)| &history[e][i as usize - 1]).collect();

        // Checked API refuses the mix outright.
        let checked = shamir::reconstruct(&mix);
        prop_assert!(matches!(checked, Err(Error::EpochMismatch { .. })), "checked: {:?}", checked);
        // The adversary's raw interpolation yields a value unrelated to the secret (it equals the
        // secret with probability 2^-(8 * len) <= 2^-128).
        let raw = shamir::reconstruct_unchecked(&mix).unwrap();
        prop_assert_ne!(raw.as_slice(), &secret[..]);
        // Relabelling the epoch tags gets past the checked API's tag check, not past the math.
        let relabelled: Vec<Share> = mix
            .iter()
            .map(|s| Share::new(s.index(), s.threshold(), 99, s.expose_data().to_vec()).unwrap())
            .collect();
        let fooled = shamir::reconstruct(&relabelled).unwrap();
        prop_assert_ne!(fooled.as_slice(), &secret[..]);
        // With one more (relabelled) share the checked API detects the inconsistency.
        if let Some(extra) = (1..=n).find(|i| !picked.contains(i)) {
            let e = extra_epoch.index(rounds + 1);
            let s = &history[e][extra as usize - 1];
            let mut plus = relabelled.clone();
            plus.push(Share::new(s.index(), s.threshold(), 99, s.expose_data().to_vec()).unwrap());
            prop_assert_eq!(shamir::reconstruct(&plus), Err(Error::InconsistentShares));
        }
        // Positive control: the same indices within any single epoch do reconstruct, so the
        // failures above come from mixing epochs, not from the attack code.
        for snapshot in &history {
            let same: Vec<&Share> = picked.iter().map(|&i| &snapshot[i as usize - 1]).collect();
            let got = shamir::reconstruct_unchecked(&same).unwrap();
            prop_assert_eq!(got.as_slice(), &secret[..]);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Hybrid signatures
// ---------------------------------------------------------------------------------------------

fn check_hybrid(
    key: usize,
    other: usize,
    msg: &[u8],
    ctx: &[u8],
    rng_seed: [u8; 32],
    bits: &[Index; 5],
) -> Result<(), TestCaseError> {
    let sk = &pool()[key];
    let pk = sk.public_key();
    let suite = sk.suite();
    let sig = hybrid::sign_with_rng(sk, msg, ctx, &mut ChaCha20Rng::from_seed(rng_seed)).unwrap();
    prop_assert_eq!(sig.suite, suite);
    prop_assert_eq!(sig.ml_dsa.len(), ML_DSA_87_SIG_LEN);
    prop_assert_eq!(sig.slh_dsa.len(), suite.slh_dsa_signature_len());
    prop_assert!(hybrid::verify(pk, msg, ctx, &sig));

    let encoded = sig.to_bytes();
    prop_assert_eq!(encoded.len(), HybridSignature::encoded_len(suite));
    prop_assert_eq!(&HybridSignature::from_bytes(&encoded).unwrap(), &sig);

    // Another key never accepts it.
    prop_assert!(!hybrid::verify(&pool_pk(other), msg, ctx, &sig));

    // One flipped message bit (or one appended byte for the empty message): both halves fail,
    // because both algorithms sign the same bound message.
    let mut m2 = msg.to_vec();
    if m2.is_empty() {
        m2.push(0);
    } else {
        let len = m2.len() * 8;
        flip_bit(&mut m2, bits[0].index(len));
    }
    let r = hybrid::verify_report(pk, &m2, ctx, &sig);
    prop_assert!(!r.ml_dsa && !r.slh_dsa, "message tamper: {:?}", r);

    // One flipped context bit (or one appended byte).
    let mut c2 = ctx.to_vec();
    if c2.is_empty() {
        c2.push(0);
    } else {
        let len = c2.len() * 8;
        flip_bit(&mut c2, bits[1].index(len));
    }
    let r = hybrid::verify_report(pk, msg, &c2, &sig);
    prop_assert!(!r.ml_dsa && !r.slh_dsa, "context tamper: {:?}", r);

    // One flipped bit in the ML-DSA half: that half fails, the SLH-DSA half still verifies, the
    // hybrid verdict is false.
    let mut s2 = sig.clone();
    flip_bit(&mut s2.ml_dsa, bits[2].index(ML_DSA_87_SIG_LEN * 8));
    let r = hybrid::verify_report(pk, msg, ctx, &s2);
    prop_assert!(!r.ml_dsa && r.slh_dsa && !r.valid(), "ML-DSA half tamper: {:?}", r);

    // One flipped bit in the SLH-DSA half.
    let mut s3 = sig.clone();
    let slh_bits = s3.slh_dsa.len() * 8;
    flip_bit(&mut s3.slh_dsa, bits[3].index(slh_bits));
    let r = hybrid::verify_report(pk, msg, ctx, &s3);
    prop_assert!(r.ml_dsa && !r.slh_dsa && !r.valid(), "SLH-DSA half tamper: {:?}", r);

    // One flipped bit anywhere in the encoding (header included): decoding fails or the result
    // does not verify.
    let mut e2 = encoded.clone();
    flip_bit(&mut e2, bits[4].index(encoded.len() * 8));
    if let Ok(decoded) = HybridSignature::from_bytes(&e2) {
        prop_assert!(!hybrid::verify(pk, msg, ctx, &decoded));
    }
    Ok(())
}

proptest! {
    // About 0.1 s per SLH-DSA-SHAKE-256f signature in release mode; 8 cases.
    #![proptest_config(ProptestConfig::with_cases(8))]

    #[test]
    fn hybrid_256f_round_trip_and_tamper(
        key in 0usize..4,
        msg in prop::collection::vec(any::<u8>(), 0..512),
        ctx in prop::collection::vec(any::<u8>(), 0..=64),
        rng_seed in any::<[u8; 32]>(),
        bits in any::<[Index; 5]>(),
    ) {
        check_hybrid(key, (key + 1) % 4, &msg, &ctx, rng_seed, &bits)?;
    }
}

proptest! {
    // SLH-DSA-SHAKE-256s signing is far slower; 2 cases.
    #![proptest_config(ProptestConfig::with_cases(2))]

    #[test]
    fn hybrid_256s_round_trip_and_tamper(
        key in 4usize..6,
        msg in prop::collection::vec(any::<u8>(), 0..256),
        ctx in prop::collection::vec(any::<u8>(), 0..=32),
        rng_seed in any::<[u8; 32]>(),
        bits in any::<[Index; 5]>(),
    ) {
        check_hybrid(key, if key == 4 { 5 } else { 4 }, &msg, &ctx, rng_seed, &bits)?;
    }
}

// ---------------------------------------------------------------------------------------------
// Chain encodings
// ---------------------------------------------------------------------------------------------

fn arb_transition() -> impl Strategy<Value = KeySetTransition> {
    let members = || subsequence((0..6usize).collect::<Vec<_>>(), 1..=4).prop_shuffle();
    (0u64..u64::MAX, members(), members(), any::<Index>(), any::<Index>()).prop_map(|(epoch, cur, new, t1, t2)| {
        let current =
            KeySet::new(epoch, t1.index(cur.len()) as u8 + 1, cur.iter().map(|&i| pool_pk(i)).collect()).unwrap();
        KeySetTransition::new(&current, t2.index(new.len()) as u8 + 1, new.iter().map(|&i| pool_pk(i)).collect())
            .unwrap()
    })
}

fn arb_payload() -> impl Strategy<Value = Payload> {
    prop_oneof![
        (any::<[u8; 32]>(), any::<u64>()).prop_map(|(to, amount)| Payload::Transfer { to: AccountId(to), amount }),
        prop::collection::vec(any::<u8>(), 0..=2048).prop_map(Payload::Data),
        arb_transition().prop_map(Payload::RotateKeySet),
    ]
}

fn arb_tx() -> impl Strategy<Value = Transaction> {
    (any::<u64>(), any::<[u8; 32]>(), any::<u64>(), any::<u64>(), any::<u64>(), arb_payload()).prop_map(
        |(chain_id, account, nonce, epoch, expiry_height, payload)| Transaction {
            chain_id,
            account: AccountId(account),
            nonce,
            epoch,
            expiry_height,
            payload,
        },
    )
}

/// Structurally valid but cryptographically meaningless signatures (random bytes of the exact
/// lengths): enough for encoding tests, which never verify.
fn junk_sig(suite: impl Into<SignatureSuite>, seed: u64) -> HybridSignature {
    let suite = suite.into();
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let mut ml_dsa = vec![0u8; suite.ml_dsa_signature_len()];
    let mut slh_dsa = vec![0u8; suite.slh_dsa_signature_len()];
    rng.fill_bytes(&mut ml_dsa);
    rng.fill_bytes(&mut slh_dsa);
    HybridSignature { suite, ml_dsa, slh_dsa }
}

fn arb_signed_tx() -> impl Strategy<Value = SignedTransaction> {
    let auth = (any::<u8>(), any::<bool>(), any::<u64>()).prop_map(|(signer_index, small, seed)| Authorization {
        signer_index,
        sig: junk_sig(if small { SlhParams::Shake256s } else { SlhParams::Shake256f }, seed),
    });
    (arb_tx(), prop::collection::vec(auth, 0..=3)).prop_map(|(tx, auths)| SignedTransaction::new(tx, auths))
}

/// A byte-level mutation of a valid encoding (what a fuzzer does first).
#[derive(Clone, Debug)]
enum Mutation {
    Xor(Index, u8),
    Truncate(Index),
    Insert(Index, u8),
    Remove(Index),
    Append(Vec<u8>),
}

fn arb_mutations() -> impl Strategy<Value = Vec<Mutation>> {
    let m = prop_oneof![
        4 => (any::<Index>(), 1u8..=255).prop_map(|(i, x)| Mutation::Xor(i, x)),
        1 => any::<Index>().prop_map(Mutation::Truncate),
        1 => (any::<Index>(), any::<u8>()).prop_map(|(i, b)| Mutation::Insert(i, b)),
        1 => any::<Index>().prop_map(Mutation::Remove),
        1 => prop::collection::vec(any::<u8>(), 1..8).prop_map(Mutation::Append),
    ];
    prop::collection::vec(m, 1..=4)
}

fn mutate(mut bytes: Vec<u8>, muts: &[Mutation]) -> Vec<u8> {
    for m in muts {
        match m {
            Mutation::Xor(i, x) if !bytes.is_empty() => {
                let k = i.index(bytes.len());
                bytes[k] ^= x;
            }
            Mutation::Truncate(i) if !bytes.is_empty() => {
                let k = i.index(bytes.len());
                bytes.truncate(k);
            }
            Mutation::Insert(i, b) => {
                let k = i.index(bytes.len() + 1);
                bytes.insert(k, *b);
            }
            Mutation::Remove(i) if !bytes.is_empty() => {
                let k = i.index(bytes.len());
                bytes.remove(k);
            }
            Mutation::Append(tail) => bytes.extend_from_slice(tail),
            _ => {}
        }
    }
    bytes
}

#[derive(Clone, Copy, Debug)]
enum ExactKind {
    Signature,
    PublicKey,
    Authorization,
    KeySet,
}

/// A valid header followed by an arbitrary body of exactly the length the decoder expects, so the
/// bytes get past the length checks into the ML-DSA / SLH-DSA parsers. Key sets have 1..=3 members.
fn arb_exact_length_encoding() -> impl Strategy<Value = (ExactKind, SlhParams, Vec<u8>)> {
    let kind = prop_oneof![
        Just(ExactKind::Signature),
        Just(ExactKind::PublicKey),
        Just(ExactKind::Authorization),
        Just(ExactKind::KeySet),
    ];
    (kind, any::<bool>(), 1usize..=3)
        .prop_flat_map(|(kind, small, n)| {
            let params = if small { SlhParams::Shake256s } else { SlhParams::Shake256f };
            let pk_body = PUBLIC_KEY_LEN - 2;
            let len = match kind {
                ExactKind::Signature | ExactKind::Authorization => ML_DSA_87_SIG_LEN + params.signature_len(),
                ExactKind::PublicKey => pk_body,
                ExactKind::KeySet => n * pk_body,
            };
            (Just(kind), Just(params), Just(n), any::<[u8; 10]>(), prop::collection::vec(any::<u8>(), len..=len))
        })
        .prop_map(|(kind, params, n, head, body)| {
            let mut out = Vec::with_capacity(body.len() + 16 + 2 * n);
            match kind {
                ExactKind::Signature => out.extend_from_slice(&[SIGNATURE_VERSION, params.id()]),
                ExactKind::Authorization => out.extend_from_slice(&[head[0], SIGNATURE_VERSION, params.id()]),
                ExactKind::PublicKey => out.extend_from_slice(&[PUBLIC_KEY_VERSION, params.id()]),
                ExactKind::KeySet => {
                    out.push(KEYSET_VERSION);
                    out.extend_from_slice(&head[..8]); // epoch
                    out.push(1 + head[8] % n as u8); // threshold 1..=n
                    out.push(n as u8);
                }
            }
            match kind {
                ExactKind::KeySet => {
                    for member in body.chunks(PUBLIC_KEY_LEN - 2) {
                        out.extend_from_slice(&[PUBLIC_KEY_VERSION, params.id()]);
                        out.extend_from_slice(member);
                    }
                }
                _ => out.extend_from_slice(&body),
            }
            (kind, params, out)
        })
}

/// Run every public decoder on `bytes`. None may panic; whatever one accepts must re-encode to
/// exactly `bytes` (every encoding in qstate is canonical).
fn decode_all(bytes: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(tx) = Transaction::from_bytes(bytes) {
        prop_assert_eq!(tx.to_bytes(), bytes);
    }
    if let Ok(stx) = SignedTransaction::from_bytes(bytes) {
        prop_assert_eq!(stx.to_bytes(), bytes);
        prop_assert_eq!(stx.encoded_len(), bytes.len());
    }
    if let Ok(sig) = HybridSignature::from_bytes(bytes) {
        prop_assert_eq!(sig.to_bytes(), bytes);
    }
    if let Ok(pk) = HybridPublicKey::from_bytes(bytes) {
        prop_assert_eq!(pk.as_bytes(), bytes);
    }
    if let Ok(s) = Share::from_bytes(bytes) {
        let enc = s.to_bytes();
        prop_assert_eq!(enc.as_slice(), bytes);
    }
    if let Ok(z) = ZeroShare::from_bytes(bytes) {
        let enc = z.to_bytes();
        prop_assert_eq!(enc.as_slice(), bytes);
    }
    if let Ok(ks) = KeySet::from_bytes(bytes) {
        prop_assert_eq!(ks.to_bytes(), bytes);
    }
    if let Ok(tr) = KeySetTransition::from_bytes(bytes) {
        prop_assert_eq!(tr.to_bytes(), bytes);
    }
    if let Ok(st) = RotationStatement::from_bytes(bytes) {
        prop_assert_eq!(&st.to_bytes()[..], bytes);
    }
    if let Ok(a) = Authorization::from_bytes(bytes) {
        prop_assert_eq!(a.to_bytes(), bytes);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn transaction_encoding_round_trips(tx in arb_tx()) {
        let bytes = tx.to_bytes();
        let back = Transaction::from_bytes(&bytes).unwrap();
        prop_assert_eq!(&back, &tx);
        prop_assert_eq!(back.sighash(), tx.sighash());
        prop_assert_eq!(back.txid(), tx.txid());
    }

    #[test]
    fn decoders_never_panic_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        decode_all(&bytes)?;
    }

    #[test]
    fn decoders_never_panic_on_mutated_transactions(tx in arb_tx(), muts in arb_mutations()) {
        decode_all(&mutate(tx.to_bytes(), &muts))?;
    }

    #[test]
    fn decoders_never_panic_on_mutated_small_encodings(
        secret in prop::collection::vec(any::<u8>(), 1..=64),
        seed in any::<[u8; 32]>(),
        tr in arb_transition(),
        muts in arb_mutations(),
        which in 0usize..5,
    ) {
        let share = shamir::split(&secret, &Params::new(2, 3).unwrap(), &mut ChaCha20Rng::from_seed(seed)).unwrap().remove(0);
        let zero = ZeroShare::new(1, 2, 7, secret.clone()).unwrap();
        let statement = RotationStatement {
            suite: SignatureSuite::DEFAULT,
            from_epoch: 3,
            to_epoch: 4,
            old_fingerprint: pool_pk(0).fingerprint(),
            new_fingerprint: pool_pk(1).fingerprint(),
        };
        let valid: Vec<u8> = match which {
            0 => share.to_bytes().to_vec(),
            1 => zero.to_bytes().to_vec(),
            2 => statement.to_bytes().to_vec(),
            3 => tr.to_bytes(),
            _ => tr.new_keyset().to_bytes(),
        };
        decode_all(&valid)?;
        decode_all(&mutate(valid, &muts))?;
    }
}

proptest! {
    // Signed transactions carry 34-54 KB of signature bytes each; fewer cases.
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn signed_transaction_encoding_round_trips(stx in arb_signed_tx()) {
        let bytes = stx.to_bytes();
        prop_assert_eq!(bytes.len(), stx.encoded_len());
        prop_assert_eq!(&SignedTransaction::from_bytes(&bytes).unwrap(), &stx);
        for a in &stx.auths {
            prop_assert_eq!(&Authorization::from_bytes(&a.to_bytes()).unwrap(), a);
        }
    }

    #[test]
    fn decoders_never_panic_on_mutated_signed_transactions(stx in arb_signed_tx(), muts in arb_mutations()) {
        decode_all(&mutate(stx.to_bytes(), &muts))?;
    }

    #[test]
    fn decoders_never_panic_on_mutated_signatures_and_keys(
        params_small in any::<bool>(),
        seed in any::<u64>(),
        key in 0usize..6,
        muts in arb_mutations(),
    ) {
        let params = if params_small { SlhParams::Shake256s } else { SlhParams::Shake256f };
        decode_all(&mutate(junk_sig(params, seed).to_bytes(), &muts))?;
        decode_all(&mutate(pool_pk(key).to_bytes(), &muts))?;
    }

    /// Valid headers with arbitrary (proptest-generated, shrinkable) bodies of exactly the expected
    /// length: every decoder runs on them without panicking, the targeted one accepts, and nothing
    /// verifies.
    #[test]
    fn decoders_never_panic_on_arbitrary_exact_length_bodies(
        (kind, params, bytes) in arb_exact_length_encoding(),
        msg in prop::collection::vec(any::<u8>(), 0..32),
        sig_seed in any::<u64>(),
    ) {
        decode_all(&bytes)?;
        let real = if params == SlhParams::Shake256s { 4 } else { 0 };
        match kind {
            ExactKind::Signature => {
                let sig = HybridSignature::from_bytes(&bytes).unwrap();
                prop_assert!(!hybrid::verify(&pool_pk(real), &msg, b"", &sig));
            }
            ExactKind::PublicKey => {
                let pk = HybridPublicKey::from_bytes(&bytes).unwrap();
                prop_assert!(!hybrid::verify(&pk, &msg, b"", &junk_sig(params, sig_seed)));
            }
            ExactKind::Authorization => {
                let auth = Authorization::from_bytes(&bytes).unwrap();
                let ks = KeySet::new(0, 1, vec![pool_pk(real), pool_pk(real + 1)]).unwrap();
                prop_assert!(!ks.verify_authorization(&msg, b"", &auth));
            }
            ExactKind::KeySet => {
                // Random members never collide, so the key set decodes; members stay unexpanded.
                let ks = KeySet::from_bytes(&bytes).unwrap();
                prop_assert_eq!(ks.to_bytes(), bytes);
            }
        }
    }

    /// Random key material with a valid header: ML-DSA-87 (10-bit t1 coefficients) and SLH-DSA
    /// (PK.seed ‖ PK.root) verifying keys accept every bit pattern, so decoding must succeed and
    /// round-trip; verifying a random signature under it must return false without panicking. This
    /// drives arbitrary bytes through both libraries' signature decoders and verifiers.
    #[test]
    fn random_keys_and_signatures_decode_and_never_verify(
        params_small in any::<bool>(),
        key_seed in any::<u64>(),
        sig_seed in any::<u64>(),
        msg in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let params = if params_small { SlhParams::Shake256s } else { SlhParams::Shake256f };
        let mut body = vec![0u8; PUBLIC_KEY_LEN];
        ChaCha20Rng::seed_from_u64(key_seed).fill_bytes(&mut body);
        body[0] = 1;
        body[1] = params.id();
        let pk = HybridPublicKey::from_bytes(&body).unwrap();
        prop_assert_eq!(pk.as_bytes(), &body[..]);
        let sig = junk_sig(params, sig_seed);
        let r = hybrid::verify_report(&pk, &msg, b"", &sig);
        prop_assert!(!r.ml_dsa && !r.slh_dsa, "{:?}", r);
        // And under a real key.
        let real = if params_small { 4 } else { 0 };
        prop_assert!(!hybrid::verify(&pool_pk(real), &msg, b"", &sig));
    }

    /// Every suite: a random public key and a random signature of exactly the suite's lengths decode
    /// (ML-DSA and SLH-DSA verifying keys accept every bit pattern), round-trip, never verify, and
    /// their mutations never panic any decoder. Drives junk through all 3 ML-DSA and 12 SLH-DSA
    /// parsers and verifiers.
    #[test]
    fn every_suite_decodes_random_keys_and_signatures_without_verifying(
        suite_index in 0usize..51,
        key_seed in any::<u64>(),
        sig_seed in any::<u64>(),
        msg in prop::collection::vec(any::<u8>(), 0..32),
        muts in arb_mutations(),
    ) {
        let suite = SignatureSuite::list_all()[suite_index];
        let mut body = vec![0u8; suite.encoded_public_key_len()];
        ChaCha20Rng::seed_from_u64(key_seed).fill_bytes(&mut body);
        body[0] = PUBLIC_KEY_VERSION;
        body[1] = suite.code();
        let pk = HybridPublicKey::from_bytes(&body).unwrap();
        prop_assert_eq!(pk.suite(), suite);
        prop_assert_eq!(pk.as_bytes(), &body[..]);
        let sig = junk_sig(suite, sig_seed);
        let enc = sig.to_bytes();
        prop_assert_eq!(enc.len(), suite.encoded_signature_len());
        prop_assert_eq!(&HybridSignature::from_bytes(&enc).unwrap(), &sig);
        let r = hybrid::verify_report(&pk, &msg, b"", &sig);
        prop_assert!(!r.valid(), "{:?}", r);
        prop_assert_eq!(r.ml_dsa, suite.ml_dsa().is_none());
        prop_assert_eq!(r.slh_dsa, suite.slh_dsa().is_none());
        decode_all(&mutate(enc, &muts))?;
        decode_all(&mutate(body, &muts))?;
    }
}
