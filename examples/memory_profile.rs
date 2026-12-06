//! Memory profile: exact byte sizes of keys, signatures, shares and messages, and heap usage
//! measured with a counting global allocator.
//!
//! Heap figures (all from the allocator, nothing estimated):
//! * `retained`: live heap bytes still held after the operation (the object it built), relative to
//!   just before it;
//! * `peak`: the highest live heap reached during the operation, relative to just before it;
//! * `allocs`: number of allocation calls during the operation.
//!
//! Limits: stack usage is NOT measured (the RustCrypto implementations keep large fixed arrays on
//! the stack; e.g. an SLH-DSA signature is first built as a stack array, then copied into a `Vec`);
//! `realloc` is counted as free + alloc; operations run on the calling thread unless the label says
//! `rayon`, in which case worker threads' allocations count too (the counters are process-wide).
//!
//! This example contains the only `unsafe` code in the qstate tree: the `GlobalAlloc` impl below,
//! which forwards every call to `System` unchanged. The library itself is `#![forbid(unsafe_code)]`.
//!
//! Run: `cargo run --release --example memory_profile`

use std::alloc::{GlobalAlloc, Layout, System};
use std::mem::size_of;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use qstate::chain::{Ledger, Payload, SignedTransaction, Transaction};
use qstate::hybrid::{self, HybridSignature};
use qstate::keys::{
    HybridPublicKey, HybridSecretKey, ML_DSA_87_SIG_LEN, ML_DSA_87_VK_LEN, MasterSeed, PUBLIC_KEY_LEN, SLH_256_VK_LEN,
    SlhParams,
};
use qstate::policy::{self, KeySet, KeySetTransition};
use qstate::proactive::{Committee, ZeroPolyDealing};
use qstate::ratchet::{NodeKeyState, ROTATION_STATEMENT_LEN};
use qstate::shamir::{self, Params};
use rand::rngs::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static HIGH_WATER: AtomicUsize = AtomicUsize::new(0);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

fn grew(n: usize) {
    let now = LIVE.fetch_add(n, Relaxed) + n;
    PEAK.fetch_max(now, Relaxed);
    HIGH_WATER.fetch_max(now, Relaxed);
    ALLOCS.fetch_add(1, Relaxed);
}

// SAFETY: every method forwards its arguments unchanged to `System`, which upholds the
// `GlobalAlloc` contract; the counters are atomics that never influence the returned pointers.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            grew(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            grew(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` was allocated by `System` with `layout` (every allocation goes through it).
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            LIVE.fetch_sub(layout.size(), Relaxed);
            grew(new_size);
        }
        p
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

struct Heap {
    retained: isize,
    peak: usize,
    allocs: usize,
}

fn measure<T>(f: impl FnOnce() -> T) -> (T, Heap) {
    let base = LIVE.load(Relaxed);
    PEAK.store(base, Relaxed);
    let a0 = ALLOCS.load(Relaxed);
    let out = f();
    let live = LIVE.load(Relaxed);
    let heap = Heap {
        retained: live as isize - base as isize,
        peak: PEAK.load(Relaxed).saturating_sub(base),
        allocs: ALLOCS.load(Relaxed) - a0,
    };
    (out, heap)
}

fn row(label: &str, h: &Heap) {
    println!("  {label:<58} {:>10} {:>10} {:>7}", h.retained, h.peak, h.allocs);
}

fn size(label: &str, bytes: usize) {
    println!("  {label:<58} {bytes:>9}");
}

fn seed(tag: u8) -> MasterSeed {
    MasterSeed::from_bytes(&mut [tag; 32])
}

fn main() -> qstate::Result<()> {
    let ctx: &[u8] = b"qstate/memory";
    let msg = [0x5au8; 64];
    let mut rng = ChaCha20Rng::from_seed([1; 32]);

    // Real objects for the size table.
    let sk_f = HybridSecretKey::from_seed(&seed(1), SlhParams::Shake256f);
    let sk_s = HybridSecretKey::from_seed(&seed(2), SlhParams::Shake256s);
    let sig_f = hybrid::sign_with_rng(&sk_f, &msg, ctx, &mut rng)?;
    let sig_s = hybrid::sign_with_rng(&sk_s, &msg, ctx, &mut rng)?;
    let nodes: Vec<NodeKeyState> = (0..5).map(|i| NodeKeyState::new(seed(10 + i), 0, SlhParams::Shake256f)).collect();
    let ks = KeySet::new(0, 3, nodes.iter().map(|n| n.public_key().clone()).collect())?;
    let shares = shamir::split(nodes[0].seed().expose_secret(), &Params::new(3, 5)?, &mut rng)?;
    let dealing = ZeroPolyDealing::new(1, 0, &Params::new(3, 5)?, 32, &mut rng)?;
    let auth = ks.authorize_with_rng(0, nodes[0].secret_key(), &msg, ctx, &mut rng)?;
    let mut ledger = Ledger::new(1);
    let acct = ledger.create_account(ks.clone(), 1_000)?;
    let payee = ledger.create_account(KeySet::new(0, 1, vec![sk_f.public_key().clone()])?, 0)?;
    let tx = Transaction {
        chain_id: 1,
        account: acct,
        nonce: 0,
        epoch: 0,
        expiry_height: 10,
        payload: Payload::Transfer { to: payee, amount: 5 },
    };
    let signers: Vec<(u8, &HybridSecretKey)> = (0..3u8).map(|i| (i, nodes[i as usize].secret_key())).collect();
    let stx = SignedTransaction::sign(tx.clone(), &ks, &signers)?;
    let pending: Vec<_> = nodes.iter().map(|n| n.prepare_evolve(&[7; 32])).collect::<qstate::Result<_>>()?;
    let statements: Vec<_> = pending.iter().map(|p| *p.statement()).collect();
    let transition = KeySetTransition::from_rotations(
        &ks,
        &statements,
        pending.iter().map(|p| p.next_public_key().clone()).collect(),
    )?;
    let rotate = Transaction { nonce: 1, payload: Payload::RotateKeySet(transition.clone()), ..tx.clone() };
    let rotate_stx = SignedTransaction::sign(rotate.clone(), &ks, &signers)?;

    println!("qstate memory profile (sizes in bytes)");
    println!("\n== Encoded sizes (measured from real objects unless marked as a type size)");
    size("ML-DSA-87 verifying key", ML_DSA_87_VK_LEN);
    size("ML-DSA-87 signature", sig_f.ml_dsa.len());
    size(
        "ML-DSA-87 expanded signing key (FIPS 204 skEncode, type size)",
        size_of::<ml_dsa::ExpandedSigningKeyBytes<ml_dsa::MlDsa87>>(),
    );
    size("SLH-DSA-SHAKE-256f/256s verifying key", SLH_256_VK_LEN);
    size("SLH-DSA-SHAKE-256f signature", sig_f.slh_dsa.len());
    size("SLH-DSA-SHAKE-256s signature", sig_s.slh_dsa.len());
    size("hybrid public key encoding", sk_f.public_key().as_bytes().len());
    assert_eq!(sk_f.public_key().as_bytes().len(), PUBLIC_KEY_LEN);
    assert_eq!(sig_f.ml_dsa.len(), ML_DSA_87_SIG_LEN);
    size("hybrid signature encoding, 256f", sig_f.to_bytes().len());
    size("hybrid signature encoding, 256s", sig_s.to_bytes().len());
    size("master seed (the only per-node secret that is stored/shared)", nodes[0].seed().expose_secret().len());
    size("Shamir share of a 32-byte seed (encoding)", shares[0].to_bytes().len());
    size("refresh contribution (ZeroShare encoding)", dealing.share_for(2).expect("eval").to_bytes().len());
    size("rotation statement", ROTATION_STATEMENT_LEN);
    size("key set 3-of-5 encoding", ks.to_bytes().len());
    size("key set transition, 5 members", transition.to_bytes().len());
    size("authorization (index + hybrid signature, 256f)", auth.to_bytes().len());
    size("transfer transaction body", tx.to_bytes().len());
    size("signed transfer, 3-of-5, 256f", stx.to_bytes().len());
    size("rotation transaction body, 5 members", rotate.to_bytes().len());
    size("signed rotation, 3-of-5, 256f", rotate_stx.to_bytes().len());
    let one_key_tx = SignedTransaction::sign(
        Transaction { account: payee, payload: Payload::Transfer { to: acct, amount: 1 }, ..tx.clone() },
        &KeySet::new(0, 1, vec![sk_f.public_key().clone()])?,
        &[(0, &sk_f)],
    )?;
    size("signed transfer, single key (static-key baseline), 256f", one_key_tx.to_bytes().len());

    println!("\n== In-memory type sizes (inline part only; heap parts are below)");
    size("HybridSecretKey", size_of::<HybridSecretKey>());
    size("HybridPublicKey", size_of::<HybridPublicKey>());
    size("NodeKeyState", size_of::<NodeKeyState>());
    size("MasterSeed (boxed)", size_of::<MasterSeed>());
    size("HybridSignature", size_of::<HybridSignature>());
    size("ml_dsa::SigningKey<MlDsa87>", size_of::<ml_dsa::SigningKey<ml_dsa::MlDsa87>>());
    size("ml_dsa::VerifyingKey<MlDsa87>", size_of::<ml_dsa::VerifyingKey<ml_dsa::MlDsa87>>());
    size("slh_dsa::SigningKey<Shake256f>", size_of::<slh_dsa::SigningKey<slh_dsa::Shake256f>>());
    size(
        "slh_dsa::Signature<Shake256f> (built on the stack when signing)",
        size_of::<slh_dsa::Signature<slh_dsa::Shake256f>>(),
    );
    size(
        "slh_dsa::Signature<Shake256s> (built on the stack when signing)",
        size_of::<slh_dsa::Signature<slh_dsa::Shake256s>>(),
    );

    println!("\n== Heap: {:<52} {:>10} {:>10} {:>7}", "operation", "retained", "peak", "allocs");
    for (params, tag) in [(SlhParams::Shake256f, 30u8), (SlhParams::Shake256s, 31)] {
        let name = params.name();
        let s = seed(tag);
        let (sk, h) = measure(|| HybridSecretKey::from_seed(&s, params));
        row(&format!("keygen from seed, {name} (= key retained)"), &h);
        let (sig, h) = measure(|| hybrid::sign_with_rng(&sk, &msg, ctx, &mut rng).expect("sign"));
        row(&format!("hybrid sign, {name} (retained = the signature)"), &h);
        let (ok, h) = measure(|| hybrid::verify(sk.public_key(), &msg, ctx, &sig));
        assert!(ok);
        row(&format!("hybrid verify, {name}"), &h);
        let (_, h) = measure(|| HybridSignature::from_bytes(&sig.to_bytes()).expect("decode"));
        row(&format!("signature encode + decode, {name}"), &h);
        let pk_bytes = sk.public_key().to_bytes();
        let (pk, h) = measure(|| HybridPublicKey::from_bytes(&pk_bytes).expect("decode"));
        row(&format!("public key decode (lazy), {name} (= retained)"), &h);
        let (_, h) = measure(|| pk.expand());
        row(&format!("  + first-use ML-DSA expansion, {name}"), &h);
        drop(pk);
        let st = NodeKeyState::new(seed(tag + 10), 0, params);
        let (next, h) = measure(|| st.evolve(&[9; 32]).expect("evolve"));
        row(&format!("ratchet evolve (old state erased), {name}"), &h);
        drop(next);
    }
    let (ks2, h) =
        measure(|| KeySet::new(0, 3, nodes.iter().map(|n| n.public_key().clone()).collect()).expect("keyset"));
    row("key set 3-of-5 (5 public keys cloned)", &h);
    drop(ks2);
    let sighash = stx.tx.sighash();
    let (_, h) =
        measure(|| policy::verify_threshold(&ks, &sighash, qstate::chain::CHAIN_TX_CTX, &stx.auths).expect("ok"));
    row("threshold verify 3-of-5, sequential", &h);
    let (_, h) = measure(|| ledger.validate(&stx).expect("valid"));
    row("ledger validate signed transfer 3-of-5 (rayon)", &h);
    let (_, h) = measure(|| SignedTransaction::from_bytes(&stx.to_bytes()).expect("decode"));
    row("signed transfer encode + decode", &h);
    let (_, h) = measure(|| ledger.apply(&stx).expect("apply"));
    row("ledger apply signed transfer 3-of-5 (rayon)", &h);

    // Untrusted input: a rotation transaction carrying a 255-member key set of random keys and no
    // authorizations, for an account that does not exist. Every 2592-byte string is a valid ML-DSA-87
    // verifying key and every 64-byte string a valid SLH-DSA one, so it decodes. (Review finding:
    // with eager ML-DSA decoding this retained about 29x its size before any check.)
    let random_members: Vec<HybridPublicKey> = (0..255)
        .map(|_| {
            let mut b = vec![0u8; PUBLIC_KEY_LEN];
            rng.fill_bytes(&mut b);
            b[0] = 1;
            b[1] = SlhParams::Shake256f.id();
            HybridPublicKey::from_bytes(&b).expect("any body decodes")
        })
        .collect();
    let big_from = KeySet::new(0, 1, vec![random_members[0].clone()])?;
    let big = KeySetTransition::new(&big_from, 128, random_members)?;
    let hostile = SignedTransaction::new(
        Transaction {
            account: qstate::chain::AccountId([0xEE; 32]),
            payload: Payload::RotateKeySet(big),
            ..tx.clone()
        },
        Vec::new(),
    )
    .to_bytes();
    println!("  (hostile input below: {} bytes)", hostile.len());
    let (decoded, h) = measure(|| SignedTransaction::from_bytes(&hostile).expect("decodes"));
    row("decode hostile 255-member rotation tx (= retained)", &h);
    let (rejected, h) = measure(|| ledger.validate(&decoded).is_err());
    assert!(rejected);
    row("  + ledger validate (rejected: unknown account)", &h);
    let Payload::RotateKeySet(tr) = &decoded.tx.payload else { unreachable!() };
    let (_, h) = measure(|| tr.new_keyset().members().iter().for_each(|m| m.expand()));
    row("  + expand all 255 ML-DSA keys (eager decoding did this)", &h);
    drop(decoded);

    let one = rayon::ThreadPoolBuilder::new().num_threads(1).build().expect("pool");
    for n in [3u8, 5, 7, 10, 16] {
        let p = Params::new(n / 2 + 1, n)?;
        let (shares, h) = measure(|| shamir::split(&[0x42; 32], &p, &mut rng).expect("split"));
        row(&format!("Shamir split 32 B, {}-of-{n} (= shares retained)", p.t), &h);
        let (_, h) = measure(|| shamir::reconstruct(&shares[..p.t as usize]).expect("reconstruct"));
        row(&format!("Shamir reconstruct 32 B, {}-of-{n}", p.t), &h);
        let mut committee = Committee::from_shares(shares)?;
        let (_, h) = one.install(|| measure(|| committee.refresh_round().expect("refresh")));
        row(&format!("refresh round n={n}, 1-thread rayon pool"), &h);
        let (_, h) = measure(|| committee.refresh_round().expect("refresh"));
        row(&format!("refresh round n={n}, global rayon pool"), &h);
    }

    drop((sk_f, sk_s, nodes, pending, shares, dealing));
    println!("\n  process heap high-water mark (whole run): {} bytes", HIGH_WATER.load(Relaxed));
    Ok(())
}
