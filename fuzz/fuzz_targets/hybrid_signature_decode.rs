//! Signature decoding and verification on arbitrary bytes, for every signature suite.
//!
//! Anything `HybridSignature::from_bytes` accepts must re-encode to exactly the input, and running
//! the verifiers of its suite (ML-DSA and/or SLH-DSA) on it must not panic. No present half may
//! verify: the input was not produced by the fixed key, so a valid half would be a forgery.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use qstate::SignatureSuite;
use qstate::hybrid::{self, HybridSignature};
use qstate::keys::{HybridSecretKey, MasterSeed};

/// One fixed key per suite, generated on first use (key generation of the SLH-DSA `s` sets is slow,
/// so only suites the fuzzer actually reaches pay for it).
fn key(suite: SignatureSuite) -> &'static HybridSecretKey {
    static KEYS: OnceLock<Vec<OnceLock<HybridSecretKey>>> = OnceLock::new();
    let all = SignatureSuite::list_all();
    let slots = KEYS.get_or_init(|| all.iter().map(|_| OnceLock::new()).collect());
    let i = all.iter().position(|s| *s == suite).expect("decoded suites are listed");
    slots[i].get_or_init(|| HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [1 + i as u8; 32]), suite))
}

fuzz_target!(|data: &[u8]| {
    if let Ok(sig) = HybridSignature::from_bytes(data) {
        assert_eq!(sig.to_bytes(), data, "non-canonical signature accepted");
        let suite = sig.suite;
        let report = hybrid::verify_report(key(suite).public_key(), b"qstate fuzz message", b"", &sig);
        assert!(suite.ml_dsa().is_none() || !report.ml_dsa, "fuzzer input verified: {report:?}");
        assert!(suite.slh_dsa().is_none() || !report.slh_dsa, "fuzzer input verified: {report:?}");
        assert!(!report.valid());
    }
});
