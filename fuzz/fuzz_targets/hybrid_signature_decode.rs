//! Hybrid signature decoding and verification on arbitrary bytes.
//!
//! Anything `HybridSignature::from_bytes` accepts must re-encode to exactly the input, and running
//! both verifiers (ML-DSA-87 and SLH-DSA) on it must not panic. Neither half may verify: the input
//! was not produced by the fixed key, so a valid half would be a forgery.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use qstate::hybrid::{self, HybridSignature};
use qstate::keys::{HybridSecretKey, MasterSeed, SlhParams};

fn key(params: SlhParams) -> &'static HybridSecretKey {
    static KEYS: OnceLock<[HybridSecretKey; 2]> = OnceLock::new();
    let keys = KEYS.get_or_init(|| {
        [
            HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [1; 32]), SlhParams::Shake256f),
            HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [2; 32]), SlhParams::Shake256s),
        ]
    });
    match params {
        SlhParams::Shake256f => &keys[0],
        SlhParams::Shake256s => &keys[1],
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(sig) = HybridSignature::from_bytes(data) {
        assert_eq!(sig.to_bytes(), data, "non-canonical signature accepted");
        let report = hybrid::verify_report(key(sig.params).public_key(), b"qstate fuzz message", b"", &sig);
        assert!(!report.ml_dsa && !report.slh_dsa, "fuzzer input verified: {report:?}");
    }
});
