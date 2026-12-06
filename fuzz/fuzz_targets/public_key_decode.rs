//! Hybrid public key and key set decoding on arbitrary bytes: no panics, and anything accepted
//! re-encodes to exactly the input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qstate::keys::HybridPublicKey;
use qstate::policy::KeySet;

fuzz_target!(|data: &[u8]| {
    if let Ok(pk) = HybridPublicKey::from_bytes(data) {
        assert_eq!(pk.as_bytes(), data, "non-canonical public key accepted");
    }
    if let Ok(ks) = KeySet::from_bytes(data) {
        assert_eq!(ks.to_bytes(), data, "non-canonical key set accepted");
    }
});
