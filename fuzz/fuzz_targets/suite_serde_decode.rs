//! Signature-suite identifiers and the serde (JSON) forms of the public types, on arbitrary bytes.
//!
//! - Suite codes: every byte either names a suite whose `code()` is that byte, or is rejected.
//! - Suite ids (`mldsa87+slh-shake-256f`, `mldsa65`, `slh-sha2-128s`, ...): anything `FromStr`
//!   accepts prints back (`Display` / `id()`) to an id that parses to the same suite.
//! - JSON: public keys, signatures, key sets and key-set transitions are hex strings decoded strictly
//!   with their `from_bytes`; authorizations, rotation statements, account ids and simulator configs
//!   are structs. Whatever deserializes must serialize, deserialize again, and serialize to the same
//!   text (the serde form is stable), without panicking.
#![no_main]

use std::str::FromStr;

use libfuzzer_sys::fuzz_target;
use qstate::chain::AccountId;
use qstate::policy::{Authorization, KeySet, KeySetTransition};
use qstate::sim::SimConfig;
use qstate::{HybridPublicKey, HybridSignature, MlDsaLevel, RotationStatement, SignatureSuite, SlhDsaParams};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Deserialize `data` as `T`; if that works, the serde form must be stable.
fn json_round_trip<T: Serialize + DeserializeOwned>(data: &[u8]) {
    if let Ok(v) = serde_json::from_slice::<T>(data) {
        let text = serde_json::to_string(&v).expect("a deserialized value serializes");
        let again: T = serde_json::from_str(&text).expect("own serde output deserializes");
        assert_eq!(serde_json::to_string(&again).expect("serializes"), text, "serde form is not stable");
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else { return };

    // Suite codes (one byte each).
    if let Ok(suite) = SignatureSuite::from_code(selector) {
        assert_eq!(suite.code(), selector, "suite code does not round-trip");
    }

    match selector % 12 {
        0 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                if let Ok(suite) = SignatureSuite::from_str(text) {
                    assert_eq!(SignatureSuite::from_str(&suite.id()).ok(), Some(suite), "suite id does not round-trip");
                    assert_eq!(suite.to_string(), suite.id());
                    assert_eq!(SignatureSuite::from_code(suite.code()).ok(), Some(suite));
                    assert!((1..=5).contains(&suite.nist_category()));
                }
                if let Ok(level) = MlDsaLevel::from_str(text) {
                    assert_eq!(MlDsaLevel::from_str(&level.to_string()).ok(), Some(level));
                }
                if let Ok(params) = SlhDsaParams::from_str(text) {
                    assert_eq!(SlhDsaParams::from_str(&params.to_string()).ok(), Some(params));
                }
            }
        }
        1 => json_round_trip::<SignatureSuite>(rest),
        2 => json_round_trip::<HybridPublicKey>(rest),
        3 => json_round_trip::<HybridSignature>(rest),
        4 => json_round_trip::<KeySet>(rest),
        5 => json_round_trip::<KeySetTransition>(rest),
        6 => json_round_trip::<Authorization>(rest),
        7 => json_round_trip::<RotationStatement>(rest),
        8 => json_round_trip::<AccountId>(rest),
        9 => json_round_trip::<SimConfig>(rest),
        10 => {
            json_round_trip::<MlDsaLevel>(rest);
            json_round_trip::<SlhDsaParams>(rest);
        }
        _ => {
            // The public hex decoder: anything accepted re-encodes (lower case) to the input, lowercased.
            if let Ok(text) = std::str::from_utf8(rest)
                && let Some(bytes) = qstate::hash::from_hex(text)
            {
                assert_eq!(qstate::hash::to_hex(&bytes), text.to_ascii_lowercase());
            }
        }
    }
});
