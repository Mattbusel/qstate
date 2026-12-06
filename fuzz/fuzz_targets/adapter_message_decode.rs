//! Byte- and JSON-level decoders of the blockchain adapters, on arbitrary input.
//!
//! - Solana legacy messages: `LegacyMessage::parse` is strict, so anything it accepts serializes
//!   back to exactly the input (no second encoding of one message).
//! - Solana compact-u16 (`short_vec` length prefix): an accepted prefix re-encodes to the bytes read.
//! - EIP-712 typed data (`eth_signTypedData` JSON): parsing, type encoding and hashing never panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qstate_adapters::ethereum::TypedData;
use qstate_adapters::solana::{LegacyMessage, decode_short_u16, encode_short_u16};

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else { return };
    match selector % 3 {
        0 => {
            if let Ok(msg) = LegacyMessage::parse(rest) {
                let bytes = msg.serialize().expect("a parsed message serializes");
                assert_eq!(bytes, rest, "non-canonical Solana message accepted");
            }
        }
        1 => {
            if let Ok((value, used)) = decode_short_u16(rest) {
                assert!((1..=3).contains(&used) && used <= rest.len());
                assert_eq!(encode_short_u16(value), &rest[..used], "non-canonical compact-u16 accepted");
            }
        }
        _ => {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(rest)
                && let Ok(td) = TypedData::from_value(&v)
            {
                let _ = td.encode_type(&td.primary_type);
                let _ = td.domain_separator();
                let _ = td.message_hash();
                let _ = td.digest();
            }
        }
    }
});
