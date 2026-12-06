//! Property tests for the parsers that see untrusted input: workload lines, Solana message bytes,
//! compact-u16, EIP-712 integers and Bitcoin transaction hex. None may panic; accepted inputs
//! round-trip.

use proptest::prelude::*;
use qstate_adapters::bitcoin::decode_transaction;
use qstate_adapters::ethereum::TypedData;
use qstate_adapters::solana::{LegacyMessage, decode_short_u16, encode_short_u16, system_transfer};
use qstate_adapters::workload::parse_workload;
use serde_json::json;

#[test]
fn short_u16_round_trips_for_every_value() {
    for v in 0..=u16::MAX {
        let e = encode_short_u16(v);
        assert_eq!(decode_short_u16(&e), Ok((v, e.len())), "{v}");
    }
}

fn uint_field(ty: &str, value: serde_json::Value) -> Result<Vec<u8>, String> {
    let td = TypedData::from_value(&json!({
        "types": {"EIP712Domain": [], "T": [{"name": "v", "type": ty}]},
        "primaryType": "T",
        "domain": {},
        "message": {"v": value}
    }))
    .map_err(|e| e.to_string())?;
    let enc = td.encode_data("T", &td.message).map_err(|e| e.to_string())?;
    Ok(enc[32..64].to_vec())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn workload_parser_never_panics(text in ".{0,400}") {
        let _ = parse_workload(&text, "prop");
    }

    #[test]
    fn workload_parser_never_panics_on_json_like_lines(
        lines in proptest::collection::vec("\\{\"(type|chain|amount|hex|id|replay_of|signers)\":(\"[a-z0-9-]{0,8}\"|[0-9]{1,5}|null|true)\\}", 0..8)
    ) {
        let _ = parse_workload(&lines.join("\n"), "prop");
    }

    #[test]
    fn short_u16_decoder_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..6)) {
        if let Ok((v, used)) = decode_short_u16(&bytes) {
            let canonical = encode_short_u16(v);
            prop_assert_eq!(&bytes[..used], canonical.as_slice(), "only canonical encodings decode");
        }
    }

    #[test]
    fn solana_parser_never_panics_and_round_trips(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        if let Ok(m) = LegacyMessage::parse(&bytes) {
            prop_assert_eq!(m.serialize().unwrap(), bytes);
        }
    }

    #[test]
    fn solana_transfers_round_trip(from in any::<[u8; 32]>(), to in any::<[u8; 32]>(), bh in any::<[u8; 32]>(), lamports in any::<u64>()) {
        let m = system_transfer(from, to, lamports, bh);
        let b = m.serialize().unwrap();
        prop_assert_eq!(LegacyMessage::parse(&b).unwrap(), m);
    }

    #[test]
    fn solana_mutated_messages_never_panic(lamports in any::<u64>(), pos in any::<usize>(), byte in any::<u8>()) {
        let mut b = system_transfer([1; 32], [2; 32], lamports, [3; 32]).serialize().unwrap();
        let i = pos % b.len();
        b[i] = byte;
        if let Ok(m) = LegacyMessage::parse(&b) {
            prop_assert_eq!(m.serialize().unwrap(), b);
        }
    }

    #[test]
    fn eip712_uint256_matches_big_endian(v in any::<u128>()) {
        let mut want = [0u8; 32];
        want[16..].copy_from_slice(&v.to_be_bytes());
        prop_assert_eq!(uint_field("uint256", json!(v.to_string())).unwrap(), want.to_vec());
        prop_assert_eq!(uint_field("uint256", json!(format!("0x{v:x}"))).unwrap(), want.to_vec());
        // uint128 accepts every u128; uint64 only values below 2^64.
        prop_assert!(uint_field("uint128", json!(v.to_string())).is_ok());
        prop_assert_eq!(uint_field("uint64", json!(v.to_string())).is_ok(), v <= u128::from(u64::MAX));
    }

    #[test]
    fn eip712_int_matches_twos_complement(v in any::<i64>()) {
        let mut want = if v < 0 { [0xffu8; 32] } else { [0u8; 32] };
        want[24..].copy_from_slice(&v.to_be_bytes());
        prop_assert_eq!(uint_field("int64", json!(v)).unwrap(), want.to_vec());
        prop_assert_eq!(uint_field("int256", json!(v.to_string())).unwrap(), want.to_vec());
        prop_assert_eq!(uint_field("int32", json!(v)).is_ok(), i32::try_from(v).is_ok());
    }

    #[test]
    fn eip712_integer_strings_never_panic(s in "-?(0x)?[0-9a-fA-F]{0,80}") {
        let _ = uint_field("uint256", json!(s));
        let _ = uint_field("int8", json!(s));
    }

    #[test]
    fn bitcoin_transaction_hex_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        let _ = decode_transaction(&qstate::hash::to_hex(&bytes));
    }
}
