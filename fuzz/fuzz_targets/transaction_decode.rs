//! Chain transaction decoding on arbitrary bytes: `Transaction`, `SignedTransaction` and
//! `KeySetTransition` must never panic, and anything accepted re-encodes to exactly the input
//! (the encodings are canonical, so a txid/sighash cannot be malleated through re-encoding).
#![no_main]

use libfuzzer_sys::fuzz_target;
use qstate::chain::{SignedTransaction, Transaction};
use qstate::policy::KeySetTransition;

fuzz_target!(|data: &[u8]| {
    if let Ok(tx) = Transaction::from_bytes(data) {
        assert_eq!(tx.to_bytes(), data, "non-canonical transaction accepted");
        let _ = (tx.sighash(), tx.txid());
    }
    if let Ok(stx) = SignedTransaction::from_bytes(data) {
        assert_eq!(stx.to_bytes(), data, "non-canonical signed transaction accepted");
        assert_eq!(stx.encoded_len(), data.len());
    }
    if let Ok(tr) = KeySetTransition::from_bytes(data) {
        assert_eq!(tr.to_bytes(), data, "non-canonical key set transition accepted");
    }
});
