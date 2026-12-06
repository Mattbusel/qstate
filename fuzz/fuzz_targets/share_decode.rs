//! Secret-share decoding on arbitrary bytes: Shamir `Share`, refresh `ZeroShare`, rotation
//! statements and authorizations must never panic, and anything accepted re-encodes to exactly
//! the input. Two decodable shares are also fed to the checked and unchecked reconstruction paths,
//! which must return (Ok or Err) without panicking.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qstate::policy::Authorization;
use qstate::proactive::ZeroShare;
use qstate::ratchet::RotationStatement;
use qstate::shamir::{self, Share};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = Share::from_bytes(data) {
        assert_eq!(s.to_bytes().as_slice(), data, "non-canonical share accepted");
    }
    if let Ok(z) = ZeroShare::from_bytes(data) {
        assert_eq!(z.to_bytes().as_slice(), data, "non-canonical refresh contribution accepted");
    }
    if let Ok(st) = RotationStatement::from_bytes(data) {
        assert_eq!(&st.to_bytes()[..], data, "non-canonical rotation statement accepted");
    }
    if let Ok(a) = Authorization::from_bytes(data) {
        assert_eq!(a.to_bytes(), data, "non-canonical authorization accepted");
    }
    // Split the input in two and try to use both halves as shares of one secret.
    let mid = data.len() / 2;
    if let (Ok(a), Ok(b)) = (Share::from_bytes(&data[..mid]), Share::from_bytes(&data[mid..])) {
        let _ = shamir::reconstruct(&[&a, &b]);
        let _ = shamir::reconstruct_unchecked(&[&a, &b]);
    }
});
