//! Domain-separated hashing (DESIGN.md ground rule 5).
//!
//! Every hash input is `b"qstate/v1/<purpose>" ‖ 0x00 ‖ (len_u64_le ‖ field)*`. Purposes are fixed
//! ASCII strings without NUL, so the separator byte makes the tag prefix-free, and the length prefixes
//! make the field list injective. SHAKE256 comes from the RustCrypto `shake` crate (FIPS 202);
//! SHA3-256 from `sha3`.

use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::Zeroizing;

/// Version prefix of every domain tag.
pub const TAG_PREFIX: &[u8] = b"qstate/v1/";

fn absorb_all(mut update: impl FnMut(&[u8]), purpose: &str, fields: &[&[u8]]) {
    debug_assert!(!purpose.as_bytes().contains(&0), "purpose must not contain NUL");
    debug_assert!(purpose.is_ascii(), "purpose must be ASCII");
    update(TAG_PREFIX);
    update(purpose.as_bytes());
    update(&[0u8]);
    for f in fields {
        update(&(f.len() as u64).to_le_bytes());
        update(f);
    }
}

/// SHAKE256 over a domain-separated input, squeezing `out.len()` bytes into `out`.
pub fn shake256_ds(purpose: &str, fields: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    absorb_all(|d| h.update(d), purpose, fields);
    let mut reader = h.finalize_xof();
    reader.read(out);
}

/// SHAKE256 over a domain-separated input, returning 32 bytes in a zeroizing buffer.
///
/// Use this for anything derived from secret material (seeds, sub-keys).
pub fn shake256_ds_secret32(purpose: &str, fields: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    shake256_ds(purpose, fields, out.as_mut());
    out
}

/// SHA3-256 over a domain-separated input (fingerprints, commitments of public data).
pub fn sha3_256_ds(purpose: &str, fields: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    absorb_all(|d| Digest::update(&mut h, d), purpose, fields);
    h.finalize().into()
}

/// The domain-separated encoding itself, `qstate/v1/<purpose> ‖ 0x00 ‖ (len_u64_le ‖ field)*`, as
/// bytes rather than a hash. Used for messages handed to a signature algorithm (which hashes them
/// itself), e.g. the policy layer's authorization messages. Public data only: the buffer is not
/// zeroized.
pub fn ds_message(purpose: &str, fields: &[&[u8]]) -> Vec<u8> {
    let total = TAG_PREFIX.len() + purpose.len() + 1 + fields.iter().map(|f| 8 + f.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    absorb_all(|d| out.extend_from_slice(d), purpose, fields);
    out
}

/// Decode hex (either case, even length, no prefix or separators) into bytes; `None` if malformed.
/// For public data (configs, API payloads): not constant-time.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, _) = b.as_chunks::<2>();
    pairs.iter().map(|&[hi, lo]| Some(nibble(hi)? << 4 | nibble(lo)?)).collect()
}

/// Lower-case hex encoding of a public byte string (fingerprints, debug output).
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip_and_strictness() {
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(from_hex(&to_hex(&bytes)).unwrap(), bytes);
        assert_eq!(from_hex("ABcd").unwrap(), vec![0xAB, 0xCD]);
        assert_eq!(from_hex("").unwrap(), Vec::<u8>::new());
        for bad in ["a", "abc", "0x00", "zz", "a b ", "+1"] {
            assert!(from_hex(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn domain_separation_distinguishes_purpose_and_field_split() {
        let a = sha3_256_ds("x", &[b"ab", b"c"]);
        let b = sha3_256_ds("x", &[b"a", b"bc"]);
        let c = sha3_256_ds("y", &[b"ab", b"c"]);
        let d = sha3_256_ds("x", &[b"abc"]);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
        assert_eq!(a, sha3_256_ds("x", &[b"ab", b"c"]));
    }

    #[test]
    fn shake_prefix_property() {
        let mut long = [0u8; 64];
        shake256_ds("p", &[b"f"], &mut long);
        let short = shake256_ds_secret32("p", &[b"f"]);
        assert_eq!(&long[..32], &short[..]);
    }

    #[test]
    fn ds_message_layout() {
        let m = ds_message("x", &[b"ab", b""]);
        let mut want = b"qstate/v1/x\0".to_vec();
        want.extend_from_slice(&2u64.to_le_bytes());
        want.extend_from_slice(b"ab");
        want.extend_from_slice(&0u64.to_le_bytes());
        assert_eq!(m, want);
    }

    #[test]
    fn hex() {
        assert_eq!(to_hex(&[0x00, 0xab, 0xff]), "00abff");
    }
}
