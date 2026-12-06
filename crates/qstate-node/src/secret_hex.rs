//! Hex for secret bytes on the internal wire (custody shares, refresh contributions, recovery
//! shares and salts), held in zeroizing buffers.
//!
//! Encoding and decoding are branch-free and table-free in the secret data (DESIGN.md rule 4):
//! each nibble maps to its character by arithmetic on sign masks. The only branch is the final
//! "was every character valid hex" check, which reveals validity, not content.
//!
//! What this cannot clean up (gap G3): the HTTP stack (hyper's buffers, socket buffers, the
//! kernel) holds its own copies of the request body.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

/// Hex text of secret bytes. `Debug` is redacted; the buffer zeroizes on drop.
pub struct SecretHex(Zeroizing<String>);

#[inline]
fn nibble_to_char(x: u8) -> char {
    let x = x as i16;
    // x in 0..=15: '0' + x for x <= 9, 'a' + x - 10 otherwise. (9 - x) >> 8 is -1 iff x > 9.
    let c = x + 48 + (((9 - x) >> 8) & 39);
    c as u8 as char
}

/// Value of one hex character and an all-ones mask if it was valid (0 otherwise).
#[inline]
fn char_to_nibble(c: u8) -> (u8, i16) {
    let c = c as i16;
    let d = c - 48; // '0'..='9' -> 0..=9
    let l = (c | 0x20) - 87; // 'a'..='f' / 'A'..='F' -> 10..=15
    let dm = !((d | (9 - d)) >> 15); // -1 iff 0 <= d <= 9
    let lm = !(((l - 10) | (15 - l)) >> 15); // -1 iff 10 <= l <= 15
    (((d & dm) | (l & lm)) as u8, dm | lm)
}

impl SecretHex {
    /// Hex-encode `bytes` (lowercase) into a buffer of exactly the right size.
    pub fn encode(bytes: &[u8]) -> Self {
        let mut s = Zeroizing::new(String::with_capacity(bytes.len() * 2));
        for &b in bytes {
            s.push(nibble_to_char(b >> 4));
            s.push(nibble_to_char(b & 0x0f));
        }
        SecretHex(s)
    }

    /// Decode into a zeroizing buffer. Errors on odd length or a non-hex character.
    pub fn decode(&self) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let s = self.0.as_bytes();
        if !s.len().is_multiple_of(2) {
            return Err("odd-length hex");
        }
        let mut out = Zeroizing::new(Vec::with_capacity(s.len() / 2));
        let mut ok: i16 = -1;
        for pair in s.as_chunks::<2>().0 {
            let (hi, mh) = char_to_nibble(pair[0]);
            let (lo, ml) = char_to_nibble(pair[1]);
            ok &= mh & ml;
            out.push((hi << 4) | lo);
        }
        if ok != -1 {
            return Err("invalid hex character");
        }
        Ok(out)
    }

    /// Length of the hex text (public: twice the secret's length).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretHex(<{} hex chars redacted>)", self.0.len())
    }
}

impl Serialize for SecretHex {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretHex {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(SecretHex(Zeroizing::new(String::deserialize(d)?)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_public_hex_encoder_on_every_byte() {
        let all: Vec<u8> = (0..=255u8).collect();
        let h = SecretHex::encode(&all);
        assert_eq!(&*h.0, &qstate::hash::to_hex(&all));
        assert_eq!(&*h.decode().unwrap(), &all);
        let upper = SecretHex(Zeroizing::new(h.0.to_uppercase()));
        assert_eq!(&*upper.decode().unwrap(), &all);
    }

    #[test]
    fn rejects_bad_input() {
        for bad in ["0", "0g", "g0", "zz", " 0", "0:", "@0", "`0", "/0", "0G"] {
            assert!(SecretHex(Zeroizing::new(bad.to_string())).decode().is_err(), "{bad}");
        }
        assert!(SecretHex(Zeroizing::new(String::new())).decode().unwrap().is_empty());
    }

    #[test]
    fn debug_is_redacted() {
        let h = SecretHex::encode(&[0xab; 4]);
        assert!(!format!("{h:?}").contains("ab"));
    }
}
