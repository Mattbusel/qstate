//! serde helpers (feature `serde`): public byte strings travel as lower-case hex.
//!
//! Only public data goes through here (encodings, fingerprints, ids). Secret types never implement
//! `Serialize`.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serializer};

use crate::hash::{from_hex, to_hex};

/// Serialize bytes as a hex string.
pub(crate) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&to_hex(bytes))
}

/// Deserialize a hex string (either case) into bytes.
pub(crate) fn deserialize_vec<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
    from_hex(&s).ok_or_else(|| D::Error::custom("invalid hex string"))
}

/// `#[serde(with = "crate::serde_hex::array32")]` for `[u8; 32]` fields (fingerprints, ids).
pub(crate) mod array32 {
    use super::*;

    /// Serialize as 64 hex characters.
    pub(crate) fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        super::serialize(bytes, s)
    }

    /// Deserialize exactly 32 bytes of hex.
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let v = deserialize_vec(d)?;
        v.try_into().map_err(|_| D::Error::custom("expected 32 bytes of hex"))
    }
}

/// Implement `Serialize` / `Deserialize` for a public type as the hex string of its canonical
/// encoding, decoded strictly with its `from_bytes`.
macro_rules! serde_as_hex_encoding {
    ($ty:ty, |$v:ident| $encode:expr) => {
        impl serde::Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
                let $v = self;
                crate::serde_hex::serialize(&$encode, s)
            }
        }

        impl<'de> serde::Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
                let bytes = crate::serde_hex::deserialize_vec(d)?;
                <$ty>::from_bytes(&bytes).map_err(serde::de::Error::custom)
            }
        }
    };
}

pub(crate) use serde_as_hex_encoding;
