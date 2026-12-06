//! Canonical binary encoding for the chain layer.
//!
//! Integers are fixed-width little-endian, variable-length fields carry a `u32` little-endian
//! length prefix with a per-field maximum. Decoding is strict: every length is bounded, every tag
//! must be known, and the whole input must be consumed. Fixed widths make the encoding canonical
//! (each value has exactly one encoding).

use crate::{Error, Result};

/// Append-only encoder.
#[derive(Default)]
pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub(crate) fn with_capacity(n: usize) -> Self {
        Writer { buf: Vec::with_capacity(n) }
    }

    pub(crate) fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    pub(crate) fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub(crate) fn fixed(&mut self, v: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }

    /// `u32` LE length ‖ bytes. Callers bound lengths far below `u32::MAX`.
    pub(crate) fn var(&mut self, v: &[u8]) -> &mut Self {
        let len = u32::try_from(v.len()).expect("chain field longer than u32::MAX");
        self.buf.extend_from_slice(&len.to_le_bytes());
        self.buf.extend_from_slice(v);
        self
    }

    pub(crate) fn finish(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.buf)
    }
}

/// Strict cursor over an input buffer.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Encoding("length overflow"))?;
        let s = self.buf.get(self.pos..end).ok_or(Error::Encoding("unexpected end of input"))?;
        self.pos = end;
        Ok(s)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    /// Length-prefixed field of at most `max` bytes.
    pub(crate) fn var(&mut self, max: usize) -> Result<&'a [u8]> {
        let len = u32::from_le_bytes(self.take(4)?.try_into().expect("4 bytes")) as usize;
        if len > max {
            return Err(Error::Encoding("field exceeds its maximum length"));
        }
        self.take(len)
    }

    /// Fail unless every byte was consumed.
    pub(crate) fn finish(self) -> Result<()> {
        if self.pos == self.buf.len() { Ok(()) } else { Err(Error::Encoding("trailing bytes")) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_strictness() {
        let bytes = Writer::default().u8(7).u64(u64::MAX).fixed(&[1, 2]).var(b"hello").finish();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.u8().unwrap(), 7);
        assert_eq!(r.u64().unwrap(), u64::MAX);
        assert_eq!(r.array::<2>().unwrap(), [1, 2]);
        assert_eq!(r.var(5).unwrap(), b"hello");
        r.finish().unwrap();

        let mut r = Reader::new(&bytes);
        r.u8().unwrap();
        r.u64().unwrap();
        r.array::<2>().unwrap();
        assert!(r.var(4).is_err(), "over max length");

        let mut long = bytes.clone();
        long.push(0);
        let mut r = Reader::new(&long);
        r.u8().unwrap();
        r.u64().unwrap();
        r.array::<2>().unwrap();
        r.var(5).unwrap();
        assert!(r.finish().is_err(), "trailing byte");

        let mut r = Reader::new(&bytes[..bytes.len() - 1]);
        r.u8().unwrap();
        r.u64().unwrap();
        r.array::<2>().unwrap();
        assert!(r.var(5).is_err(), "truncated");
        assert!(Reader::new(&[]).u64().is_err());
    }
}
