//! Constant-time arithmetic in GF(2^8) with the AES reduction polynomial x^8 + x^4 + x^3 + x + 1
//! (0x11B).
//!
//! * No table lookups and no data-dependent branches: multiplication is shift-and-xor where every
//!   conditional is a mask (`0u8.wrapping_sub(bit)`), inversion is the fixed exponentiation a^254.
//! * The slice kernels process fixed 32-byte chunks with straight-line, branch-free loops over
//!   `[u8; 32]` arrays, so LLVM can keep them in vector registers (SSE2/AVX2/NEON) without any
//!   `unsafe` or intrinsics. A scalar tail handles the remainder.
//!
//! Addition and subtraction are both XOR.

/// Chunk width of the vectorizable kernels. 32 bytes = one AVX2 register, two SSE/NEON registers.
pub const CHUNK: usize = 32;

/// Low byte of the reduction polynomial (x^8 is implicit).
const POLY_LOW: u8 = 0x1B;

/// Field addition (= subtraction): XOR.
#[inline(always)]
pub const fn add(a: u8, b: u8) -> u8 {
    a ^ b
}

/// Multiply by x (the "xtime" step), branch-free.
#[inline(always)]
const fn xtime(a: u8) -> u8 {
    // 0xFF when the top bit is set, 0x00 otherwise.
    let hi = 0u8.wrapping_sub(a >> 7);
    (a << 1) ^ (POLY_LOW & hi)
}

/// Constant-time field multiplication.
///
/// Always runs exactly 8 iterations; each conditional is a mask, so timing does not depend on the
/// operands.
#[inline(always)]
pub const fn mul(a: u8, b: u8) -> u8 {
    let mut a = a;
    let mut b = b;
    let mut r = 0u8;
    let mut i = 0;
    while i < 8 {
        // 0xFF when the low bit of b is set.
        let m = 0u8.wrapping_sub(b & 1);
        r ^= a & m;
        a = xtime(a);
        b >>= 1;
        i += 1;
    }
    r
}

/// Squaring (a * a).
#[inline(always)]
pub const fn square(a: u8) -> u8 {
    mul(a, a)
}

/// Constant-time multiplicative inverse, computed as a^254 = a^(2^8 - 2).
///
/// The exponent is public and fixed, so the square-and-multiply chain is the same for every input.
/// By convention `inv(0) == 0` (falls out of the exponentiation).
#[inline]
pub const fn inv(a: u8) -> u8 {
    // 254 = 0b1111_1110 -> a^254 = a^2 * a^4 * a^8 * a^16 * a^32 * a^64 * a^128.
    let a2 = square(a);
    let a4 = square(a2);
    let a8 = square(a4);
    let a16 = square(a8);
    let a32 = square(a16);
    let a64 = square(a32);
    let a128 = square(a64);
    let r = mul(a2, a4);
    let r = mul(r, a8);
    let r = mul(r, a16);
    let r = mul(r, a32);
    let r = mul(r, a64);
    mul(r, a128)
}

/// Field division a / b. Returns 0 when `b == 0` (callers must reject zero divisors themselves;
/// in this crate divisors are public, nonzero share-index differences).
#[inline]
pub const fn div(a: u8, b: u8) -> u8 {
    mul(a, inv(b))
}

// ---------------------------------------------------------------------------------------------
// Vectorizable chunk kernels. Written as independent per-lane loops over fixed-size arrays so the
// optimizer sees a constant trip count and no cross-lane dependencies.
// ---------------------------------------------------------------------------------------------

/// out[k] = a[k] * c for one chunk (c is shared by all lanes).
#[inline(always)]
fn mul_chunk(a: &[u8; CHUNK], c: u8) -> [u8; CHUNK] {
    let mut acc = [0u8; CHUNK];
    let mut x = *a;
    let mut b = c;
    for _ in 0..8 {
        let m = 0u8.wrapping_sub(b & 1);
        for k in 0..CHUNK {
            acc[k] ^= x[k] & m;
        }
        for v in x.iter_mut() {
            *v = xtime(*v);
        }
        b >>= 1;
    }
    acc
}

fn check_len(dst: usize, src: usize) {
    assert_eq!(dst, src, "gf256 slice kernels need equal-length operands");
}

/// `dst[i] ^= src[i]` for all `i`.
pub fn add_assign(dst: &mut [u8], src: &[u8]) {
    check_len(dst.len(), src.len());
    let (dc, dr) = dst.as_chunks_mut::<CHUNK>();
    let (sc, sr) = src.as_chunks::<CHUNK>();
    for (d, s) in dc.iter_mut().zip(sc) {
        for k in 0..CHUNK {
            d[k] ^= s[k];
        }
    }
    for (x, y) in dr.iter_mut().zip(sr) {
        *x ^= *y;
    }
}

/// `dst[i] = dst[i] * c` for all `i`.
pub fn mul_scalar_assign(dst: &mut [u8], c: u8) {
    let (dc, dr) = dst.as_chunks_mut::<CHUNK>();
    for d in dc.iter_mut() {
        *d = mul_chunk(d, c);
    }
    for x in dr.iter_mut() {
        *x = mul(*x, c);
    }
}

/// `dst[i] ^= src[i] * c` for all `i` (the AXPY kernel used by Lagrange interpolation).
pub fn mul_scalar_add_assign(dst: &mut [u8], src: &[u8], c: u8) {
    check_len(dst.len(), src.len());
    let (dc, dr) = dst.as_chunks_mut::<CHUNK>();
    let (sc, sr) = src.as_chunks::<CHUNK>();
    for (d, s) in dc.iter_mut().zip(sc) {
        let p = mul_chunk(s, c);
        for k in 0..CHUNK {
            d[k] ^= p[k];
        }
    }
    for (x, y) in dr.iter_mut().zip(sr) {
        *x ^= mul(*y, c);
    }
}

/// `acc[i] = acc[i] * x ^ coeff[i]` for all `i` (one Horner step of polynomial evaluation at `x`).
pub fn horner_step(acc: &mut [u8], x: u8, coeff: &[u8]) {
    check_len(acc.len(), coeff.len());
    let (dc, dr) = acc.as_chunks_mut::<CHUNK>();
    let (sc, sr) = coeff.as_chunks::<CHUNK>();
    for (d, s) in dc.iter_mut().zip(sc) {
        let p = mul_chunk(d, x);
        for k in 0..CHUNK {
            d[k] = p[k] ^ s[k];
        }
    }
    for (a, c) in dr.iter_mut().zip(sr) {
        *a = mul(*a, x) ^ *c;
    }
}

/// Lagrange basis coefficients for interpolating at `at` from the points `xs`:
/// `l_i(at) = prod_{j != i} (at - x_j) / (x_i - x_j)`.
///
/// The x-coordinates are public share indices, so they need no protection; the arithmetic is
/// constant-time anyway. Returns `None` if `xs` contains duplicates.
pub fn lagrange_coefficients(xs: &[u8], at: u8) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(xs.len());
    for (i, &xi) in xs.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, &xj) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            let d = xi ^ xj;
            if d == 0 {
                return None;
            }
            num = mul(num, at ^ xj);
            den = mul(den, d);
        }
        out.push(div(num, den));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Table-based reference implementation (test-only; tables are exactly what production code
    /// must avoid for side-channel reasons). Generator 0x03 for the AES field.
    struct Tables {
        exp: [u8; 512],
        log: [u8; 256],
    }

    fn tables() -> Tables {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u8 = 1;
        for (i, e) in exp.iter_mut().enumerate().take(255) {
            *e = x;
            log[x as usize] = i as u8;
            // x *= 3  (x*2 ^ x), reduction by 0x11B
            let x2 = if x & 0x80 != 0 { (x << 1) ^ 0x1B } else { x << 1 };
            x ^= x2;
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Tables { exp, log }
    }

    fn ref_mul(t: &Tables, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            0
        } else {
            t.exp[t.log[a as usize] as usize + t.log[b as usize] as usize]
        }
    }

    fn ref_inv(t: &Tables, a: u8) -> u8 {
        if a == 0 { 0 } else { t.exp[255 - t.log[a as usize] as usize] }
    }

    #[test]
    fn generator_has_full_order() {
        let t = tables();
        let mut seen = [false; 256];
        for i in 0..255 {
            assert!(!seen[t.exp[i] as usize]);
            seen[t.exp[i] as usize] = true;
        }
        assert!(!seen[0]);
    }

    #[test]
    fn exhaustive_mul_matches_reference() {
        let t = tables();
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(mul(a, b), ref_mul(&t, a, b), "mul({a},{b})");
            }
        }
    }

    #[test]
    fn exhaustive_inv() {
        let t = tables();
        assert_eq!(inv(0), 0);
        for a in 1..=255u8 {
            let ia = inv(a);
            assert_eq!(ia, ref_inv(&t, a), "inv({a})");
            assert_eq!(mul(a, ia), 1, "a * inv(a) for a={a}");
        }
    }

    #[test]
    fn exhaustive_div() {
        for a in 0..=255u8 {
            for b in 1..=255u8 {
                assert_eq!(mul(div(a, b), b), a);
            }
        }
    }

    #[test]
    fn known_aes_vectors() {
        // FIPS 197 section 4.2: {57} * {83} = {c1}, {57} * {13} = {fe}.
        assert_eq!(mul(0x57, 0x83), 0xc1);
        assert_eq!(mul(0x57, 0x13), 0xfe);
    }

    fn scalar_mul_add(dst: &mut [u8], src: &[u8], c: u8) {
        for (d, s) in dst.iter_mut().zip(src) {
            *d ^= mul(*s, c);
        }
    }

    proptest! {
        #[test]
        fn slice_kernels_match_scalar(
            src in proptest::collection::vec(any::<u8>(), 0..200),
            seed in any::<u8>(),
            c in any::<u8>(),
            x in any::<u8>(),
        ) {
            let dst0: Vec<u8> = src.iter().map(|v| v.wrapping_mul(31).wrapping_add(seed)).collect();

            let mut a = dst0.clone();
            mul_scalar_add_assign(&mut a, &src, c);
            let mut b = dst0.clone();
            scalar_mul_add(&mut b, &src, c);
            prop_assert_eq!(&a, &b);

            let mut a = dst0.clone();
            mul_scalar_assign(&mut a, c);
            let b: Vec<u8> = dst0.iter().map(|v| mul(*v, c)).collect();
            prop_assert_eq!(&a, &b);

            let mut a = dst0.clone();
            add_assign(&mut a, &src);
            let b: Vec<u8> = dst0.iter().zip(&src).map(|(d, s)| d ^ s).collect();
            prop_assert_eq!(&a, &b);

            let mut a = dst0.clone();
            horner_step(&mut a, x, &src);
            let b: Vec<u8> = dst0.iter().zip(&src).map(|(d, s)| mul(*d, x) ^ s).collect();
            prop_assert_eq!(&a, &b);
        }

        #[test]
        fn field_axioms(a in any::<u8>(), b in any::<u8>(), c in any::<u8>()) {
            prop_assert_eq!(mul(a, b), mul(b, a));
            prop_assert_eq!(mul(mul(a, b), c), mul(a, mul(b, c)));
            prop_assert_eq!(mul(a, b ^ c), mul(a, b) ^ mul(a, c));
            prop_assert_eq!(mul(a, 1), a);
            prop_assert_eq!(mul(a, 0), 0);
        }
    }

    #[test]
    fn lagrange_interpolates_line() {
        // f(x) = 7 + 3x ; points at x = 1, 2.
        let f = |x: u8| 7 ^ mul(3, x);
        let xs = [1u8, 2];
        let l0 = lagrange_coefficients(&xs, 0).unwrap();
        let at0 = mul(l0[0], f(1)) ^ mul(l0[1], f(2));
        assert_eq!(at0, 7);
        let l5 = lagrange_coefficients(&xs, 5).unwrap();
        assert_eq!(mul(l5[0], f(1)) ^ mul(l5[1], f(2)), f(5));
        assert!(lagrange_coefficients(&[3, 3], 0).is_none());
    }
}
