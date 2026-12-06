//! Minimal sign / verify with each signature-suite family (native Rust integration example).
//!
//! For each suite: generate a key, sign with a FIPS 204/205 context string, verify, and check that a
//! different message, a different context, a different key and a flipped signature byte are all
//! rejected, and that public key and signature encodings round-trip. Sizes come from the encodings.
//!
//! Run: `cargo run --release --example sign_verify_suites` (a representative set) or with `-- --all`
//! for all 51 suites (the SLH-DSA `s` parameter sets sign slowly).

use qstate::{HybridPublicKey, HybridSecretKey, HybridSignature, MlDsaLevel, SignatureSuite, SlhDsaParams};

fn main() -> qstate::Result<()> {
    let all = std::env::args().any(|a| a == "--all");
    let suites: Vec<SignatureSuite> = if all {
        SignatureSuite::list_all().to_vec()
    } else {
        vec![
            SignatureSuite::DEFAULT,
            SignatureSuite::Hybrid { ml_dsa: MlDsaLevel::MlDsa65, slh_dsa: SlhDsaParams::Sha2_192f },
            SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa44),
            SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa65),
            SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa87),
            SignatureSuite::SlhDsaOnly(SlhDsaParams::Shake128f),
            SignatureSuite::SlhDsaOnly(SlhDsaParams::Sha2_128s),
        ]
    };
    let ctx = b"qstate/example/sign-verify";
    let msg = b"synthetic payload: transfer 10 units";
    println!("{:<26} {:>8} {:>10} {:>10}  checks", "suite", "NIST cat", "pk bytes", "sig bytes");
    for suite in suites {
        let sk = HybridSecretKey::generate(suite)?;
        let pk = sk.public_key();
        let sig = sk.sign(msg, ctx)?;
        assert!(pk.verify(msg, ctx, &sig), "{suite}: valid signature rejected");
        assert!(!pk.verify(b"synthetic payload: transfer 99 units", ctx, &sig), "{suite}: other message accepted");
        assert!(!pk.verify(msg, b"qstate/example/other-context", &sig), "{suite}: other context accepted");
        let other = HybridSecretKey::generate(suite)?;
        assert!(!other.public_key().verify(msg, ctx, &sig), "{suite}: other key accepted");

        // Encodings carry the suite code and round-trip strictly.
        let sig_bytes = sig.to_bytes();
        let pk_bytes = pk.to_bytes();
        assert!(HybridSignature::from_bytes(&sig_bytes)? == sig);
        assert!(HybridPublicKey::from_bytes(&pk_bytes)?.verify(msg, ctx, &sig));
        let mut flipped = sig_bytes.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        if let Ok(bad) = HybridSignature::from_bytes(&flipped) {
            assert!(!pk.verify(msg, ctx, &bad), "{suite}: flipped signature accepted");
        }
        assert_eq!(sig_bytes.len(), HybridSignature::encoded_len(suite));
        println!(
            "{:<26} {:>8} {:>10} {:>10}  ok (verify, wrong msg/ctx/key/byte rejected)",
            suite.id(),
            suite.nist_category(),
            pk_bytes.len(),
            sig_bytes.len()
        );
    }
    Ok(())
}
