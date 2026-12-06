//! `serde` feature: public types round-trip through JSON, decoding stays strict, and suites travel as
//! their stable string ids.
//!
//! `cargo test --release -p qstate --features serde --test serde`
#![cfg(feature = "serde")]

use qstate::chain::AccountId;
use qstate::hybrid::{self, HybridSignature, VerifyReport};
use qstate::keys::{HybridPublicKey, HybridSecretKey, MasterSeed};
use qstate::policy::{self, Authorization, KeySet, KeySetTransition, ThresholdApproval};
use qstate::ratchet::{NodeKeyState, RotationStatement};
use qstate::sim::{self, KeyModel, RatchetMode, SimConfig, SimReport, Strategy};
use qstate::{MlDsaLevel, SignatureSuite, SlhDsaParams};

const CTX: &[u8] = b"qstate-serde-test";

fn key(b: u8, suite: SignatureSuite) -> HybridSecretKey {
    HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [b; 32]), suite)
}

#[test]
fn keys_signatures_and_key_sets_round_trip_as_hex() {
    let suite = SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa44);
    let sks: Vec<HybridSecretKey> = (1..=3).map(|b| key(b, suite)).collect();
    let pk = sks[0].public_key();

    let json = serde_json::to_string(pk).unwrap();
    assert_eq!(json, format!("\"{}\"", qstate::hash::to_hex(pk.as_bytes())));
    let back: HybridPublicKey = serde_json::from_str(&json).unwrap();
    assert_eq!(&back, pk);

    let sig = sks[0].sign(b"m", CTX).unwrap();
    let back: HybridSignature = serde_json::from_str(&serde_json::to_string(&sig).unwrap()).unwrap();
    assert_eq!(back, sig);
    assert!(hybrid::verify(pk, b"m", CTX, &back));
    let report: VerifyReport =
        serde_json::from_str(&serde_json::to_string(&hybrid::verify_report(pk, b"m", CTX, &back)).unwrap()).unwrap();
    assert!(report.valid());

    let ks = KeySet::new(4, 2, sks.iter().map(|k| k.public_key().clone()).collect()).unwrap();
    let back: KeySet = serde_json::from_str(&serde_json::to_string(&ks).unwrap()).unwrap();
    assert_eq!(back, ks);

    let auths: Vec<Authorization> =
        [0u8, 2].iter().map(|&i| ks.authorize(i, &sks[i as usize], b"m", CTX).unwrap()).collect();
    let auths_json = serde_json::to_string(&auths).unwrap();
    let auths_back: Vec<Authorization> = serde_json::from_str(&auths_json).unwrap();
    let approval = policy::verify_threshold(&ks, b"m", CTX, &auths_back).unwrap();
    let approval_json = serde_json::to_value(&approval).unwrap();
    assert_eq!(approval_json["keyset_fingerprint"], qstate::hash::to_hex(&ks.fingerprint()));
    assert_eq!(serde_json::from_value::<ThresholdApproval>(approval_json).unwrap(), approval);

    let tr = KeySetTransition::new(&ks, 2, ks.members().to_vec()).unwrap();
    let back: KeySetTransition = serde_json::from_str(&serde_json::to_string(&tr).unwrap()).unwrap();
    assert_eq!(back, tr);

    let id = AccountId::from_keyset(&ks);
    let back: AccountId = serde_json::from_str(&serde_json::to_string(&id).unwrap()).unwrap();
    assert_eq!(back, id);
}

#[test]
fn deserialization_is_strict() {
    let pk = key(9, SignatureSuite::DEFAULT).public_key().clone();
    let hex = qstate::hash::to_hex(pk.as_bytes());
    // Uppercase hex is the same bytes; anything else malformed is refused.
    assert_eq!(serde_json::from_str::<HybridPublicKey>(&format!("\"{}\"", hex.to_uppercase())).unwrap(), pk);
    for bad in [
        format!("\"{}\"", &hex[..hex.len() - 2]), // one byte short
        format!("\"{hex}00\""),                   // one byte long
        format!("\"{}\"", &hex[..hex.len() - 1]), // odd length
        format!("\"zz{}\"", &hex[2..]),           // not hex
        "\"\"".to_owned(),
        "42".to_owned(),
    ] {
        assert!(serde_json::from_str::<HybridPublicKey>(&bad).is_err(), "{bad}");
    }
    let mut unknown_suite = hex.clone();
    unknown_suite.replace_range(2..4, "ff");
    assert!(serde_json::from_str::<HybridPublicKey>(&format!("\"{unknown_suite}\"")).is_err());
    assert!(serde_json::from_str::<SignatureSuite>("\"MLDSA87\"").is_err());
}

#[test]
fn suites_and_rotation_statements_use_readable_forms() {
    let suite = SignatureSuite::Hybrid { ml_dsa: MlDsaLevel::MlDsa65, slh_dsa: SlhDsaParams::Sha2_192f };
    assert_eq!(serde_json::to_string(&suite).unwrap(), "\"mldsa65+slh-sha2-192f\"");
    let (_, st) =
        NodeKeyState::new(MasterSeed::from_bytes(&mut [7; 32]), 0, SignatureSuite::DEFAULT).evolve(b"fresh").unwrap();
    let v = serde_json::to_value(st).unwrap();
    assert_eq!(v["suite"], "mldsa87+slh-shake-256f");
    assert_eq!(v["old_fingerprint"], qstate::hash::to_hex(&st.old_fingerprint));
    assert_eq!(serde_json::from_value::<RotationStatement>(v).unwrap(), st);
}

#[test]
fn simulator_config_and_report_round_trip() {
    let cfg = SimConfig::new(5, 3, 2, 6)
        .with_strategy(Strategy::SlidingWindow { stride: 1 })
        .with_ratchet(RatchetMode::Deterministic)
        .with_key_model(KeyModel::FullHybrid {
            suite: SignatureSuite::SlhDsaOnly(SlhDsaParams::Shake128f),
            prove_with_signatures: false,
        })
        .with_seed(3);
    let json = serde_json::to_value(&cfg).unwrap();
    assert_eq!(json["ratchet"], "deterministic");
    assert_eq!(json["strategy"]["sliding-window"]["stride"], 1);
    assert_eq!(json["key_model"]["full-hybrid"]["suite"], "slh-shake-128f");
    assert_eq!(serde_json::from_value::<SimConfig>(json).unwrap(), cfg);

    let report = sim::run(&cfg).unwrap();
    let back: SimReport = serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
    assert_eq!(back, report);
}
