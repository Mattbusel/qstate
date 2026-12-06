//! NIST ACVP runner for the FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) JSON test vectors.
//!
//! Shared source, included with `#[path]` by the root crate's `tests/acvp.rs` and by the
//! `primitive-conformance` check of `qstate-eval`, so both run exactly the same code.
//!
//! Every case goes through the `ml-dsa` 0.1.2 / `slh-dsa` 0.2.0 functions; the ones qstate itself
//! calls (see `src/keys.rs`) are marked `qstate_path = true`:
//!
//! | ACVP mode | call | qstate path |
//! |---|---|---|
//! | ML-DSA keyGen | `SigningKey::from_seed(xi)`, compare `pkEncode` and `skEncode` | yes (keygen) |
//! | ML-DSA sigGen external/pure | `ExpandedSigningKey::sign_randomized(M, ctx, rng)`, `rng` yielding ACVP's `rnd` (all-zero when deterministic) | yes (signing call; the key is loaded from ACVP's expanded `sk` with the deprecated `from_expanded`, which qstate never uses) |
//! | ML-DSA sigGen internal | `sign_internal(&[M'], rnd)` | no |
//! | ML-DSA sigGen internal, externalMu | `sign_mu_deterministic(mu)` / `sign_mu_randomized(mu, rng)` | no |
//! | ML-DSA sigVer external/pure | `VerifyingKey::decode`, `Signature::try_from`, `verify_with_context` | yes |
//! | ML-DSA sigVer internal (externalMu) | `verify_internal` (`verify_mu`) | no |
//! | SLH-DSA keyGen | `SigningKey::slh_keygen_internal(sk_seed, sk_prf, pk_seed)` | yes |
//! | SLH-DSA sigGen external/pure | `try_sign_with_context(M, ctx, Some(opt_rand))`, `opt_rand` = ACVP's `additionalRandomness`, or `PK.seed` when deterministic (FIPS 205 Alg. 22) | yes (signing call; key from ACVP's `sk` bytes) |
//! | SLH-DSA sigGen internal | `slh_sign_internal(&[M], Some(opt_rand))` | no |
//! | SLH-DSA sigVer external/pure | `VerifyingKey::try_from`, `Signature::try_from`, `try_verify_with_context` | yes |
//! | SLH-DSA sigVer internal | `slh_verify_internal` | no |
//!
//! Pre-hash groups (HashML-DSA, HashSLH-DSA) are reported as skipped: neither crate implements
//! them and qstate never pre-hashes. A structurally invalid signature counts as "does not verify",
//! as in qstate.

use std::convert::Infallible;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use ml_dsa::signature::Keypair;
use rayon::prelude::*;
use serde_json::Value;

/// The ACVP test sets this runner understands (directory names of ACVP-Server `gen-val/json-files`).
pub const SETS: [&str; 6] = [
    "ML-DSA-keyGen-FIPS204",
    "ML-DSA-sigGen-FIPS204",
    "ML-DSA-sigVer-FIPS204",
    "SLH-DSA-keyGen-FIPS205",
    "SLH-DSA-sigGen-FIPS205",
    "SLH-DSA-sigVer-FIPS205",
];

/// Outcome of one ACVP test group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupResult {
    /// Test set (directory name), e.g. `ML-DSA-sigGen-FIPS204`.
    pub set: String,
    /// ACVP test group id.
    pub tg_id: u64,
    /// Parameter set, e.g. `ML-DSA-87`.
    pub parameter_set: String,
    /// Interface / mode, e.g. `external/pure/hedged`.
    pub mode: String,
    /// The crate call exercised.
    pub api: &'static str,
    /// True if qstate itself makes this call.
    pub qstate_path: bool,
    /// Test cases in the group.
    pub cases: u64,
    /// Cases whose result matched the expected result.
    pub passed: u64,
    /// Cases whose result did not match (or could not be evaluated).
    pub failed: u64,
    /// Cases not run.
    pub skipped: u64,
    /// Why cases were skipped.
    pub skip_reason: Option<String>,
    /// `tcId`s of failed cases (with the first error message, if any).
    pub failures: Vec<(u64, String)>,
}

enum Outcome {
    Pass,
    Fail(String),
}

/// Read `<dir>/<set>/<file>.gz` if present, otherwise `<dir>/<set>/<file>`.
pub fn load_json(dir: &Path, set: &str, file: &str) -> Result<Value, String> {
    let gz = dir.join(set).join(format!("{file}.gz"));
    let plain = dir.join(set).join(file);
    let mut bytes = Vec::new();
    if gz.is_file() {
        let f = File::open(&gz).map_err(|e| format!("{}: {e}", gz.display()))?;
        flate2::read::GzDecoder::new(f).read_to_end(&mut bytes).map_err(|e| format!("{}: {e}", gz.display()))?;
    } else {
        let mut f = File::open(&plain).map_err(|e| format!("{}: {e}", plain.display()))?;
        f.read_to_end(&mut bytes).map_err(|e| format!("{}: {e}", plain.display()))?;
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("{set}/{file}: {e}"))
}

/// Run every set found in `dir`; sets whose directory is missing are an error.
pub fn run_all(dir: &Path) -> Result<Vec<GroupResult>, String> {
    let mut out = Vec::new();
    for set in SETS {
        out.extend(run_set(dir, set)?);
    }
    Ok(out)
}

/// Run one test set.
pub fn run_set(dir: &Path, set: &str) -> Result<Vec<GroupResult>, String> {
    let prompt = load_json(dir, set, "prompt.json")?;
    let expected = load_json(dir, set, "expectedResults.json")?;
    let mut exp = std::collections::HashMap::new();
    for g in arr(&expected, "testGroups")? {
        for t in arr(g, "tests")? {
            exp.insert(t["tcId"].as_u64().ok_or("expected result without tcId")?, t);
        }
    }
    let mut results = Vec::new();
    for g in arr(&prompt, "testGroups")? {
        let tg_id = g["tgId"].as_u64().ok_or("group without tgId")?;
        let ps = g["parameterSet"].as_str().ok_or("group without parameterSet")?.to_string();
        let mode = Mode::of(set, g)?;
        let tests = arr(g, "tests")?;
        let mut r = GroupResult {
            set: set.to_string(),
            tg_id,
            parameter_set: ps.clone(),
            mode: mode.label(),
            api: mode.api(set),
            qstate_path: mode.qstate_path(),
            cases: tests.len() as u64,
            passed: 0,
            failed: 0,
            skipped: 0,
            skip_reason: None,
            failures: Vec::new(),
        };
        if mode.pre_hash {
            r.skipped = r.cases;
            r.skip_reason = Some(
                "pre-hash (HashML-DSA / HashSLH-DSA) is not implemented by ml-dsa 0.1.2 / slh-dsa 0.2.0; qstate never pre-hashes"
                    .into(),
            );
            results.push(r);
            continue;
        }
        let outcomes: Vec<(u64, Outcome)> = tests
            .par_iter()
            .map(|t| {
                let tc = t["tcId"].as_u64().unwrap_or(0);
                let Some(e) = exp.get(&tc) else { return (tc, Outcome::Fail("no expected result".into())) };
                let o = run_case(set, &ps, &mode, t, e).unwrap_or_else(Outcome::Fail);
                (tc, o)
            })
            .collect();
        for (tc, o) in outcomes {
            match o {
                Outcome::Pass => r.passed += 1,
                Outcome::Fail(msg) => {
                    r.failed += 1;
                    r.failures.push((tc, msg));
                }
            }
        }
        results.push(r);
    }
    Ok(results)
}

fn arr<'a>(v: &'a Value, key: &str) -> Result<&'a Vec<Value>, String> {
    v[key].as_array().ok_or_else(|| format!("missing array {key:?}"))
}

fn hex(t: &Value, key: &str) -> Result<Vec<u8>, String> {
    let s = t[key].as_str().ok_or_else(|| format!("missing field {key:?}"))?;
    qstate::hash::from_hex(s).ok_or_else(|| format!("field {key:?} is not hex"))
}

/// How a test group is to be driven.
#[derive(Clone, Copy, Debug)]
struct Mode {
    keygen: bool,
    external: bool,
    pre_hash: bool,
    external_mu: bool,
    /// `Some` for sigGen groups.
    deterministic: Option<bool>,
}

impl Mode {
    fn of(set: &str, g: &Value) -> Result<Self, String> {
        let external = match g["signatureInterface"].as_str() {
            Some("external") => true,
            Some("internal") => false,
            None if set.contains("keyGen") => false,
            other => return Err(format!("unknown signatureInterface {other:?}")),
        };
        let pre_hash = match g["preHash"].as_str() {
            Some("preHash") => true,
            Some("pure") | None => false,
            other => return Err(format!("unknown preHash {other:?}")),
        };
        Ok(Mode {
            keygen: set.contains("keyGen"),
            external,
            pre_hash,
            external_mu: g["externalMu"].as_bool().unwrap_or(false),
            deterministic: g["deterministic"].as_bool(),
        })
    }

    fn label(&self) -> String {
        if self.keygen {
            return "keyGen (from seed)".into();
        }
        let mut s = String::new();
        s.push_str(if self.external { "external" } else { "internal" });
        if self.external {
            s.push_str(if self.pre_hash { "/pre-hash" } else { "/pure" });
        }
        if self.external_mu {
            s.push_str("/external-mu");
        }
        match self.deterministic {
            Some(true) => s.push_str("/deterministic"),
            Some(false) => s.push_str("/hedged"),
            None => {}
        }
        s
    }

    fn api(&self, set: &str) -> &'static str {
        let pure = self.external && !self.pre_hash;
        match set {
            "ML-DSA-keyGen-FIPS204" => "ml_dsa::SigningKey::from_seed + pkEncode/skEncode",
            "ML-DSA-sigGen-FIPS204" if pure => "ml_dsa::ExpandedSigningKey::sign_randomized(M, ctx, rnd)",
            "ML-DSA-sigGen-FIPS204" if self.external_mu => {
                "ml_dsa::ExpandedSigningKey::sign_mu_{deterministic,randomized}"
            }
            "ML-DSA-sigGen-FIPS204" if !self.external => "ml_dsa::ExpandedSigningKey::sign_internal",
            "ML-DSA-sigVer-FIPS204" if pure => "ml_dsa::VerifyingKey::verify_with_context",
            "ML-DSA-sigVer-FIPS204" if self.external_mu => "ml_dsa::VerifyingKey::verify_mu",
            "ML-DSA-sigVer-FIPS204" if !self.external => "ml_dsa::VerifyingKey::verify_internal",
            "SLH-DSA-keyGen-FIPS205" => "slh_dsa::SigningKey::slh_keygen_internal",
            "SLH-DSA-sigGen-FIPS205" if pure => "slh_dsa::SigningKey::try_sign_with_context(M, ctx, Some(opt_rand))",
            "SLH-DSA-sigGen-FIPS205" if !self.external => "slh_dsa::SigningKey::slh_sign_internal",
            "SLH-DSA-sigVer-FIPS205" if pure => "slh_dsa::VerifyingKey::try_verify_with_context",
            "SLH-DSA-sigVer-FIPS205" if !self.external => "slh_dsa::VerifyingKey::slh_verify_internal",
            _ => "(not driven: pre-hash)",
        }
    }

    fn qstate_path(&self) -> bool {
        self.keygen || (self.external && !self.pre_hash)
    }
}

/// An RNG that hands out exactly the given bytes (ACVP's `rnd`), then panics if asked for more.
struct FixedRng {
    bytes: Vec<u8>,
    pos: usize,
}

impl rand_core::TryRng for FixedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let end = self.pos + dst.len();
        assert!(end <= self.bytes.len(), "FixedRng: asked for more randomness than ACVP supplied");
        dst.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
        Ok(())
    }
}

impl rand_core::TryCryptoRng for FixedRng {}

macro_rules! ml_dispatch {
    ($ps:expr, $f:ident $(, $a:expr)*) => {
        match $ps {
            "ML-DSA-44" => $f::<ml_dsa::MlDsa44>($($a),*),
            "ML-DSA-65" => $f::<ml_dsa::MlDsa65>($($a),*),
            "ML-DSA-87" => $f::<ml_dsa::MlDsa87>($($a),*),
            other => Err(format!("unknown ML-DSA parameter set {other}")),
        }
    };
}

macro_rules! slh_dispatch {
    ($ps:expr, $f:ident $(, $a:expr)*) => {
        match $ps {
            "SLH-DSA-SHA2-128s" => $f::<slh_dsa::Sha2_128s>($($a),*),
            "SLH-DSA-SHA2-128f" => $f::<slh_dsa::Sha2_128f>($($a),*),
            "SLH-DSA-SHA2-192s" => $f::<slh_dsa::Sha2_192s>($($a),*),
            "SLH-DSA-SHA2-192f" => $f::<slh_dsa::Sha2_192f>($($a),*),
            "SLH-DSA-SHA2-256s" => $f::<slh_dsa::Sha2_256s>($($a),*),
            "SLH-DSA-SHA2-256f" => $f::<slh_dsa::Sha2_256f>($($a),*),
            "SLH-DSA-SHAKE-128s" => $f::<slh_dsa::Shake128s>($($a),*),
            "SLH-DSA-SHAKE-128f" => $f::<slh_dsa::Shake128f>($($a),*),
            "SLH-DSA-SHAKE-192s" => $f::<slh_dsa::Shake192s>($($a),*),
            "SLH-DSA-SHAKE-192f" => $f::<slh_dsa::Shake192f>($($a),*),
            "SLH-DSA-SHAKE-256s" => $f::<slh_dsa::Shake256s>($($a),*),
            "SLH-DSA-SHAKE-256f" => $f::<slh_dsa::Shake256f>($($a),*),
            other => Err(format!("unknown SLH-DSA parameter set {other}")),
        }
    };
}

fn run_case(set: &str, ps: &str, mode: &Mode, t: &Value, e: &Value) -> Result<Outcome, String> {
    match set {
        "ML-DSA-keyGen-FIPS204" => ml_dispatch!(ps, ml_keygen, t, e),
        "ML-DSA-sigGen-FIPS204" => ml_dispatch!(ps, ml_siggen, mode, t, e),
        "ML-DSA-sigVer-FIPS204" => ml_dispatch!(ps, ml_sigver, mode, t, e),
        "SLH-DSA-keyGen-FIPS205" => slh_dispatch!(ps, slh_keygen, t, e),
        "SLH-DSA-sigGen-FIPS205" => slh_dispatch!(ps, slh_siggen, mode, t, e),
        "SLH-DSA-sigVer-FIPS205" => slh_dispatch!(ps, slh_sigver, mode, t, e),
        other => Err(format!("unknown test set {other}")),
    }
}

fn verdict(ok: bool, what: &str) -> Outcome {
    if ok { Outcome::Pass } else { Outcome::Fail(format!("{what} differs from the expected result")) }
}

fn ml_keygen<P: ml_dsa::MlDsaParams>(t: &Value, e: &Value) -> Result<Outcome, String> {
    let xi = ml_dsa::B32::try_from(hex(t, "seed")?.as_slice()).map_err(|_| "seed is not 32 bytes")?;
    let k = ml_dsa::SigningKey::<P>::from_seed(&xi);
    let pk_ok = k.verifying_key().encode().as_slice() == hex(e, "pk")?.as_slice();
    #[allow(deprecated)]
    let sk_ok = k.expanded_key().to_expanded().as_slice() == hex(e, "sk")?.as_slice();
    Ok(verdict(pk_ok && sk_ok, if pk_ok { "sk" } else { "pk" }))
}

fn ml_siggen<P: ml_dsa::MlDsaParams>(mode: &Mode, t: &Value, e: &Value) -> Result<Outcome, String> {
    let sk_bytes = hex(t, "sk")?;
    let enc =
        ml_dsa::ExpandedSigningKeyBytes::<P>::try_from(sk_bytes.as_slice()).map_err(|_| "sk has the wrong length")?;
    #[allow(deprecated)]
    let sk = ml_dsa::ExpandedSigningKey::<P>::from_expanded(&enc);
    let deterministic = mode.deterministic.ok_or("sigGen group without `deterministic`")?;
    let rnd = if deterministic { vec![0u8; 32] } else { hex(t, "rnd")? };
    let mut rng = FixedRng { bytes: rnd.clone(), pos: 0 };
    let sig = if mode.external {
        sk.sign_randomized(&hex(t, "message")?, &hex(t, "context")?, &mut rng).map_err(|_| "signing failed")?
    } else if mode.external_mu {
        let mu = hex(t, "mu")?;
        let mu = mu.as_slice().try_into().map_err(|_| "mu is not 64 bytes")?;
        if deterministic {
            sk.sign_mu_deterministic(mu)
        } else {
            sk.sign_mu_randomized(mu, &mut rng).map_err(|_| "signing failed")?
        }
    } else {
        let rnd = ml_dsa::B32::try_from(rnd.as_slice()).map_err(|_| "rnd is not 32 bytes")?;
        sk.sign_internal(&[&hex(t, "message")?], &rnd)
    };
    Ok(verdict(sig.encode().as_slice() == hex(e, "signature")?.as_slice(), "signature"))
}

fn ml_sigver<P: ml_dsa::MlDsaParams>(mode: &Mode, t: &Value, e: &Value) -> Result<Outcome, String> {
    let pk = hex(t, "pk")?;
    let enc = ml_dsa::EncodedVerifyingKey::<P>::try_from(pk.as_slice()).map_err(|_| "pk has the wrong length")?;
    let vk = ml_dsa::VerifyingKey::<P>::decode(&enc);
    let sig_bytes = hex(t, "signature")?;
    let ok = match ml_dsa::Signature::<P>::try_from(sig_bytes.as_slice()) {
        Err(_) => false,
        Ok(sig) if mode.external => vk.verify_with_context(&hex(t, "message")?, &hex(t, "context")?, &sig),
        Ok(sig) if mode.external_mu => {
            let mu = hex(t, "mu")?;
            vk.verify_mu(mu.as_slice().try_into().map_err(|_| "mu is not 64 bytes")?, &sig)
        }
        Ok(sig) => vk.verify_internal(&hex(t, "message")?, &sig),
    };
    let want = e["testPassed"].as_bool().ok_or("expected result without testPassed")?;
    Ok(verdict(ok == want, "verification verdict"))
}

fn slh_keygen<P: slh_dsa::ParameterSet>(t: &Value, e: &Value) -> Result<Outcome, String> {
    let k = slh_dsa::SigningKey::<P>::slh_keygen_internal(&hex(t, "skSeed")?, &hex(t, "skPrf")?, &hex(t, "pkSeed")?);
    let sk_ok = k.to_bytes().as_slice() == hex(e, "sk")?.as_slice();
    let vk: &slh_dsa::VerifyingKey<P> = k.as_ref();
    let pk_ok = vk.to_bytes().as_slice() == hex(e, "pk")?.as_slice();
    Ok(verdict(pk_ok && sk_ok, if pk_ok { "sk" } else { "pk" }))
}

fn slh_siggen<P: slh_dsa::ParameterSet>(mode: &Mode, t: &Value, e: &Value) -> Result<Outcome, String> {
    let sk_bytes = hex(t, "sk")?;
    let sk = slh_dsa::SigningKey::<P>::try_from(sk_bytes.as_slice()).map_err(|_| "sk has the wrong length")?;
    let n = sk_bytes.len() / 4; // SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root
    let deterministic = mode.deterministic.ok_or("sigGen group without `deterministic`")?;
    // FIPS 205 Algorithm 22: the deterministic variant uses opt_rand = PK.seed.
    let opt_rand = if deterministic { sk_bytes[2 * n..3 * n].to_vec() } else { hex(t, "additionalRandomness")? };
    let msg = hex(t, "message")?;
    let sig = if mode.external {
        sk.try_sign_with_context(&msg, &hex(t, "context")?, Some(&opt_rand)).map_err(|_| "signing failed")?
    } else {
        sk.slh_sign_internal(&[&msg], Some(&opt_rand))
    };
    Ok(verdict(sig.to_vec() == hex(e, "signature")?, "signature"))
}

fn slh_sigver<P: slh_dsa::ParameterSet>(mode: &Mode, t: &Value, e: &Value) -> Result<Outcome, String> {
    let vk = slh_dsa::VerifyingKey::<P>::try_from(hex(t, "pk")?.as_slice()).map_err(|_| "pk has the wrong length")?;
    let msg = hex(t, "message")?;
    let ok = match slh_dsa::Signature::<P>::try_from(hex(t, "signature")?.as_slice()) {
        Err(_) => false,
        Ok(sig) if mode.external => vk.try_verify_with_context(&msg, &hex(t, "context")?, &sig).is_ok(),
        Ok(sig) => vk.slh_verify_internal(&[&msg], &sig).is_ok(),
    };
    let want = e["testPassed"].as_bool().ok_or("expected result without testPassed")?;
    Ok(verdict(ok == want, "verification verdict"))
}

/// Per-set totals: `(set, cases, passed, failed, skipped)`.
pub fn totals(results: &[GroupResult]) -> Vec<(String, u64, u64, u64, u64)> {
    let mut out: Vec<(String, u64, u64, u64, u64)> = Vec::new();
    for r in results {
        match out.iter_mut().find(|x| x.0 == r.set) {
            Some(x) => {
                x.1 += r.cases;
                x.2 += r.passed;
                x.3 += r.failed;
                x.4 += r.skipped;
            }
            None => out.push((r.set.clone(), r.cases, r.passed, r.failed, r.skipped)),
        }
    }
    out
}
