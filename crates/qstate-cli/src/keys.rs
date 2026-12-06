//! Offline commands with synthetic keys: `keygen`, `sign`, `verify`, `suites`.
//!
//! A key file is JSON holding the suite, the 32-byte master seed (hex) and the public key. It is a
//! SYNTHETIC TEST KEY for evaluating qstate, not a way to store real keys: the seed sits in a plain
//! file (on Unix it is created with mode 0600; elsewhere protect it yourself). The seed is never
//! printed. Hex of the seed is encoded and decoded branch-free and table-free (DESIGN.md rule 4),
//! in zeroizing buffers; the JSON parser and the OS still make their own copies (gap G3).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::Args;
use qstate::hash::{from_hex, to_hex};
use qstate::keys::{HybridPublicKey, HybridSecretKey, MasterSeed};
use qstate::{HybridSignature, SignatureSuite, hybrid};
use serde::{Deserialize, Deserializer};
use serde_json::json;
use zeroize::Zeroizing;

use crate::api::{CliError, Client};

/// Default FIPS 204/205 context string of the CLI.
const DEFAULT_CTX: &str = "qstate/cli";
const WARNING: &str = "SYNTHETIC TEST KEY: holds secret key material (the master seed). For evaluating qstate only. \
Experimental research software. Not audited. Not production-certified.";

/// `qstate keygen`.
#[derive(Args)]
pub struct KeygenArgs {
    /// Suite id (`qstate suites` lists them).
    #[arg(long, default_value = "mldsa87+slh-shake-256f")]
    suite: String,
    /// Secret key file to create.
    #[arg(long)]
    out: PathBuf,
    /// Public key file to create (default: `key.json` -> `key.pub.json`; a name without a `.json`
    /// extension gets `.pub.json` appended).
    #[arg(long)]
    pub_out: Option<PathBuf>,
    /// Overwrite existing files.
    #[arg(long)]
    force: bool,
}

/// `qstate sign`.
#[derive(Args)]
pub struct SignArgs {
    /// Key file from `qstate keygen`.
    #[arg(long)]
    key: PathBuf,
    /// Message text.
    #[arg(long, conflicts_with = "message_file", required_unless_present = "message_file")]
    message: Option<String>,
    /// Message file (raw bytes).
    #[arg(long)]
    message_file: Option<PathBuf>,
    /// FIPS 204/205 context string (at most 255 bytes).
    #[arg(long, default_value = DEFAULT_CTX)]
    ctx: String,
    /// Write the signature (hex) here instead of stdout.
    #[arg(long)]
    out: Option<PathBuf>,
}

/// `qstate verify`.
#[derive(Args)]
pub struct VerifyArgs {
    /// Public key file (or the key file itself).
    #[arg(long)]
    pubkey: PathBuf,
    /// Message text.
    #[arg(long, conflicts_with = "message_file", required_unless_present = "message_file")]
    message: Option<String>,
    /// Message file (raw bytes).
    #[arg(long)]
    message_file: Option<PathBuf>,
    /// Signature: a file holding hex, or the hex itself.
    #[arg(long)]
    sig: String,
    /// FIPS 204/205 context string used when signing.
    #[arg(long, default_value = DEFAULT_CTX)]
    ctx: String,
}

#[inline]
fn nibble_to_char(x: u8) -> char {
    let x = x as i16;
    (x + 48 + (((9 - x) >> 8) & 39)) as u8 as char
}

#[inline]
fn char_to_nibble(c: u8) -> (u8, i16) {
    let c = c as i16;
    let d = c - 48;
    let l = (c | 0x20) - 87;
    let dm = !((d | (9 - d)) >> 15);
    let lm = !(((l - 10) | (15 - l)) >> 15);
    (((d & dm) | (l & lm)) as u8, dm | lm)
}

/// Branch-free hex of secret bytes into a zeroizing string.
fn secret_to_hex(b: &[u8]) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(b.len() * 2));
    for &x in b {
        s.push(nibble_to_char(x >> 4));
        s.push(nibble_to_char(x & 15));
    }
    s
}

/// Branch-free decode of secret hex (single validity check at the end).
fn secret_from_hex(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(b.len() / 2));
    let mut ok: i16 = -1;
    for p in b.as_chunks::<2>().0 {
        let (hi, a) = char_to_nibble(p[0]);
        let (lo, c) = char_to_nibble(p[1]);
        ok &= a & c;
        out.push((hi << 4) | lo);
    }
    (ok == -1).then_some(out)
}

fn zstring<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    Ok(Zeroizing::new(String::deserialize(d)?))
}

#[derive(Deserialize)]
struct KeyFile {
    suite: String,
    #[serde(default, deserialize_with = "zstring")]
    seed_hex: Zeroizing<String>,
    public_key_hex: String,
}

fn read_file(p: &Path) -> Result<Zeroizing<String>, CliError> {
    std::fs::read_to_string(p).map(Zeroizing::new).map_err(|e| CliError::usage(format!("{}: {e}", p.display())))
}

fn parse_suite(s: &str) -> Result<SignatureSuite, CliError> {
    s.parse().map_err(|e: qstate::Error| CliError::usage(e.to_string()))
}

fn message(text: &Option<String>, file: &Option<PathBuf>) -> Result<Vec<u8>, CliError> {
    match (text, file) {
        (Some(t), _) => Ok(t.as_bytes().to_vec()),
        (None, Some(f)) => std::fs::read(f).map_err(|e| CliError::usage(format!("{}: {e}", f.display()))),
        (None, None) => Err(CliError::usage("give --message or --message-file")),
    }
}

fn create(p: &Path, force: bool) -> Result<std::fs::File, CliError> {
    let mut o = OpenOptions::new();
    o.write(true);
    if force {
        o.create(true).truncate(true);
    } else {
        o.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(p).map_err(|e| CliError::usage(format!("{}: {e} (use --force to overwrite)", p.display())))
}

/// Default public-key file for a secret-key file: `key.json` -> `key.pub.json`, otherwise
/// `<name>.pub.json`.
pub fn default_pub_path(out: &std::path::Path) -> PathBuf {
    if out.extension().is_some_and(|e| e.eq_ignore_ascii_case("json")) {
        out.with_extension("pub.json")
    } else {
        let mut p = out.as_os_str().to_os_string();
        p.push(".pub.json");
        PathBuf::from(p)
    }
}

/// Generate a synthetic key pair.
pub fn keygen(a: KeygenArgs, c: &Client) -> Result<(), CliError> {
    let suite = parse_suite(&a.suite)?;
    let seed = MasterSeed::generate().map_err(|e| CliError::failed(e.to_string()))?;
    let sk = HybridSecretKey::from_seed(&seed, suite);
    let pk_hex = to_hex(sk.public_key().as_bytes());
    let fp = to_hex(&sk.public_key().fingerprint());
    let pub_out = a.pub_out.clone().unwrap_or_else(|| default_pub_path(&a.out));
    // The secret file is assembled in one zeroizing buffer of sufficient capacity.
    let seed_hex = secret_to_hex(seed.expose_secret());
    let mut body = Zeroizing::new(String::with_capacity(512 + pk_hex.len()));
    body.push_str("{\n  \"warning\": ");
    body.push_str(&serde_json::to_string(WARNING).expect("JSON"));
    body.push_str(",\n  \"suite\": \"");
    body.push_str(&suite.id());
    body.push_str("\",\n  \"seed_hex\": \"");
    body.push_str(&seed_hex);
    body.push_str("\",\n  \"public_key_hex\": \"");
    body.push_str(&pk_hex);
    body.push_str("\",\n  \"fingerprint\": \"");
    body.push_str(&fp);
    body.push_str("\"\n}\n");
    let public = json!({ "suite": suite.id(), "public_key_hex": pk_hex, "fingerprint": fp });
    create(&a.out, a.force)?.write_all(body.as_bytes()).map_err(|e| CliError::failed(e.to_string()))?;
    create(&pub_out, a.force)?
        .write_all(serde_json::to_string_pretty(&public).expect("JSON").as_bytes())
        .map_err(|e| CliError::failed(e.to_string()))?;
    c.print(json!({
        "suite": suite.id(),
        "nist_category": suite.nist_category(),
        "fingerprint": fp,
        "public_key_bytes": sk.public_key().as_bytes().len(),
        "secret_key_file": a.out.display().to_string(),
        "public_key_file": pub_out.display().to_string(),
        "warning": WARNING,
    }))
}

/// Sign a message with a key file.
pub fn sign(a: SignArgs) -> Result<(), CliError> {
    let text = read_file(&a.key)?;
    let kf: KeyFile = serde_json::from_str(&text).map_err(|e| CliError::usage(format!("{}: {e}", a.key.display())))?;
    drop(text);
    let suite = parse_suite(&kf.suite)?;
    let bytes = secret_from_hex(&kf.seed_hex)
        .ok_or_else(|| CliError::usage("seed_hex is not valid hex (is this a public key file?)"))?;
    let seed = MasterSeed::from_slice(&bytes).map_err(|e| CliError::usage(e.to_string()))?;
    drop(bytes);
    let sk = HybridSecretKey::from_seed(&seed, suite);
    if to_hex(sk.public_key().as_bytes()) != kf.public_key_hex {
        return Err(CliError::usage("key file is inconsistent: the seed does not derive public_key_hex"));
    }
    let msg = message(&a.message, &a.message_file)?;
    let sig = hybrid::sign(&sk, &msg, a.ctx.as_bytes()).map_err(|e| CliError::failed(e.to_string()))?;
    let hex = to_hex(&sig.to_bytes());
    match a.out {
        Some(p) => {
            std::fs::write(&p, &hex).map_err(|e| CliError::failed(format!("{}: {e}", p.display())))?;
            eprintln!("signature ({} bytes, {}) written to {}", hex.len() / 2, suite.id(), p.display());
        }
        None => println!("{hex}"),
    }
    Ok(())
}

/// Verify a signature; exit code 1 if invalid.
pub fn verify(a: VerifyArgs) -> Result<(), CliError> {
    let text = read_file(&a.pubkey)?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| CliError::usage(format!("{}: {e}", a.pubkey.display())))?;
    let pk_hex = v["public_key_hex"].as_str().ok_or_else(|| CliError::usage("no public_key_hex in the key file"))?;
    let pk =
        HybridPublicKey::from_bytes(&from_hex(pk_hex).ok_or_else(|| CliError::usage("public_key_hex is not hex"))?)
            .map_err(|e| CliError::usage(e.to_string()))?;
    let sig_text = match std::fs::read_to_string(&a.sig) {
        Ok(s) => s,
        Err(_) => a.sig.clone(),
    };
    let sig =
        HybridSignature::from_bytes(&from_hex(sig_text.trim()).ok_or_else(|| CliError::usage("signature is not hex"))?)
            .map_err(|e| CliError::usage(format!("signature: {e}")))?;
    let msg = message(&a.message, &a.message_file)?;
    let report = hybrid::verify_report(&pk, &msg, a.ctx.as_bytes(), &sig);
    let valid = report.valid();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "valid": valid,
            "suite": pk.suite().id(),
            "fingerprint": to_hex(&pk.fingerprint()),
            "ml_dsa_half": report.ml_dsa,
            "slh_dsa_half": report.slh_dsa,
            "note": "for a half the suite does not define, true means correctly absent",
        }))
        .expect("JSON")
    );
    if valid { Ok(()) } else { Err(CliError::failed("signature does NOT verify")) }
}

/// List every suite with its category and sizes.
pub fn suites(c: &Client) -> Result<(), CliError> {
    let rows: Vec<_> = SignatureSuite::list_all()
        .iter()
        .map(|s| {
            json!({
                "id": s.id(),
                "name": s.name(),
                "hybrid": s.is_hybrid(),
                "nist_category": s.nist_category(),
                "public_key_bytes": s.encoded_public_key_len(),
                "signature_bytes": s.encoded_signature_len(),
                "default": *s == SignatureSuite::DEFAULT,
            })
        })
        .collect();
    c.print(serde_json::Value::Array(rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_hex_round_trips_every_byte() {
        let all: Vec<u8> = (0..=255).collect();
        let h = secret_to_hex(&all);
        assert_eq!(&*h, &to_hex(&all));
        assert_eq!(&*secret_from_hex(&h).unwrap(), &all);
        assert_eq!(&*secret_from_hex(&h.to_uppercase()).unwrap(), &all);
        for bad in ["0", "0g", "zz", "0:", "@0", "/0"] {
            assert!(secret_from_hex(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn keygen_sign_verify_round_trip_and_tamper() {
        let dir = std::env::temp_dir().join(format!("qstate-cli-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("k.json");
        let c = Client::new("http://127.0.0.1:9", true).unwrap();
        keygen(KeygenArgs { suite: "mldsa44".into(), out: key.clone(), pub_out: None, force: true }, &c).unwrap();
        let pubf = dir.join("k.pub.json");
        assert_eq!(default_pub_path(&key), pubf, "the documented `--pubkey key.pub.json` name");
        assert_eq!(default_pub_path(&dir.join("k")), dir.join("k.pub.json"));
        assert_eq!(default_pub_path(&dir.join("k.key")), dir.join("k.key.pub.json"));
        let pub_text = std::fs::read_to_string(&pubf).unwrap();
        assert!(!pub_text.contains("seed_hex"));
        let sigf = dir.join("sig.hex");
        sign(SignArgs {
            key: key.clone(),
            message: Some("hello".into()),
            message_file: None,
            ctx: DEFAULT_CTX.into(),
            out: Some(sigf.clone()),
        })
        .unwrap();
        let ok = verify(VerifyArgs {
            pubkey: pubf.clone(),
            message: Some("hello".into()),
            message_file: None,
            sig: sigf.display().to_string(),
            ctx: DEFAULT_CTX.into(),
        });
        assert!(ok.is_ok());
        let bad = verify(VerifyArgs {
            pubkey: pubf.clone(),
            message: Some("hellO".into()),
            message_file: None,
            sig: sigf.display().to_string(),
            ctx: DEFAULT_CTX.into(),
        });
        assert_eq!(bad.unwrap_err().code, 1);
        let wrong_ctx = verify(VerifyArgs {
            pubkey: pubf,
            message: Some("hello".into()),
            message_file: None,
            sig: sigf.display().to_string(),
            ctx: "other".into(),
        });
        assert_eq!(wrong_ctx.unwrap_err().code, 1);
        // Refuses to overwrite without --force.
        assert!(keygen(KeygenArgs { suite: "mldsa44".into(), out: key, pub_out: None, force: false }, &c).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
