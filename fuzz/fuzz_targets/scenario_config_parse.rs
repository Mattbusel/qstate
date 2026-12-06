//! qstate-eval scenario files (TOML or JSON) and `--set KEY=VALUE` overrides, on arbitrary text.
//!
//! Parsing and validation never panic. A configuration that parses and validates must also write
//! out as the `config.toml` every report carries (`to_toml`), and that file must parse back to the
//! same configuration: "re-run with --config <run>/config.toml" has to reproduce the run's settings.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qstate_eval::ScenarioConfig;

fn check(cfg: &ScenarioConfig) {
    if cfg.validate().is_err() {
        return;
    }
    let toml = cfg.to_toml();
    let back = ScenarioConfig::from_toml_str(&toml)
        .unwrap_or_else(|e| panic!("a validated configuration does not re-parse from its config.toml: {e}\n{toml}"));
    assert_eq!(&back, cfg, "config.toml does not reproduce the configuration:\n{toml}");
    // Cheap derived values every run computes from a validated configuration.
    let _ = (cfg.epoch_ms(), cfg.capabilities(), cfg.strategy(), cfg.sweep_intervals_ms(), cfg.flatten());
}

// The first byte selects the input form (0 = TOML, 1 = JSON, 2 = `--set` lines); the rest is the text.
fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else { return };
    let Ok(text) = std::str::from_utf8(rest) else { return };
    match selector % 3 {
        0 => {
            if let Ok(cfg) = ScenarioConfig::from_toml_str(text) {
                check(&cfg);
            }
        }
        1 => {
            if let Ok(cfg) = ScenarioConfig::from_json_str(text) {
                check(&cfg);
            }
        }
        _ => {
            // One `key=value` override per line, applied to the defaults (as `--set` and the
            // QSTATE_<SECTION>_<FIELD> environment variables are).
            let mut cfg = ScenarioConfig::default();
            let sets: Vec<&str> = text.lines().filter(|l| l.contains('=')).take(16).collect();
            if cfg.apply_overrides(&sets).is_ok() {
                check(&cfg);
            }
        }
    }
});
