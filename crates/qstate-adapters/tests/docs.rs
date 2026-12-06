//! docs/ADAPTERS.md stays in step with the code: every capability of every adapter is named, with
//! both integration levels, and the example commands it lists exist.

use std::path::PathBuf;

use qstate_adapters::{bitcoin, custody, ethereum, solana};

fn doc() -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/ADAPTERS.md");
    std::fs::read_to_string(p).expect("docs/ADAPTERS.md exists")
}

#[test]
fn adapters_doc_names_every_capability_and_level() {
    let d = doc();
    for caps in [bitcoin::CAPABILITIES, ethereum::CAPABILITIES, solana::CAPABILITIES, custody::CAPABILITIES] {
        for c in caps {
            assert!(d.contains(c.name), "docs/ADAPTERS.md does not mention capability {}", c.name);
        }
    }
    assert!(d.contains("application-level") && d.contains("requires-consensus-change"));
    assert!(d.contains(qstate_adapters::DISCLAIMER));
}

#[test]
fn adapters_doc_examples_exist() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let d = doc();
    for line in d.lines().filter(|l| l.contains("--example ")) {
        let name = line.split("--example ").nth(1).unwrap().split([' ', '`']).next().unwrap();
        let in_crate = root.join("examples").join(format!("{name}.rs"));
        let in_root = root.join("../../examples").join(format!("{name}.rs"));
        assert!(in_crate.exists() || in_root.exists(), "example {name} listed in docs/ADAPTERS.md does not exist");
    }
}
