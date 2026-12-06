//! Cross-check (review finding): the same adversary capabilities must give the same signing verdict
//! in qstate-eval's model and simulator as on the live lab network. Custody shares are shares of the
//! signing seeds (DESIGN.md Layer B), so an adversary that only reads custody shares from `t` nodes in
//! one epoch can sign on the lab (`keys_via_custody`), and the evaluation must say so too.
//!
//! Simulated operational attack (classical simulation; no quantum cryptanalysis performed).

use std::net::SocketAddr;

use qstate::sim::{self, Capabilities, SimConfig, Strategy};
use qstate_eval::security::model;
use qstate_node::config::{Capability, LabConfig};
use qstate_node::{Lab, LabOptions};

const N: u8 = 5;
const T: u8 = 3;

fn lab_can_sign(caps: &[Capability], nodes: &[u8]) -> bool {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    rt.block_on(async {
        let mut config = LabConfig::default();
        config.network.nodes = N;
        config.network.threshold = T;
        config.network.suite = "mldsa44".parse().unwrap();
        config.network.refresh_interval_ms = 0;
        let lab = Lab::start(LabOptions {
            public_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            internal_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            config,
            echo_logs: false,
        })
        .await
        .unwrap();
        let mut can = false;
        for &id in nodes {
            let v = lab.coordinator.compromise(id, Some(caps.to_vec())).await.unwrap();
            can = v["assessment"]["can_sign"].as_bool().unwrap();
        }
        lab.shutdown().await;
        can
    })
}

fn eval_can_sign(caps: &[&str], k: u8) -> (bool, bool) {
    // Same shape as the lab run: k nodes compromised in one epoch, no refresh in between.
    let c = SimConfig::new(N, T, k, 1)
        .with_strategy(Strategy::Fixed(Vec::new()))
        .with_capabilities(Capabilities::from_names(caps).unwrap())
        .with_seed(7)
        .with_custody_of_seeds(true);
    let r = sim::run(&c).unwrap();
    let claim_not_guaranteed = !model::predict(&c).signing.guaranteed();
    (!r.epochs_with_signing_capability.is_empty(), claim_not_guaranteed)
}

#[test]
fn share_reads_alone_reach_signing_keys_in_both_tools() {
    // t nodes, read-shares only.
    let lab = lab_can_sign(&[Capability::ReadShares], &[1, 2, 3]);
    let (sim, open) = eval_can_sign(&["read-shares"], T);
    assert!(lab, "lab: t custody shares rebuild every current seed");
    assert_eq!(sim, lab, "qstate-eval simulator disagrees with the lab adversary");
    assert!(open, "the model must not guarantee signing when custody falls");

    // t - 1 nodes: neither tool can sign.
    let lab = lab_can_sign(&[Capability::ReadShares], &[1, 2]);
    let (sim, _) = eval_can_sign(&["read-shares"], T - 1);
    assert!(!lab && !sim, "t - 1 share holders must not give signing capability (lab {lab}, sim {sim})");
}
