//! An evolving node key and the proactive custody of its seed (native Rust integration example).
//!
//! Layer B: the node's 32-byte master seed is Shamir-shared 3-of-5 and refreshed (HJKY zero-sharing):
//! every share changes, the seed does not, and shares of different refresh epochs do not combine.
//! Layer A: the node key ratchets forward with fresh entropy; the old seed and key are erased; custody
//! is re-dealt for the new seed. `Committee` holds all shares in one process, a stand-in for five
//! custodians (crates/qstate-node does this over HTTP).
//!
//! Run: `cargo run --release --example evolving_custody`

use qstate::hash::to_hex;
use qstate::shamir::{self, Params};
use qstate::{Committee, NodeKeyState, SignatureSuite};
use rand::rngs::SysRng;
use rand_core::TryRng;
use zeroize::Zeroizing;

fn main() -> qstate::Result<()> {
    let params = Params::new(3, 5)?;
    let node = NodeKeyState::generate(SignatureSuite::DEFAULT)?;
    println!("node key epoch {}, fingerprint {}", node.epoch(), to_hex(&node.fingerprint()[..8]));

    // Deal the seed to five custodians and refresh three times.
    let mut custody = Committee::deal(node.seed().expose_secret(), params, &mut SysRng)?;
    let first_share = custody.share(1).expect("share 1").clone();
    for _ in 0..3 {
        custody.refresh_round()?;
    }
    assert!(custody.verify_integrity());
    let now = custody.share(1).expect("share 1");
    assert_ne!(first_share.expose_data(), now.expose_data());
    let rebuilt = custody.reconstruct(&[2, 4, 5])?;
    assert_eq!(rebuilt.as_slice(), node.seed().expose_secret());
    println!("custody epoch {}: every share changed, shares 2, 4, 5 still rebuild the seed", custody.epoch());

    // Mixing an old share with current ones is refused (and would not give the seed).
    let mixed = shamir::reconstruct(&[
        first_share.clone(),
        custody.share(2).unwrap().clone(),
        custody.share(3).unwrap().clone(),
    ]);
    println!("epoch-0 share + two epoch-{} shares: {}", custody.epoch(), mixed.unwrap_err());
    assert!(custody.reconstruct(&[1, 2]).is_err());
    println!("two shares: refused (threshold 3)");

    // Ratchet the node key with fresh entropy: new key, old seed and key erased.
    let old_fp = node.fingerprint();
    let mut fresh = Zeroizing::new([0u8; 32]);
    SysRng.try_fill_bytes(fresh.as_mut_slice()).map_err(|_| qstate::Error::Rng)?;
    let (node, statement) = node.evolve(fresh.as_slice())?;
    assert_eq!(statement.old_fingerprint, old_fp);
    assert_eq!(statement.new_fingerprint, node.fingerprint());
    println!(
        "ratchet: epoch {} -> {}, key {} -> {}",
        statement.from_epoch,
        statement.to_epoch,
        to_hex(&old_fp[..8]),
        to_hex(&node.fingerprint()[..8])
    );

    // The old custody shares still rebuild the OLD seed until they are erased (DESIGN.md Finding 2),
    // so custody is re-dealt for the new seed and the old sharing dropped.
    let old_seed = custody.reconstruct(&[1, 2, 3])?;
    assert_ne!(old_seed.as_slice(), node.seed().expose_secret());
    drop(custody);
    let custody = Committee::deal(node.seed().expose_secret(), params, &mut SysRng)?;
    assert_eq!(custody.reconstruct(&[1, 3, 5])?.as_slice(), node.seed().expose_secret());
    println!("custody re-dealt for the epoch-{} seed; the old sharing is dropped (zeroized)", node.epoch());
    Ok(())
}
