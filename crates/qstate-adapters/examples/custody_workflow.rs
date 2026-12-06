//! Institutional custody workflow, entirely at application level, with synthetic data.
//!
//! Key ceremony (5 node keys, 3-of-5 key set, 3-of-5 proactive Shamir custody of every node seed),
//! a vault with tiered role quorums, allowlist and time locks, the withdrawal lifecycle with replay
//! protection, a node loss and recovery, and a verification of the hybrid-signed, hash-chained audit
//! log (including tamper detection).
//!
//! Run: `cargo run --release -p qstate-adapters --example custody_workflow`

use qstate::hash::to_hex;
use qstate::policy::{Authorization, KeySet};
use qstate::ratchet::NodeKeyState;
use qstate::{HybridSecretKey, MasterSeed, SignatureSuite};
use qstate_adapters::custody::{
    APPROVAL_CTX, AuditEvent, AuditLog, CustodyError, CustodyPolicy, DAY_S, Status, Vault, WithdrawalRequest,
    default_approvers, key_ceremony, pick_approvers, recover_node,
};
use qstate_adapters::gate::SeedRoot;

fn approve(
    nodes: &[NodeKeyState],
    keyset: &KeySet,
    req: &WithdrawalRequest,
    who: &[u8],
) -> qstate::Result<Vec<Authorization>> {
    who.iter()
        .map(|&i| keyset.authorize(i, nodes[usize::from(i)].secret_key(), &req.approval_message(), APPROVAL_CTX))
        .collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("{}\n", qstate_adapters::DISCLAIMER);
    let suite = SignatureSuite::DEFAULT;
    let root = SeedRoot::new(Some(31337));

    // 1. Key ceremony.
    let mut cer = key_ceremony(5, 3, suite, &mut root.stream("ceremony", &[]))?;
    println!(
        "ceremony: 5 node keys ({}), key set {}, custody epoch {}",
        suite.id(),
        &cer.transcript.keyset[..16],
        cer.transcript.custody_epoch
    );

    // 2. Vault: example policy, default roles (operator, risk, compliance, executive, operator).
    let approvers = default_approvers(5);
    let policy = CustodyPolicy::example(5, 3);
    for t in &policy.tiers {
        println!(
            "  tier {:<6} <= {:>11}: {} approvals, roles {:?}, time lock {} s",
            t.name, t.max_amount, t.approvals, t.required_roles, t.time_lock_s
        );
    }
    let audit_key = HybridSecretKey::from_seed(&MasterSeed::from_rng(&mut root.stream("audit-key", &[]))?, suite);
    let mut vault = Vault::new("treasury", cer.keyset.clone(), approvers.clone(), policy, audit_key, 0)?;
    vault.record(1, AuditEvent::KeyCeremony { transcript: cer.transcript.clone() })?;

    // 3. Small withdrawal: 3 approvals, no lock.
    let mut now = 100;
    let small = vault.request("BTC", 2_500, "cold-storage-1", now)?;
    let tier = vault.policy().tier_for(small.amount).unwrap().clone();
    let who = pick_approvers(&approvers, &tier, None);
    for a in approve(&cer.nodes, vault.keyset(), &small, &who)? {
        vault.approve(&small.id(), &a, now)?;
    }
    let x = vault.execute(&small.id(), now)?;
    println!("\nsmall 2,500 BTC units: executed by members {:?}", x.approvers);
    assert!(matches!(vault.execute(&small.id(), now + 1), Err(CustodyError::Replay(_))));
    println!("  executing it again: refused (replay)");

    // 4. Medium withdrawal: 4 approvals including risk, 1 h time lock.
    now += 60;
    let medium = vault.request("BTC", 250_000, "treasury-ops-2", now)?;
    let mtier = vault.policy().tier_for(medium.amount).unwrap().clone();
    let who = pick_approvers(&approvers, &mtier, None);
    for a in approve(&cer.nodes, vault.keyset(), &medium, &who)? {
        vault.approve(&medium.id(), &a, now)?;
    }
    let early = vault.execute(&medium.id(), now + 10).unwrap_err();
    println!("medium 250,000: approved by {:?}; executing 10 s later refused ({early})", vault.approvals(&medium.id()));
    vault.execute(&medium.id(), now + 3_600)?;
    println!("  executed after the 1 h lock");

    // 5. Refusals: allowlist, quorum, forged approval, resubmitted bundle.
    now += 3_700;
    assert!(matches!(vault.request("BTC", 100, "attacker-wallet", now), Err(CustodyError::NotAllowlisted(_))));
    println!("destination not on the allowlist: refused");
    let large = vault.request("BTC", 60_000_000, "cold-storage-1", now)?;
    for a in approve(&cer.nodes, vault.keyset(), &large, &[0, 1, 2])? {
        vault.approve(&large.id(), &a, now)?;
    }
    let gap = vault.execute(&large.id(), now).unwrap_err();
    println!("large 60,000,000 with 3 approvals: refused ({gap})");
    let wrong = approve(&cer.nodes, vault.keyset(), &small, &[3])?; // approval of another request
    assert_eq!(vault.approve(&large.id(), &wrong[0], now), Err(CustodyError::InvalidApproval(3)));
    println!("approval signed for another request: refused");
    let bundle = approve(&cer.nodes, vault.keyset(), &small, &[0, 1, 2])?;
    assert!(matches!(vault.submit_signed(small.clone(), &bundle, now), Err(CustodyError::Replay(_))));
    println!("resubmitted signed bundle of an executed request: refused (replay)");

    // 6. Node 3 is lost; recover its key from 3 custodians' shares, check it, re-deal custody.
    cer.refresh_custody()?;
    let lost = 3u8;
    let recovered = recover_node(&cer.custody[usize::from(lost)], &[0, 1, 4], &cer.keyset, lost, 0)?;
    assert_eq!(recovered.public_key(), cer.keyset.member(lost).unwrap());
    let custody_epoch = cer.custody[usize::from(lost)].epoch();
    vault.record(
        now,
        AuditEvent::NodeRecovered { member: lost, fingerprint: to_hex(&recovered.fingerprint()), custody_epoch },
    )?;
    cer.nodes[usize::from(lost)] = recovered;
    cer.redeal(lost, &mut root.stream("redeal", &[]))?;
    println!(
        "\nnode {lost} recovered from custodians 0, 1, 4 at custody epoch {custody_epoch}; custody re-dealt (epoch {})",
        cer.custody[usize::from(lost)].epoch()
    );
    // The recovered node approves the large withdrawal; with risk and compliance present it executes.
    for a in approve(&cer.nodes, vault.keyset(), &large, &[3, 4])? {
        vault.approve(&large.id(), &a, now)?;
    }
    assert!(matches!(vault.status(&large.id()), Some(Status::Approved { .. })));
    vault.execute(&large.id(), now + DAY_S)?;
    println!(
        "large withdrawal executed after the 24 h lock, members {:?} (incl. the recovered node)",
        vault.approvals(&large.id())
    );

    // 7. Audit log.
    let entries = vault.audit().entries().to_vec();
    let pk = vault.audit().public_key().clone();
    AuditLog::verify(&entries, &pk, Some(vault.audit().head()))?;
    println!(
        "\naudit log: {} entries, hash chain and every signature verify, head {}",
        entries.len(),
        &to_hex(&vault.audit().head())[..16]
    );
    let mut tampered = entries.clone();
    if let Some(AuditEvent::Requested { destination, .. }) =
        tampered.iter_mut().map(|e| &mut e.event).find(|ev| matches!(ev, AuditEvent::Requested { .. }))
    {
        *destination = "attacker-wallet".into();
    }
    let err = AuditLog::verify(&tampered, &pk, None).unwrap_err();
    println!("edited destination in entry {}: detected ({})", err.seq, err.reason);
    println!("\nApplication level only: the chain still sees only its own classical signature.");
    Ok(())
}
