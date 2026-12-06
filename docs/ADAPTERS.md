# Blockchain and custody adapters (`crates/qstate-adapters`)

Experimental research software. Not audited. Not production-certified.

Every adapter in this crate is **application-level**: it works with the unmodified chain, and the
chain's own on-chain security is unchanged. qstate (a `t`-of-`n` key set of FIPS 204 ML-DSA /
FIPS 205 SLH-DSA keys, see `qstate::SignatureSuite`) authorizes the chain-native digest **off chain**,
and a policy gate refuses to release it to the existing classical signer without that quorum. The
transaction that reaches the network is still authorized by ECDSA / Schnorr (Bitcoin), ECDSA
(Ethereum EOAs) or Ed25519 (Solana), which are **not post-quantum**. Anyone who can forge those
classical signatures, or who reaches the classical key without going through the gate, bypasses
qstate entirely. Native on-chain verification of ML-DSA / SLH-DSA is a **requires-consensus-change**
capability; it is listed below for each chain and implemented nowhere in this repository.

Each module exports `INTEGRATION_LEVEL` and a `CAPABILITIES` table (name, level, implemented or not,
description); a unit test fails if any `requires-consensus-change` row claims to be implemented, and
`tests/docs.rs` fails if this file stops naming every capability.

## Summary

| adapter | integration level | what works today (implemented, tested) | what would need a consensus change | limits |
|---|---|---|---|---|
| `bitcoin` | application-level | `bip143-p2wpkh-cosign-gate`, `bip341-p2tr-keypath-cosign-gate`: real BIP-143 / BIP-341 sighashes (via the `bitcoin` crate 0.32), released to a secp256k1 co-signer only with a qstate quorum, once each; `psbt-like-input`: organization-supplied unsigned transaction + spent outputs | `native-pq-output-type`: outputs whose spend Bitcoin consensus verifies with ML-DSA / SLH-DSA (a soft fork; none deployed). BIP-360 "Pay-to-Merkle-Root (P2MR)" is a Draft soft-fork proposal that removes the key-path spend and states it does not itself add post-quantum signatures | on-chain spend still ECDSA / Schnorr; P2WPKH and P2TR key path only (no script path, legacy, P2WSH, P2SH-wrapped); synthetic keys; the secp256k1 secret key type is not zeroized on drop |
| `ethereum` | application-level | `eip712-digest-gate` (EIP-712 typed data incl. nested structs, arrays, all atomic types), `eip191-digest-gate` (`0x45` personal_sign, `0x00` intended validator), `smart-account-offchain-cosigner` pattern (the gate is the implemented part; no contract is shipped) | `onchain-ml-dsa-verification` (precompile proposals EIP-8051 and EIP-8355, both Draft; or EVM bytecode with unmeasured gas), `onchain-slh-dsa-verification` | chain verifies ECDSA only; `primaryType: EIP712Domain` refused; integers outside the u64 / i64 range must be JSON strings (decimal or `0x` hex) |
| `solana` | application-level | `legacy-message-gate` (legacy message serialization and strict parsing without `solana-sdk`), `versioned-message-gate` (opaque `0x80`-prefixed bytes) | `onchain-pq-verification`: no ML-DSA / SLH-DSA precompile or syscall; every supported signature exceeds the 1232-byte transaction | runtime checks Ed25519 only; synthetic account keys are not necessarily valid Ed25519 points; compute-unit cost of PQ verification not measured |
| `custody` | application-level | `tiered-role-quorum-policy`, `withdrawal-lifecycle` (nonces, request ids, replay refusal), `signed-hash-chained-audit-log`, `key-ceremony-and-recovery` | `onchain-policy-enforcement`: a chain enforcing the custody policy with PQ signatures itself | in-process model: `qstate::Committee` holds all shares of a sharing (stand-in for `n` custodians); no authenticated transport; recovery authorization is a single point of trust; refresh not verifiable (gap G2) |
| `qstate` (native ledger, in `eval`) | application-level | `transfer`, `data`, `rotate` on `qstate::chain::Ledger` (the library's reference ledger, not a deployed chain) | n/a | see `qstate::chain` docs |

### Facts behind the "consensus change" column (checked 2026-12-06)

* **Bitcoin.** bitcoin/bips at commit `5fd96e9` lists BIP-360 "Pay-to-Merkle-Root (P2MR)",
  `Layer: Consensus (soft fork)`, `Status: Draft`. Its text: the proposal "does not include the
  introduction of post-quantum signature schemes" and "does not, by itself, protect against short
  exposure quantum attacks". Nothing in qstate implements or depends on it.
* **Ethereum.** ethereum/EIPs: EIP-8051 "Precompile for ML-DSA signature verification" (Draft,
  created 2025-10-15) and EIP-8355 "Precompiles for ML-DSA Verification" (Draft, created 2026-07-30).
  Neither is scheduled or deployed. Per-member signature sizes (FIPS 204/205, from
  `qstate::suite`): ML-DSA 2,420 / 3,309 / 4,627 bytes (44 / 65 / 87); SLH-DSA 7,856 to 49,856 bytes.
* **Solana.** `solana-packet` 4.5.0: `PACKET_DATA_SIZE = 1280 - 40 - 8` = 1232 bytes per transaction.
  `solana-program-runtime` 4.4.2: `MAX_COMPUTE_UNIT_LIMIT = 1_400_000` per transaction,
  `DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT = 200_000` per instruction. The smallest supported PQ
  signature (ML-DSA-44, 2,420 bytes) does not fit in one transaction.

## Conformance evidence

| check | source | where |
|---|---|---|
| BIP-143 Native P2WPKH sighash and its deterministic ECDSA signature (byte for byte, released by the gate) | bitcoin/bips `bip-0143.mediawiki` | `src/bitcoin.rs` unit test; `workloads/bitcoin-psbt-like.jsonl` line `bip143-native-p2wpkh` |
| BIP-341 key-path sighashes, all 7 inputs and hash types; output key and exact witness for the input without a script tree | bitcoin/bips `bip-0341/wallet-test-vectors.json` (vendored) | `tests/vectors.rs`; 7 lines of `bitcoin-psbt-like.jsonl` |
| EIP-712 "Mail": encodeType, typeHash, encodeData, hashStruct, domain separator, digest | ethereum/EIPs `assets/eip-712/Example.js` | `src/ethereum.rs` unit test; `ethereum-eip712.jsonl` line `eip712-mail` |
| EIP-712 permit, batch (arrays, `bytesN`, `int64`, salted domain) and order (nested structs, `uint128`, fixed and dynamic arrays) | ethers 6.17.0 `TypedDataEncoder.hash` (independent implementation, `scripts/workloads/eip712_ref.js`) | `ethereum-eip712.jsonl` `expect_digest` |
| EIP-191 personal_sign and Keccak-256 | ethers v6.17.0 documentation values | `src/ethereum.rs` unit test |
| compact-u16 encodings | `solana-short-vec` 3.3.0 test vectors | `src/solana.rs` unit test |
| legacy Solana messages (1 and 2 instructions) and a v0 message | independent Python encoder (`scripts/workloads/make_workloads.py`) | `solana-messages.jsonl` `expect_digest` |

Provenance, pinned commits and SHA-256 of every fetched file: `crates/qstate-adapters/tests/vectors/MANIFEST.md`.

## Workloads

Format: JSON Lines, one synthetic transaction per line, schema `workloads/schema.json` (JSON Schema
2020-12; also `qstate_adapters::workload::SCHEMA_JSON`). `chain` defaults to `qstate`, so the lines
`qstate-node` accepts on `POST /api/v1/workload/upload` (`{"type":"transfer","amount":5}`,
`{"type":"data","bytes":256}`, `{"type":"data","hex":"00ff"}`) are valid here too. Unknown fields are
errors; every problem is reported with its line number.

| chain | types | required fields |
|---|---|---|
| `qstate` (default) | `transfer`, `data`, `rotate` | `amount`; exactly one of `bytes` / `hex`; none |
| `bitcoin` | `p2wpkh`, `p2tr`, `psbt-like`, `raw-sighash` | `amount` (sats); `hex` (unsigned tx) + `input` + `prevouts`; `hex` (32 bytes) |
| `ethereum` | `eip712`, `eip191`, `raw-digest` | `typed_data`; one of `message` / `hex`; `hex` (32 bytes) |
| `solana` | `transfer`, `message` | `amount` (lamports); `hex` (message bytes) |
| `custody` | `withdrawal` | `amount`, `asset`, `to` |

Common optional fields: `id`, `signers` (how many members authorize; default `t`, custody: the tier
quorum with required roles first), `tamper` (members sign a different message: must be rejected),
`replay_of` (resubmit an earlier item's signed artifact: must be rejected), `wait_s` (custody: time
between quorum and execution), `sighash_type` (bitcoin), `expect` (`authorized` / `rejected`),
`expect_digest` (hex the adapter must compute: a conformance check), `note`.

Samples (every line carries `expect`; the tests run all of them and fail on any mismatch):
`payments-small.jsonl`, `custody-mixed.jsonl`, `bitcoin-psbt-like.jsonl`, `ethereum-eip712.jsonl`,
`solana-messages.jsonl`. Everything in a workload is public: never put real keys or customer data in
one. Regenerate the samples with `scripts/workloads/make_workloads.py` (header has the commands).

Run your own:

```text
cargo run --release -p qstate-adapters --example load_workload -- my-workload.jsonl \
    --nodes 7 --threshold 4 --suite mldsa65 --seed 1 --threads 4 \
    --policy my-custody-policy.json --json out.json --csv out.csv
```

(`--validate-only` checks a file without signing; `--seed os` uses OS randomness. The custody policy
JSON has the shape of `qstate_adapters::custody::CustodyPolicy`; `CustodyPolicy::example(n, t)` is
the default.)

## Evaluation hook (for `qstate-eval` and other harnesses)

```rust
use qstate_adapters::{EvalParams, evaluate_workload, WorkloadEvaluation};

let params = EvalParams {
    nodes: 5, threshold: 3,
    suite: "mldsa87+slh-shake-256f".parse()?,
    seed: Some(1),            // reproducible synthetic keys; None = OS randomness
    threads: 4,               // one rayon pool for signing and verification (0 = default)
    chain_id: 7001,           // native ledger
    initial_balance: 1_000_000_000_000,
    custody_policy: None,     // None = CustodyPolicy::example(n, t)
    max_items: None,
};
let r: WorkloadEvaluation = evaluate_workload("workloads/custody-mixed.jsonl", &params)?;
```

* `qstate_adapters::workload::{load_workload, parse_workload, Workload::validate}` load and validate
  without evaluating; errors are `AdapterError::Workload(Vec<WorkloadError { line, id, message }>)`.
* `evaluate_items(&[WorkloadItem], &params)` evaluates items built in code;
  `eval::evaluate_with(&workload, &params, &mut registry)` uses a registry with custom adapters.
* `EvalParams` is `serde` (all fields optional, unknown fields refused), so a scenario file can embed it.
* Result (`serde`): `label` (the honesty label), `disclaimer`, `source`, `workload_sha256`, `params`
  (suite id, NIST category, seed, configured and effective threads, custody policy fingerprint),
  `initial_keyset`, `final_keyset_epoch`, `started_unix_ms`, `wall_ms`, `items` (one row per item:
  line, id, chain, type, integration level, outcome, reason, expected, matches, digest,
  expected/matching digest, detail, signers, authorization bytes, key set epoch, timings
  `prepare_us` / `sign_us` / `verify_us` / `total_us`), and `summary` (counts, mismatches, per-chain
  counts and item-time percentiles, sign / verify / total percentiles: nearest rank over the item
  rows). `WorkloadEvaluation::to_csv()` gives the raw rows (RFC 4180).
* Timings are single samples per item, measured on the running machine: raw data, not a benchmark.
  Signing runs the selected members in parallel; gate and ledger verification check the members'
  signatures in parallel; custody verification is sequential per approval and includes one signed
  audit-log entry per approval. `prepare_us = total_us - sign_us - verify_us` (digest building,
  classical Bitcoin signing, rotation key generation).
* Secrets never appear in the result: `tests/secret_leak.rs` re-derives every secret a seeded run
  creates and searches the JSON and CSV for them (hex, upper-case hex, base64).

## Plugging in a custom chain

Implement `qstate_adapters::ChainAdapter` and register it:

```rust
use qstate_adapters::{Accepted, ChainAdapter, IntegrationLevel, Rejected, Registry, eval::SignerHandle};
use qstate_adapters::gate::{PolicyGate, adapter_context, adapter_message};
use qstate_adapters::workload::WorkloadItem;

struct MyChain { gate: PolicyGate }

impl ChainAdapter for MyChain {
    fn chain(&self) -> &str { "my-chain" }                       // [a-z][a-z0-9-]*, <= 32 chars
    fn integration_level(&self) -> IntegrationLevel { IntegrationLevel::ApplicationLevel }
    fn item_types(&self) -> Vec<&'static str> { vec!["payment"] }
    fn validate(&self, item: &WorkloadItem) -> Result<(), String> {
        item.require(&[("amount", item.amount.is_some())])
    }
    fn evaluate(&mut self, item: &WorkloadItem, signer: &mut SignerHandle<'_>)
        -> qstate_adapters::Result<Result<Accepted, Rejected>>
    {
        let digest = my_signing_digest(item);                      // your chain's real sighash
        let msg = adapter_message("my-chain", "payment", &digest);  // domain-separated
        let ctx = adapter_context("my-chain");                      // FIPS 204/205 context string
        let auths = signer.authorize(&msg, &ctx)?;                  // timed; honours signers / tamper
        let gate = &mut self.gate;
        Ok(signer.verify(|ks| gate.approve(ks, &msg, &ctx, &auths)) // timed; t-of-n, released once
            .map(|_| Accepted { digest_hex: Some(qstate::hash::to_hex(&digest)), detail: None }))
    }
}

let mut registry = Registry::builtin(&params)?;
registry.register(Box::new(MyChain { gate: PolicyGate::new() }))?;
let r = qstate_adapters::eval::evaluate_with(&workload, &params, &mut registry)?;
```

Lines with `"chain": "my-chain"` are then validated and evaluated by your adapter (the closure passed
to `SignerHandle::verify` runs on the evaluation's rayon pool and must be `Send`). If your adapter
puts anything on chain itself, set its integration level honestly. Full runnable version:
`crates/qstate-adapters/examples/custom_chain.rs`.

## Examples

| command | shows |
|---|---|
| `cargo run --release -p qstate-adapters --example bitcoin_cosign` | BIP-143 vector; P2WPKH and P2TR synthetic spends; short quorum refused; classical signature only after release; replay refused |
| `cargo run --release -p qstate-adapters --example ethereum_eip712` | EIP-712 Mail digest; gate; different typed data refused; EIP-191 |
| `cargo run --release -p qstate-adapters --example solana_message` | legacy message build / parse; gate; why PQ signatures do not fit a transaction |
| `cargo run --release -p qstate-adapters --example custody_workflow` | ceremony, tiers, roles, time locks, refusals, node recovery, audit-log verification and tamper detection |
| `cargo run --release -p qstate-adapters --example load_workload -- <file>` | evaluate any workload, write JSON / CSV |
| `cargo run --release -p qstate-adapters --example custom_chain` | a custom `ChainAdapter` next to built-in chains |
| `cargo run --release --example sign_verify_suites [-- --all]` | minimal sign / verify per suite |
| `cargo run --release --example threshold_authorization` | `t`-of-`n` authorization and its refusals |
| `cargo run --release --example evolving_custody` | ratchet + proactive custody refresh + re-deal |
| `cargo run --release --example ledger_integration` | embedding `qstate::chain::Ledger` |

Tests: `cargo test --release -p qstate-adapters` (unit tests, official vectors, every sample workload,
the schema against the Rust validator, the custom-chain path, the secret-leak scan).
