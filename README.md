# qstate

Experimental Rust library: post-quantum hybrid signatures (ML-DSA-87 **and** SLH-DSA, both required), `t`-of-`n`
authorization by independent keys that evolve each epoch, and proactively refreshed Shamir custody of each node's
key seed. Includes a mobile-adversary simulator, a distributed demo and a replay-protected ledger example.

**Research prototype. Not audited. Do not protect anything of value with it.** The underlying RustCrypto `ml-dsa`
0.1.2 and `slh-dsa` 0.2.0 crates state they have never been independently audited. No new primitive and no new
security proof are offered.

## What it is

- **Signing (layer A).** Each node holds its own ML-DSA-87 + SLH-DSA-SHAKE-256f/s key derived from a 32-byte seed.
  The seed evolves per epoch: `seed_{e+1} = SHAKE256(tag, seed_e, fresh_entropy, e)`; the old one is zeroized. An
  action needs `t` valid hybrid signatures from the current key set. Rotating the key set needs `t` current
  signatures. No private key is ever reconstructed.
- **Custody (layer B).** Each seed is Shamir-shared `t`-of-`n` over GF(2^8) and refreshed with Herzberg-Jarecki-
  Krawczyk-Yung zero-sharing, so shares from different epochs do not combine. Recovering a crashed node
  reconstructs its seed on that node only.
- **Ledger.** Accounts bound to key sets; rejects same-chain replay, cross-chain replay, stale-epoch and expired
  transactions. Not a blockchain: no consensus, no networking.

## Measured results

Intel i7-13700KF, Windows 11, rustc 1.100.0, single thread unless stated. Shared desktop in use, so timings vary up
to ~26% between runs. Source: [`bench-results/`](bench-results/SUMMARY.md).

| | result |
|---|---|
| hybrid sign (ML-DSA-87 + SLH-DSA-256f) | 95.41 ms median (SLH-DSA 93.18 ms, ML-DSA 1.15 ms) |
| hybrid verify, 256f / 256s | 2.57 ms / 1.30 ms |
| key evolution (ratchet + keygen + erase), 256f | 4.77 ms |
| custody refresh round, 32-byte seed, n = 5 / 16 | 10.44 µs / 46.15 µs |
| batch verify 96 signatures, 1 / 24 threads | 247.75 ms / 20.76 ms (11.93x) |
| hybrid signature size, 256f / 256s | 54,485 / 34,421 bytes |
| 3-of-5 signed transaction | 163,582 bytes |
| simulator: 3-of-5, adversary takes 1 node per epoch, 40 epochs, 16 seeded runs | evolving state: 0/16 recover a seed or can sign. Static keys: 16/16 recover |

## Findings

1. A deterministic ratchet (no fresh entropy) gives forward security but leaves the signing window exactly as large as
   a static key.
2. Custody refresh does not shorten the signing window. That window is the key-rotation period, and each rotation is a
   ~177 KB on-chain transaction for 3-of-5.

## Limitations

- **No threshold signature.** No standardized threshold ML-DSA/SLH-DSA exists; `t`-of-`n` is `t` separate
  signatures (multisig-style). Open gap.
- **Refresh is not verifiable.** No post-quantum VSS; a malicious dealer can corrupt or stall a refresh. Custody
  assumes honest-but-curious dealers.
- **Erasure is best effort.** Zeroize on drop, no memory locking. `ml-dsa` 0.1.2 leaves per-signature intermediates
  in memory.
- **Constant time is source-level only.** In compiled x86-64, LLVM branches on bits of public scalars (never secret
  bytes) in GF(2^8). The PQ crates' side channels were not audited.
- **Synchronous epochs, in-process channels.** No real network layer or authenticated transport.
- **One seed per node.** Both signature halves derive from one seed via SHAKE256, so SHAKE256 is a shared point of
  failure.
- Fuzzing was a 60-second smoke test per target, not a campaign.

## Run

Use `--release`: SLH-DSA signing is very slow in debug builds.

```sh
cargo test --release                              # 129 unit + 15 property tests + doctest
cargo run --release --example blockchain_auth     # ledger, replay attempts, key rotation
cargo run --release --example distributed_demo    # 5 node threads + coordinator
cargo run --release --example adversary_sim       # simulator sweeps (seeded, reproducible)
cargo run --release --example memory_profile      # sizes and heap usage
cargo bench --bench primitives                    # also: evolving, sharing, scaling
cargo +nightly fuzz run transaction_decode        # 4 decoder targets in fuzz/
```

## Docs

- [`docs/PAPER.md`](docs/PAPER.md): research paper (design, security analysis, evaluation, research gaps, references)
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md): adversaries, goals, non-goals
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): layers, data flow, parallelism, memory hygiene
- [`DESIGN.md`](DESIGN.md): build contract and review findings
- [`bench-results/SUMMARY.md`](bench-results/SUMMARY.md): every measurement, machine details, reproduction commands

## License

MIT
