# qstate architecture

This describes the code as it stands. `DESIGN.md` and `EVAL_DESIGN.md` are the build contracts and record the reasons
behind individual decisions and review findings; numbers cited here come from files in `bench-results/` and `results/`
(named in each place). Sections 1-10 cover the library (`src/`); section 11 covers the evaluation infrastructure built
around it (lab network, REST API, dashboard, CLI, evaluation harness, blockchain adapters).

## 1. Overview

```text
                         Layer A: signing (nothing is ever reconstructed)
  +--------------------------------------------------------------------------------------------+
  | node i: NodeKeyState { epoch e, MasterSeed seed_e, HybridSecretKey (ML-DSA-87 + SLH-DSA) }  |
  |   ratchet: seed_{e+1} = SHAKE256("qstate/v1/ratchet", seed_e, fresh, LE64 e); erase seed_e  |
  |                                                                                            |
  | policy: KeySet { epoch, t, n hybrid public keys }  --  t Authorizations (one hybrid sig    |
  |         each, by distinct members) approve a message; t current members approve a rotation |
  |                                                                                            |
  | chain:  Ledger { account -> (KeySet, nonce, balance) }; tx sighash signed via policy       |
  +--------------------------------------------------------------------------------------------+
                         Layer B: custody (reconstructs only to recover a node)
  +--------------------------------------------------------------------------------------------+
  | every node's seed_e is Shamir-shared t-of-n over GF(2^8) to all n nodes                     |
  | every refresh round: HJKY zero-sharing moves every share to custody epoch s+1               |
  | recovery: t current-epoch shares -> seed on the recovering node only -> check vs on-chain key |
  +--------------------------------------------------------------------------------------------+
     parallel: rayon batch sign/verify, threshold verify, block pre-verification
     sim:      mobile adversary over the real objects of both layers
```

Module dependencies (arrows point to what a module uses):

```text
error <- hash <- gf256 <- shamir <- proactive
          suite <- keys <- hybrid <- ratchet <- policy <- parallel <- chain
          sim -> proactive, shamir, ratchet, keys, hybrid      (sim does not use policy or chain)
```

## 2. Layer A in detail

### 2.1 Key derivation (`src/keys.rs`)

All derivations are SHAKE256 through `hash::shake256_ds`, i.e. over `qstate/v1/<purpose> ‖ 0x00 ‖ (u64-LE len ‖
field)*`, with the algorithm name as a length-prefixed field so that the two SLH-DSA parameter sets never share key
material:

| output (32 B each) | purpose tag | consumed by |
|---|---|---|
| `xi` | `mldsa-xi` | `ML-DSA.KeyGen_internal(xi)` (FIPS 204 Algorithm 6) |
| `SK.seed`, `SK.prf`, `PK.seed` | `slh-sk-seed`, `slh-sk-prf`, `slh-pk-seed` | `slh_keygen_internal` (FIPS 205 Algorithm 18) |

`PK.seed` is part of the public SLH-DSA key, so a SHAKE256 output of the master seed is public; the hybrid claim in
`src/hybrid.rs` accounts for this (SHAKE256 is a shared dependency of both halves).

### 2.2 Hybrid signature (`src/hybrid.rs`)

Both algorithms sign the same bound message `qstate/v1/hybrid-sig ‖ 0x00 ‖ version ‖ suite code ‖ LE64 len ‖ msg` under
the caller's FIPS 204/205 context string (at most 255 bytes), with hedged randomness: ML-DSA's 32-byte `rnd` and
SLH-DSA's `opt_rand` come from the RNG (OS CSPRNG by default). ML-DSA signing with a context string and caller
randomness goes through `SigningKey::expanded_key().sign_randomized(..)`, the only such route in `ml-dsa` 0.1.2.
Verification evaluates both halves every time (no early return between halves) and combines the two booleans with
`subtle::Choice`. Encoding: `version ‖ suite code ‖ ML-DSA sig (4627 B) ‖ SLH-DSA sig (49,856 B for 256f, 29,792 B for
256s)`, strictly length-checked. The suite (`src/suite.rs`) selects any of 51 parameter combinations: ML-DSA-44/65/87
with any SHAKE or SHA2 SLH-DSA set, or either algorithm alone (an absent half is empty and must stay empty). The default
suite has code 1, so its encodings and bound message are byte-for-byte those of the pre-suite releases; a signature
verifies only under a key of the same suite.

### 2.3 Ratchet (`src/ratchet.rs`)

`NodeKeyState { epoch, seed, sk }`. `prepare_evolve(fresh)` derives the next state while the old one stays usable,
because the old key must sign the key-set transition; `commit(pending)` drops (zeroizes) the old seed and key;
`evolve(fresh)` does both. Each evolution yields an 82-byte `RotationStatement { suite, from_epoch, to_epoch,
old_fingerprint, new_fingerprint }`. With empty `fresh` the ratchet is deterministic (forward security only); with
32 bytes of OS entropy (`evolve_with_os_entropy`) it also heals after a compromise, provided the adversary is not
resident during the evolution.

### 2.4 Policy threshold (`src/policy.rs`)

A `KeySet { epoch, threshold t, members }` is `n` independent hybrid public keys; no two members may share an ML-DSA
or an SLH-DSA verifying key (one seed under 256f and 256s gives the same ML-DSA key). Its fingerprint is SHA3-256 of
its encoding (`version ‖ LE64 epoch ‖ t ‖ n ‖ n × encoded key`, 2,658 bytes per key for the default suite). Member `i` authorizes `msg` by hybrid-signing

```text
ds_message("policy-authorization", [keyset fingerprint, LE64 epoch, t, i, msg])
```

`verify_threshold` is strict: it rejects more than `n` authorizations, out-of-range or duplicate signer indices,
fewer than `t` (checked before any signature work), and any authorization that does not verify. A
`KeySetTransition { from_epoch, from_fingerprint, new_keyset }` moves the key set from epoch `e` to `e + 1` and needs
`t` authorizations from the **current** key set. `KeySetTransition::from_rotations` ties ratchet output to a
transition: statement `i` must retire member `i`'s current key and introduce the new key `i`.

### 2.5 Chain layer (`src/chain/`)

| item | definition |
|---|---|
| `Transaction` | `{ chain_id, account, nonce, epoch, expiry_height, payload: Transfer, RotateKeySet(KeySetTransition) or Data (at most 64 KiB) }`, fixed-width LE integers, u32-LE length prefixes with per-field maxima, strict decoding |
| `sighash` | 64-byte SHAKE256 over `("chain-sighash", [LE64 chain_id, encoding])`; members authorize it under context `qstate/v1/chain-tx` |
| `txid` | SHA3-256 of the unsigned encoding: shared by every signed variant, for nonce bookkeeping only |
| `wtxid` | SHA3-256 of the signed encoding: relays and mempools deduplicate by it |
| `AccountId` | SHA3-256 of the genesis key set fingerprint; fixed across rotations |
| ledger rules (cheapest first) | chain id, account exists, `height <= expiry_height`, `epoch == account key set epoch`, `nonce == next nonce`, payload rules, `t`-of-`n` authorization; a rejected transaction changes nothing |
| `apply_block` | phase 1 pre-verifies signatures of every transaction that could apply, in parallel; phase 2 applies sequentially and reuses a verdict only if the account's key set fingerprint is unchanged |

A key-set rotation on chain is an ordinary transaction with a `RotateKeySet` payload. A bare policy-level transition
signature is not accepted on chain because it carries no `chain_id`.

## 3. Layer B in detail

### 3.1 Sharing (`src/gf256.rs`, `src/shamir.rs`)

Byte-wise Shamir over GF(2^8) with the AES polynomial 0x11B (the construction SLIP-39 uses): every byte of the secret
is the constant term of an independent random polynomial of degree `t - 1`; share `i` holds the evaluations at
`x = i`. A `Share` carries `index`, `threshold`, `epoch` and the data (encoding `index ‖ t ‖ LE64 epoch ‖ LE32 len ‖
data`, 46 bytes for a 32-byte seed). `reconstruct` refuses mixed epochs, mixed thresholds, duplicate or zero indices,
unequal lengths and fewer than `t` shares; with more than `t` shares it checks the extra ones against the
interpolated polynomial in constant time (`InconsistentShares`). `reconstruct_unchecked` ignores the tags and exists
only for the simulator and tests (the adversary's view).

### 3.2 Proactive refresh (`src/proactive.rs`)

Herzberg-Jarecki-Krawczyk-Yung zero-sharing without verifiability:

1. Every dealer `i` builds a `ZeroPolyDealing`: a random polynomial `δ_i` of degree `t - 1` with `δ_i(0) = 0`,
   evaluated at every recipient; the coefficients are zeroized as soon as the evaluations exist.
2. Recipient `j` receives `ZeroShare { dealer: i, recipient: j, epoch: s, data: δ_i(j) }` from every dealer.
3. `validate_refresh` checks structure (at least `t` distinct nonzero dealers, right recipient, epoch and length);
   `refresh_share_in_place` XORs every contribution into the share and sets the epoch to `s + 1`, overwriting the
   old value in place. On error the share is left untouched.
4. The holder draws a fresh secret 32-byte `CommitmentSalt` and publishes `SHAKE256(epoch ‖ index ‖ t ‖ salt ‖ data)`
   as an integrity commitment. The salt is what makes it hiding: an unsalted hash of a share let `t - 1` captured
   shares plus one published commitment test secret guesses offline (review finding, regression test in
   `src/proactive.rs`).

`Committee` runs `n` in-process nodes for tests, benchmarks and the simulator; one round is atomic (all dealings and
validations before any share changes).

### 3.3 Recovery and re-deal (demo)

A replacement node receives the current-epoch custody shares of its own seed from `t` or more listed helpers,
reconstructs with the checked `reconstruct` (extras consistency-checked), derives the hybrid key and accepts the result
only if it equals its entry in the on-chain key set. After every rotation and after a replacement, each owner re-splits
its current seed at custody epoch `s + 1` (`shamir::split_at_epoch`) and holders replace and zeroize the old shares.
HJKY's share-recovery protocol (dealings that vanish at `x = i`) is not implemented.

## 4. Data flow per epoch

There are two clocks (see `docs/THREAT_MODEL.md` section 1): custody epochs advance with refresh rounds, key epochs
with rotations.

**Custody refresh round, custody epoch `s -> s + 1`** (per node `i`, for every sharing owner `o`):

```text
deal:     δ_{i,o} <- random degree t-1, δ_{i,o}(0) = 0           (ZeroPolyDealing::new, OS CSPRNG)
send:     to every node j: { (o, δ_{i,o}(j)) for every owner o }    (one RefreshContrib frame per recipient)
receive:  exactly one contribution per announced dealer per owner, nothing else
validate: every owner's contribution set (all or nothing)          (validate_refresh)
apply:    share_{o,i} ^= Σ_d δ_{d,o}(i); epoch = s + 1              (refresh_share_in_place)
erase:    contributions and dealing evaluations zeroize on drop
```

**Key rotation, key epoch `e -> e + 1`:**

```text
1. every node: pending = prepare_evolve(32 bytes of fresh OS entropy)  -> RotationStatement + new public key
2. coordinator: KeySetTransition::from_rotations(current, statements, new keys); RotateKeySet tx at the account's
   current nonce and epoch e
3. t nodes authorize the tx sighash with their OLD keys (each first checks that the transition installs the key it
   prepared)
4. ledger applies: account key set -> epoch e + 1 (old authorizations and transactions are dead from here on)
5. every node: commit(pending)  -> old seed and key zeroized
6. custody re-deal of the new seeds at custody epoch s + 1; holders zeroize the shares of the erased seeds
```

In the simulator both happen at every boundary of `refresh_period` epochs. In the demo there are several custody
epochs per key epoch, which is why custody refresh does not shorten the signing window there (DESIGN.md Finding 1).

## 5. Message flow of the distributed demo (`examples/distributed_demo.rs`)

Actors: a coordinator (id 0) and `N = 5` node threads (ids 1..5), `T = 3`, SLH-DSA-SHAKE-256f, chain id 9001. Every
message is serialized with the demo's own length-prefixed format inside an envelope `from ‖ to ‖ LE32 len ‖ body` and
decoded strictly by the receiver; frames carrying secrets live in `Zeroizing` buffers sized up front. The `std::mpsc`
channels stand in for authenticated, encrypted links, which are not implemented. Nodes accept control messages only
from the coordinator.

| message | direction | purpose |
|---|---|---|
| `Hello { pk, keygen_us }` | node -> coord | node generated its own hybrid key from a fresh OS-random seed; only the public key leaves |
| `AnnounceKeySet { keyset }` | coord -> nodes | the on-chain key set nodes must sign under |
| `DealCustody { epoch, participants }` | coord -> nodes | each node Shamir-splits its seed to all participants |
| `CustodyShare { owner, share }` | node -> node | one custody share of the sender's seed |
| `CustodyReady { epoch }` | node -> coord | all shares of this custody epoch received |
| `RefreshStart { round, epoch, dealers }` | coord -> nodes | start a refresh round with this exact dealer set |
| `RefreshContrib { round, items }` | node -> node | the sender's zero-share for the recipient, one per sharing |
| `RefreshDone { round, epoch, compute_us }` | node -> coord | round applied, now at custody epoch `epoch` |
| `SignRequest { req, tx }` / `SignResponse { req, auth, sign_us }` / `SignRefused` | coord <-> node | authorize a transaction's sighash |
| `RotatePrepare` / `RotationProposal { statement, pk, prepare_us }` | coord <-> node | prepare the next key (old key still live) |
| `RotateCommit { keyset }` / `Committed { epoch, fingerprint, commit_us }` | coord <-> node | after the ledger accepted the rotation: erase the old key |
| `BeginRecovery { helpers }` | coord -> replacement | which helpers will send shares |
| `RecoverHelp { owner, to }` | coord -> helper | send your share of `owner`'s seed; refused unless `to == owner` |
| `RecoveryShare { owner, share }` | helper -> replacement | current-epoch custody share; must carry the sender's index |
| `Recovered { epoch, fingerprint, shares_used, compute_us }` | replacement -> coord | seed rebuilt and matched against the on-chain key |
| `Compromise { owner }` / `Leak { share, seed, key_epoch }` | coord <-> node | demo hook: the adversary copies a node's memory |
| `Crash`, `Shutdown`, `Error { what }` | both | lifecycle and error reporting |

The recorded run's frame counts and byte totals per message type are at the end of
`bench-results/distributed_demo_2026-12-05.txt` (739 frames, 1,692,145 bytes in total; `SignResponse` frames, which
carry 54,486-byte authorizations, account for 1,199,286 bytes).

Sequence of the 12 steps: keygen and key-set announcement; custody deal; three refresh rounds on a 25 ms timer; a
3-of-5 payment; rotation (prepare, sign the rotation transaction with old keys, ledger apply, commit, re-deal); a
mobile adversary reading one node per refresh epoch (custody holds, signing does not, Finding 1); insider requests
refused; node 3 crashes while the rest keep refreshing and signing; node 3 recovers from 4 current shares and checks
the result against the chain; node 3 signs again; a second rotation kills the stolen keys; a control showing that
three shares of one refresh epoch do reveal a seed.

## 6. Why a policy threshold instead of threshold ML-DSA

- **No standardized threshold scheme to use.** FIPS 204 and FIPS 205 define single-signer algorithms. NIST's
  multi-party threshold call (NIST IR 8214C, final January 2026) is soliciting submissions; nothing is standardized.
- **Published lattice threshold schemes are not drop-in.** Threshold Raccoon (EUROCRYPT 2024) and Ringtail (IEEE S&P
  2025) produce their own signature formats, verified by their own algorithms, not by a FIPS 204 verifier. Celi,
  del Pino, Espitau, Niot and Prest (USENIX Security 2026, ePrint 2026/013) give a threshold scheme compatible with
  ML-DSA for small groups (average communication per party bounded by 1 MB for up to 6 parties, per its abstract); it has no
  audited Rust implementation we could depend on, and its shares would need their own proactive-refresh analysis.
  We are not aware of a practical threshold SLH-DSA, and we did not survey that question exhaustively.
- **The contract forbids homebrew threshold lattice signatures** (DESIGN.md ground rule 2). An insecure approximation
  is worse than an honest research gap.
- **What a policy threshold gives.** Each node signs with an ordinary FIPS 204 + FIPS 205 implementation; no private
  key is ever split, combined or reconstructed for signing; every authorization is attributable to a member; any
  verifier with the key set can check it. The cost is size and verification work, linear in `t`: a 3-of-5 signed
  transfer is 163,582 bytes against 54,602 for a single key (`memory_profile_2026-12-05.txt`), and a 3-of-5 threshold
  verification takes 8.36 ms sequentially or 3.34 ms in parallel against 2.57 ms for one hybrid signature
  (`medians_2026-12-05.txt`). This is research gap G1.

## 7. Parallelism

| where | what runs in parallel | measured |
|---|---|---|
| `parallel::batch_verify`, `batch_verify_all` | independent hybrid verifications on rayon's pool | 96 signatures: 247.75 ms on 1 thread, 20.76 ms on 24 (11.93x); near-linear to 4 threads (3.68x), 6.03x at 8 (`SUMMARY.md` section 4) |
| `parallel::batch_sign`, `batch_sign_seeded`, `batch_sign_many`, `sign_threshold` | independent hybrid signatures, one RNG handle per job | 3 parallel 256f authorizations: 114.41 ms, versus 95.41 ms for one signature in another run (`medians_2026-12-05.txt`); batch signing scaling was not benchmarked |
| `parallel::verify_threshold`, `batch_verify_threshold` | the `t` authorizations of a threshold check | 3-of-5: 3.34 ms parallel versus 8.36 ms sequential |
| `chain::Ledger::apply_block` | phase-1 signature pre-verification of a block | not benchmarked; tested equal to one-by-one application |
| `proactive::Committee::refresh_round` | the `n` nodes' dealings and applies | slower than one thread for `n <= 16`: 80.82-122.47 µs on the 24-thread pool versus 7.72-46.15 µs on 1 thread; the work per round is microseconds, so thread wake-up dominates (DESIGN.md Finding 3; not changed) |
| `sim::sweep` | independent simulation runs and reconstruction batches | the example uses a 4-thread pool; wall times are informational |
| `parallel::with_threads(n, f)` | runs `f` in a dedicated pool of `n` threads | used by the scaling bench |

There is no shared mutable state in the batch paths: keys are read through shared references and every job owns its
RNG handle. Results come back in input order. Scaling flattens beyond 8 threads on the bench CPU, which has 8
performance cores; the other 16 logical CPUs are SMT siblings and efficiency cores.

## 8. What is actually vectorized

Evidence was collected for this document, not assumed:

- **Our GF(2^8) kernels: vectorized with SSE2.** `bench-results/gf256_asm_2026-12-06.txt` records the release-build
  assembly of `add_assign`, `horner_step`, `mul_scalar_assign` and `mul_scalar_add_assign` (rustc 1.100.0, baseline
  x86-64, no `target-cpu`). The multiply kernels use `pcmpgtb` (top-bit mask for the `xtime` reduction), `paddb`
  (shift left), `pand` and `pxor` on 16-byte registers, two registers per 32-byte chunk, and LLVM also vectorized the
  remainder loop 8 bytes wide; `add_assign` is `movups`/`xorps`. Because the build targets baseline x86-64, AVX2 is not
  used; a `-C target-cpu=native` build was not examined.
- **Branches on the public scalar.** The source computes every conditional as a mask, but in the emitted code LLVM
  turned the per-bit masks of the scalar operand into conditional branches (`testb $2^i, reg; je`, 14 per kernel).
  The vector operand, which carries secret bytes, is never branched on. Every call site passes a public scalar (a
  share index or a Lagrange coefficient computed from public indices), so no secret reaches a branch today, but the
  kernels and `gf256::mul` must not be given a secret scalar. "Constant time" for `gf256` therefore holds for the
  vector operand at machine level and for both operands only at source level (gap G4).
- **Keccak (SHAKE256, SHA3-256): scalar.** `keccak` 0.2.2 selects its backend at compile time; on x86-64 without
  `--cfg keccak_backend=...` it uses the portable `soft` backend (read in `keccak-0.2.2/src/lib.rs`). Its SIMD
  backends need nightly `portable_simd` and a `cfg` flag, and its multi-lane `parallel` feature is not enabled in
  this build (`cargo tree -e features -i keccak`). SLH-DSA spends nearly all its time in Keccak, so SLH-DSA signing is
  scalar code here.
- **ML-DSA's NTT and polynomial arithmetic: not examined.** Whether LLVM vectorized parts of `ml-dsa` 0.1.2 was not
  checked; treat it as unknown.

Opportunities that were not taken: multi-buffer Keccak for SLH-DSA's many independent hash calls, AVX2 builds, and a
sequential fast path for small in-process refresh rounds.

## 9. Memory hygiene

| secret | type | protections | known gaps |
|---|---|---|---|
| master seed | `MasterSeed(Box<[u8; 32]>)` | zeroize on drop, boxed (moves copy a pointer), redacted `Debug`, constant-time `==`, no `Clone` | heap page can be swapped or dumped |
| hybrid secret key | `HybridSecretKey` (`Option<Box<..>>` of RustCrypto signing keys) | component types zeroize on drop (`zeroize` features of `ml-dsa`/`slh-dsa`); `zeroize()` erases immediately, later signing fails with `KeyErased`; no `Clone` | `ml-dsa` 0.1.2 leaves `rnd`, `rho''` and `y` of each signature on the stack (gap G3) |
| node state | `NodeKeyState` | `commit`/`evolve` drop the old seed and key; `PendingEvolution` zeroizes if dropped | the recovery window of Finding 2 |
| custody share | `Share` (data in `Zeroizing<Vec<u8>>`) | overwritten in place by refresh; every clone zeroizes itself; encodings return `Zeroizing` buffers | clones exist for transport and the simulator |
| refresh contribution | `ZeroShare`, `ZeroPolyDealing` | coefficients zeroized after evaluation; evaluations and inbox entries zeroize on drop | |
| commitment salt | `CommitmentSalt([u8; 32])` | zeroize on drop, redacted, no `Clone` | |
| intermediate secrets | `Zeroizing<[u8; 32]>` from `hash::shake256_ds_secret32`, `Zeroizing` buffers in `hybrid` (`opt_rand`) and the demo's frames | wiped on drop | SHAKE sponge state inside dependencies is their responsibility (`shake` is built with its `zeroize` feature) |

Not provided anywhere: memory locking (`mlock` / `VirtualLock`), exclusion from core dumps, guard pages, or stack
scrubbing. The library is `#![forbid(unsafe_code)]`; the only `unsafe` in the repository is the counting
`GlobalAlloc` in `examples/memory_profile.rs`, which forwards to `System`.

## 10. Encodings and sizes

Measured from real objects (`bench-results/memory_profile_2026-12-05.txt`; the encoded sizes are unchanged in
`memory_profile_2026-12-06_suites.txt`, recorded after the suite generalization):

| object | bytes |
|---|---|
| ML-DSA-87 verifying key / signature | 2,592 / 4,627 |
| SLH-DSA-SHAKE-256f/s verifying key | 64 |
| SLH-DSA-SHAKE-256f / 256s signature | 49,856 / 29,792 |
| hybrid public key (`version ‖ suite code ‖ ML-DSA vk ‖ SLH vk`) | 2,658 |
| hybrid signature, 256f / 256s | 54,485 / 34,421 |
| authorization (index + 256f hybrid signature) | 54,486 |
| master seed / Shamir share of a seed / refresh contribution | 32 / 46 / 46 |
| rotation statement | 82 |
| 3-of-5 key set / 5-member key set transition | 13,301 / 13,342 |
| signed transfer: 3-of-5 / single key, 256f | 163,582 / 54,602 |
| signed rotation, 3-of-5, 256f | 176,888 |

Heap (`memory_profile_2026-12-06_suites.txt`; the Dec 5 run's figures were 8 bytes per key smaller before the suite
enum tags): a hybrid secret key retains 255,250 bytes; a decoded public key 2,658 bytes until its first verification,
which adds ML-DSA's cached expanded matrix (73,856 bytes). Decoding is lazy so that hostile input cannot make a decoder
allocate far more than its own size: a 677,918-byte rotation transaction with 255 random member keys decodes into
724,710 retained bytes (722,846 in the Dec 5 run), where expanding every key would take another 18,833,280 bytes.

## 11. Evaluation infrastructure (`crates/`, `web/`, `deploy/`)

Experimental research software. Not audited. Not production-certified. Nothing in this section changes the library's
security properties; it runs, measures and attacks (in simulation) the library's objects.

### 11.1 Components

| crate / directory | kind | role |
|---|---|---|
| `qstate` (root) | library | everything in sections 1-10; the only crate meant for crates.io; optional `serde` feature for public types (never for secret types) |
| `crates/qstate-node` | library + binary `qstate-node` | the lab network: roles `coordinator`, `node`, `lab` (coordinator + `n` nodes in one process), `probe` (container health check); public REST API and SSE (axum), internal API, simulated adversary, workload runner, metrics, evaluation job runner; serves the dashboard |
| `web/dashboard/` | static files | `index.html`, `app.js`, `style.css`, compiled into `qstate-node` with `include_str!`; no build step, no external assets |
| `crates/qstate-eval` | library + binary `qstate-eval` | scenario configuration, security suite (11 checks, NIST ACVP conformance), performance harness, in-process lab measurements, exports (JSON, CSV) and reports (Markdown, HTML) |
| `crates/qstate-cli` | binary `qstate` | REST client for the lab, offline synthetic `keygen` / `sign` / `verify` / `suites`, and `sim` / `bench` / `eval` running `qstate-eval` in-process (or on the lab with `--remote`) |
| `crates/qstate-adapters` | library | experimental application-level Bitcoin, Ethereum, Solana and custody adapters, the synthetic workload format (`workloads/schema.json`), the `ChainAdapter` extension point, and the workload evaluator |
| `deploy/` | Docker | multi-stage `Dockerfile` (one image for every role, non-root), `docker-compose.yml` (coordinator + `node` service with replicas, CPU and memory caps), `.env.example` |
| `fuzz/` | separate cargo-fuzz workspace | decoders of the library and of the evaluation crates' untrusted inputs (scenario files, workloads, REST bodies, adapter messages) |

Crate dependencies (arrows point to what a crate uses):

```text
qstate-node ------> qstate
qstate-adapters --> qstate
qstate-eval ------> qstate, qstate-node (library: in-process lab for the network sections)
qstate-cli -------> qstate, qstate-eval (library: `qstate sim | bench | eval` in-process)
qstate-node's /api/v1/{sim,bench}/run start the qstate-eval *binary* as a child process (no crate dependency,
so there is no cycle, and the coordinator's own work stays out of the benchmark's CPU and memory figures)
```

### 11.2 Processes and data flow

```text
  dashboard (browser), qstate CLI, curl
        |  HTTP, public REST API :8080 (no authentication; Host allowlist, cross-origin refusal)
        v
  +---------------------------- coordinator ----------------------------+
  | rounds (setup, deal, refresh, rotate, recover)  ledger (chain::Ledger)|        qstate-eval child process
  | simulated adversary   metrics (raw samples)    workload runner       | -----> (one at a time, budgeted,
  | SSE event bus         evaluation jobs          internal API :9000    |         killed after QSTATE_EVAL_MAX_SECONDS)
  +---------------------------------------------------------------------+         reports in --reports-dir
        |  control messages: JSON over plaintext HTTP, simulated delay / jitter / loss (net.rs)
        v
  node 1 ... node n   (each: NodeKeyState, one custody share of every seed, commitment salts)
        <---- node to node: custody shares, refresh contributions, recovery shares (secret, never via the coordinator)
```

| deployment | processes | internal transport | adversary evidence |
|---|---|---|---|
| `qstate-node lab` | one process: the coordinator and `n` node servers, each its own HTTP server on an ephemeral `127.0.0.1` port | localhost HTTP through the same client code as Docker | memory copied in-process and proved (reconstruction, key derivation, forged theft through `Ledger::validate`) |
| Docker (`deploy/docker-compose.yml`) | one coordinator container, `QSTATE_NODES` node containers (scalable); only `8080` published, on `127.0.0.1` by default | HTTP on the compose network | inferred from public metadata by the same rules |
| `qstate-eval network` / `all` | an in-process lab inside `qstate-eval` | localhost HTTP | not used (performance sections) |

The message protocol, encodings, rounds, ledger rules and timing are specified in [`PROTOCOL.md`](PROTOCOL.md); the
trust model of this infrastructure in [`THREAT_MODEL.md`](THREAT_MODEL.md) sections 5-8. Lab simplifications: plaintext,
unauthenticated internal transport (the `from` field is trusted); a single coordinator trusted for liveness and
recovery authorization; latency and loss injected by the client rather than measured on a real network; an adversary
that reads memory in-process.

### 11.3 Public REST API and events

`docs/api/openapi.yaml` (OpenAPI 3.1, served at `/api/v1/openapi.yaml`) lists every route; `tests/openapi_routes.rs`
checks it against the router's route table in both directions. Groups: health, config (`GET`, `PUT` JSON merge patch),
network (status, reset), nodes (list, one, crash, recover, compromise), epochs (history, refresh, rotate),
transactions (submit, list), workload (start, stop, upload, status), ledger, adversary, metrics (summaries and paged raw
samples), events (SSE with replay), evaluation (`sim/run`, `bench/run`, reports list, download, cancel), and the
dashboard's three static routes. Every response holds public data only (fingerprints, epochs, counts, timings);
adversary results carry the honesty label.

### 11.4 Measurement path

- Latency series keep raw microsecond samples; p50 / p95 / p99 are nearest-rank order statistics over them, on the
  server (`GET /api/v1/metrics`), in `qstate-eval` (`stats.rs`) and in the adapters' evaluator alike.
- Bytes on the wire are counted per message kind at the serialization layer (JSON bodies, resends included, headers
  excluded) and grouped by category (`tx`, `refresh`, `rotation`, `custody`, `recovery`, `control`, ...).
- CPU: process CPU time over wall time (`cpu-time` crate in `qstate-eval`; `sysinfo` in `qstate-node`); memory: sampled
  RSS (`memory-stats`) plus a counting allocator (`cap`) in the `qstate-eval` and `qstate` binaries.
- `qstate-eval` writes every raw table and every summary derived from it (`derived_from` names the sources), so each
  reported number can be recomputed from the exported samples.

### 11.5 Dashboard

Plain JavaScript and SVG, no framework, no external assets, strict Content-Security-Policy. It polls the public API
(network, nodes, epochs, metrics, adversary, transactions, workload, config, reports) and listens to the SSE stream;
the Parameters panel sends `PUT /api/v1/config` for live settings and `POST /api/v1/network/reset` for `n`, `t` and
suite; the Simulation and Benchmark panels start `qstate-eval` runs and plot tables from their `results.json`. Figures
the page derives itself (per-bin rates and percentiles from events) are labelled as such. Screenshots:
`docs/img/dashboard-*.png`.

### 11.6 Adapters

Each adapter computes the chain's real signing digest (BIP-143 / BIP-341 sighashes via the `bitcoin` crate, EIP-712 /
EIP-191 digests, Solana message bytes), has `t` members of a qstate key set authorize it under a domain-separated
message and FIPS context string, and releases it through a `PolicyGate` (`t`-of-`n`, once per request) to the classical
signer the chain verifies. `INTEGRATION_LEVEL` and a `CAPABILITIES` table per module separate what works on unmodified
chains (`application-level`) from what would need a consensus change (listed, not implemented). New chains plug in
through the `ChainAdapter` trait and `Registry::register`. Details: [`ADAPTERS.md`](ADAPTERS.md).
