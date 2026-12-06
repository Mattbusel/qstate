# qstate threat model

This document states what qstate tries to protect, against whom, under which assumptions, and where it stops. It
describes the code as it stands (see `DESIGN.md` for the build contract) and labels every claim:

- **[L]** established in prior literature (cited in `docs/PAPER.md`);
- **[A]** our own argument, not a formal proof;
- **[E]** observed in tests, examples or the simulator (file cited);
- **[C]** conjecture.

qstate is research software. Nothing here has been audited, and the signature crates it uses state that they have
never been independently audited.

## 1. System model

**Nodes and thresholds.** A committee of `n` nodes with indices `1..=n` (Shamir x-coordinates; the policy layer uses
`signer_index = id - 1`), `1 <= t <= n <= 255`. The same `t` is used for signing policy and for custody in the demo and
the simulator; the library allows them to differ.

**Per-node secrets.** Each node holds one 32-byte `MasterSeed` per key epoch. Its hybrid secret key (ML-DSA-87 plus
SLH-DSA-SHAKE-256f or -256s) is a deterministic function of that seed (`src/keys.rs`). Each node also holds, for
every node's seed, one Shamir custody share and a secret 32-byte commitment salt per share epoch.

**Two clocks.** qstate has two kinds of epoch, and the distinction matters for every temporal claim:

| epoch | advances when | changes | cost per step | source |
|---|---|---|---|---|
| custody (share) epoch `s` | a proactive refresh round completes | every custody share (secret unchanged) | microseconds of compute plus one network round | `src/proactive.rs` |
| key epoch `e` | a key-set rotation is applied | every node's seed and hybrid key; the on-chain `KeySet` | `n` key generations, `t` hybrid signatures, one 176,888-byte transaction (3-of-5, 256f) | `src/ratchet.rs`, `src/policy.rs`, `src/chain/` |

The simulator (`src/sim.rs`) couples them (keys evolve at every refresh boundary, every `refresh_period` epochs). The
distributed demo does not: it runs several custody epochs per key epoch, which is how a deployment that rotates keys
on chain less often than it refreshes custody would behave.

**Synchrony assumption (gap G5).** A refresh round is a synchronous, atomic step: every honest node receives every
contribution addressed to it, validates all of them, and applies them before the round is over; the adversary is not
resident on a node while that node runs the round (it may be resident before and after, see section 2.2). Message
delivery is reliable and authenticated. None of this is implemented: the library provides the per-node computations
(`ZeroPolyDealing::new`, `validate_refresh`, `refresh_share_in_place`) and the in-process `Committee` helper; the demo
uses in-process `mpsc` channels whose `from` field is trusted as if authenticated.

**Ledger.** `chain::Ledger` is a single, honest state machine (a stand-in for whatever consensus a deployment uses).
It is the public record of each account's current `KeySet` and nonce. Its rules are assumed to be evaluated
correctly; consensus, forks and networking are out of scope.

**Coordinator (demo only).** The distributed demo has a coordinator thread that starts refresh rounds, collects
signatures and starts recoveries. Nodes accept control messages only from it and release custody shares for recovery
only to the share's owner. The coordinator is trusted for liveness and for binding an owner's address to a machine
during recovery (section 2.5).

### Assets

| asset | secret? | where | lifetime |
|---|---|---|---|
| `MasterSeed` (32 B) | yes | node memory, boxed, zeroize on drop | one key epoch, then ratcheted and erased |
| `HybridSecretKey` (ML-DSA-87 + SLH-DSA signing keys) | yes | node memory; about 255 KB of heap (`bench-results/memory_profile_2026-12-05.txt`) | one key epoch |
| custody `Share` of a seed (46-byte encoding for a 32-byte seed) | yes | every node holds one per seed | one custody epoch (overwritten in place by refresh) |
| `ZeroShare` refresh contribution | yes | in transit and in the recipient's inbox | one round, zeroized after apply |
| `CommitmentSalt` (32 B) | yes | node memory | one custody epoch |
| hybrid public keys, `KeySet`, signatures, authorizations, transactions, share commitments | no | public | as long as the ledger keeps them |

## 2. Adversaries

### 2.1 Quantum adversary (mathematical security)

A quantum adversary can run Shor's algorithm, which breaks factoring and discrete-logarithm based cryptography
(RSA, ECDSA, EdDSA, and DL-based commitments such as Feldman's and Pedersen's), and Grover's algorithm, which gives a
generic quadratic speedup for unstructured search such as hash preimages or key search **[L]**.

What qstate relies on:

| component | standard | security claim and assumption |
|---|---|---|
| ML-DSA-87 | FIPS 204 | NIST security category 5; key indistinguishability from Module-LWE, unforgeability from the SelfTargetMSIS variant of Module-SIS, with SHAKE modeled as a (quantum) random oracle, per the Dilithium analysis (Kiltz, Lyubashevsky and Schaffner 2018) **[L]** |
| SLH-DSA-SHAKE-256f / -256s | FIPS 205 | NIST security category 5; security rests only on properties of the hash function (SHAKE256 used as PRF, tweakable hash and message hash) **[L]** |
| SHAKE256 / SHA3-256 | FIPS 202 | domain-separated KDF, ratchet, fingerprints, sighash, commitments. Generic quantum preimage search on a 256-bit output costs on the order of 2^128 Grover iterations **[L]** |
| Shamir sharing over GF(2^8) | Shamir 1979 | information-theoretic: fewer than `t` shares carry no information about the secret, against any adversary, quantum or not **[L]** |
| HJKY refresh (honest dealers) | HJKY 1995 | shares of different epochs are independent given the secret; information-theoretic for the shares alone **[L]** |

What qstate claims about the combination **[A]** (stated in `src/hybrid.rs`): a hybrid signature is unforgeable if
SLH-DSA-SHAKE-256 is unforgeable, **or** if ML-DSA-87 is unforgeable **and** SHAKE256 behaves as a one-way PRF for the
shared-seed derivation (both halves derive from one seed; SLH-DSA's `PK.seed`, a SHAKE256 output of that seed, is
public). SHAKE256 is therefore a common dependency: the construction hedges against a failure of the lattice
assumptions, not against a failure of SHAKE256. Both halves sign a bound message that includes a domain tag, the
version and the SLH parameter id, so a half stripped from a hybrid signature is not a valid single-algorithm
signature on the original message (non-separability, in the sense of Bindel et al. 2017) **[A]**, tested by the tamper
properties in `tests/properties.rs` **[E]**.

Other hash uses: key and key-set fingerprints and `txid`/`wtxid` are SHA3-256 (256-bit output); the transaction
sighash is a 64-byte SHAKE256 output so that its collision resistance matches category 5 (`DESIGN.md`, chain notes).
Once salted share commitments are published, custody privacy is computational (SHAKE256 as a PRF) rather than
information-theoretic (`src/proactive.rs`).

What qstate does **not** claim: any proof that the composition is quantum secure beyond the standards' own claims,
any security for a deployment whose transport (not implemented) uses classical key exchange, or any protection from
evolution against a mathematical break. Key evolution does not help if ML-DSA-87 or SLH-DSA is broken: the current
key set is public, and an attack that works on one key works on the next. (If a key-recovery attack took longer per
key than a rotation period, rotation would bound its payoff. No such attack model is established, and we make no
claim based on it **[C]**.)

### 2.2 Mobile adaptive adversary (temporal security)

Model: Ostrovsky-Yung (1991) mobile adversary as used by Herzberg-Jarecki-Krawczyk-Yung (1995) **[L]**. Time is
divided into epochs. In each epoch the adversary corrupts up to `k` nodes of its choice, possibly depending on
everything it has seen so far (adaptive), reads **all** state of each corrupted node (seed, key, custody shares,
salts, any unerased stale state), and may later move to other nodes. A node occupied across a refresh boundary counts
as corrupted in both adjacent epochs (HJKY convention; it then also sees that round's incoming contributions, which
add nothing beyond the two shares it holds). For secrecy the adversary is **passive** during refresh: it does not
deal malicious contributions (section 2.5 covers what breaks if it does).

The simulator implements this model with four strategies (`Random`, `Fixed`, `SlidingWindow`, `AdaptiveGreedy`;
the greedy one targets nodes whose current-epoch share it lacks, least recently corrupted first) over real shares,
real refresh rounds and the real ratchet function (`src/sim.rs`).

Claims:

- **Custody.** The adversary reconstructs a node's seed iff, for some single custody epoch, it holds shares of that
  epoch from at least `t` distinct nodes **[L]** (Shamir privacy plus independence of honestly refreshed epochs).
  Mixing `t` shares of different epochs gives an unrelated value; this is tested (`tests/properties.rs`,
  `cross_epoch_mixes_never_reconstruct`) and checked in every simulator cell, where no cross-epoch mix out of up to
  320,000 per cell gave the secret (`bench-results/adversary_sim_2026-12-05.txt`, column `hits`) **[E]**. For an
  adversary that sweeps distinct nodes, this means: recovery iff `k * p >= t`, where `p` is the number of epochs per
  custody epoch, capped by `n` **[A]**; every sliding/greedy cell of section A of the simulator log agrees **[E]**.
- **Signing.** The adversary can authorize in key epoch `e` iff it holds the epoch-`e` key of at least `t` distinct
  nodes. A key captured in an earlier key epoch counts only if the adversary can ratchet it forward itself, which it
  can when the ratchet uses no fresh entropy (`RatchetMode::Deterministic`) and cannot when each evolution mixes in
  entropy it did not observe (`FreshEntropy`) **[A]**, checked against the real node state in the simulator **[E]**.
  The authorization message binds the key set fingerprint and epoch, and the ledger requires the transaction's epoch
  to equal the account's current key set epoch, so a stolen key of a retired epoch authorizes nothing **[A]**, shown in
  `bench-results/blockchain_auth_2026-12-06.txt` (step 7) and `distributed_demo_2026-12-05.txt` (step 11) **[E]**.
- **Healing requires fresh entropy.** With a deterministic ratchet the seed is still protected by custody refresh, but
  the signing window is identical to a static key: 36.9 / 38.0 / 39.0 / 39.0 epochs out of 40 for the four cells of
  section C, the same as the static baseline (`adversary_sim_2026-12-05.txt`, section C) **[E]**. Forward security
  alone (old keys cannot be recomputed from new ones) does not limit a mobile adversary that keeps collecting.
- **No protection at `k >= t`.** If the adversary can corrupt `t` nodes within one epoch, every configuration is
  fully compromised from epoch 0 (section A, rows `k = 3`: 16/16 recovered at epoch 0.0, signing in 40 of 40 epochs,
  evolving and static alike) **[E]**.
- **Custody refresh does not shorten the signing window (DESIGN.md Finding 1).** Signing keys change at rotations, not
  at refreshes. In the demo an adversary reading one node per custody epoch never reconstructs a seed from custody
  shares, but collects three key-epoch-1 signing keys and `Ledger::validate` accepts a theft signed with them until
  the next rotation (`distributed_demo_2026-12-05.txt`, step 6) **[E]**. The signing window is the rotation period.
- **Recovery window (DESIGN.md Finding 2).** Between a node's `commit` (old seed erased) and the end of the custody
  re-deal for its new seed, `t` custodians can still reconstruct the erased seed from old custody shares. Forward
  security of an erased key depends on the re-deal completing **[A]**.

### 2.3 Memory extraction

Threats: reading a running node's memory (malware, debugger, `/proc/<pid>/mem`-style access, DMA), cold-boot
remanence (Halderman et al. 2008), the swap file or Windows pagefile, hibernation images, and crash or core dumps.
For the mobile-adversary model above, reading memory is how a corruption happens; this section is about what the
adversary finds there, in particular state that should already have been erased.

What qstate does:

- Every secret type implements `Zeroize` and `ZeroizeOnDrop` (or wraps its bytes in `Zeroizing`), has a redacted
  `Debug`, and has no `Clone` unless documented (`Share` and `ZeroShare` clone for transport; every copy zeroizes
  itself). `zeroize` uses volatile writes plus a compiler fence so the erasing stores are not removed as dead stores
  (the failure mode documented by Yang et al. 2017).
- `MasterSeed` is boxed, so moving it moves a pointer rather than copying the 32 bytes.
- Refresh overwrites a share in place (`refresh_share_in_place`); every contribution zeroizes when dropped; the demo
  sizes secret-carrying frames up front so `Vec` growth does not leave copies.
- `NodeKeyState::commit` / `evolve` drop and zeroize the old seed and key; `HybridSecretKey::zeroize` erases a key
  immediately and later signing returns `Error::KeyErased`.
- Errors and `Debug` output never contain secret bytes.

What it does not do (gap G3):

- No memory locking (`mlock` / `VirtualLock`), no exclusion from core dumps, no guard pages: the library is
  `#![forbid(unsafe_code)]` and has no dependency that does this. Secrets can reach swap, hibernation files and dumps.
- No control over copies made before a value is wrapped, register spills, CPU caches, or stack residue in
  dependencies.
- **Known dependency residue.** `ml-dsa` 0.1.2 does not zeroize its per-signature intermediates (`rnd` in
  `raw_sign_randomized`; `rho''` and the mask vector `y` in `try_raw_sign_mu`; read in the 0.1.2 source). Each
  signature publishes `z = y + c·s1`, so a leftover `y` plus the public signature gives `s1`. Fault-attack work on
  Dilithium shows that the secret-key portion recoverable this way suffices to sign arbitrary messages with a
  modified signing algorithm (Bruinderink and Pessl, TCHES 2018; Ravi et al., AsiaCCS 2019) **[L]**; that `y`
  residue yields that portion follows from the signing equation **[A]**. Threat-model rule: a memory snapshot taken
  during or after an ML-DSA signing operation, before that stack memory is overwritten, compromises that key epoch's
  ML-DSA half. It reveals neither the master seed nor any later key, and a hybrid forgery still needs the SLH-DSA
  half. Whether `slh-dsa` 0.2.0 leaves comparable residue has not been examined.
- Erasure failure is modeled in the simulator (`retained_stale_epochs`): keeping one stale share epoch lets an
  adversary corrupting 2 of 5 nodes per epoch reconstruct a 3-of-5 seed at epoch 1.0 in 16/16 runs, keeping two lets
  1 node per epoch do it at epoch 2.0 (`adversary_sim_2026-12-05.txt`, sections D1 and D2) **[E]**. For a sweeping
  adversary this matches `k * (d + 1) >= t` for `d` retained epochs **[A]**.

### 2.4 Replay

| replay | defence | where | evidence |
|---|---|---|---|
| same transaction twice on the same chain | nonce must equal the account's next nonce exactly (gaps and reorders rejected; a reordered transaction becomes valid once the gap is filled) | `Ledger::check` | `blockchain_auth_2026-12-06.txt` step 4 **[E]** |
| same signed transaction on another chain | `chain_id` is inside the sighash every member signs and is checked by the ledger; rewriting it breaks every signature | `Transaction::sighash`, `Ledger::check` | step 4 (both variants rejected) **[E]** |
| transaction or authorization from a retired key-set epoch | transaction epoch must equal the account's key set epoch; every authorization binds the key set fingerprint and epoch, so even an unchanged member's old authorization fails under the new key set | `Ledger::check`, `KeySet::authorization_message` | step 7; demo step 11 **[E]** |
| late submission | `height <= expiry_height` (inclusive) | `Ledger::check` | step 4 **[E]** |
| bare policy-level key-set transition replayed on another chain | not accepted on chain at all: rotation is a normal transaction whose sighash includes `chain_id`, nonce and epoch | `DESIGN.md` chain notes | design rule **[A]** |
| authorization reused for a different message or key set | authorization message is `ds_message("policy-authorization", [fingerprint, epoch, t, i, msg])` under the caller's FIPS context string | `src/policy.rs` | unit tests, doctest **[E]** |
| custody refresh contribution replayed into a later round | `ZeroShare` carries dealer, recipient and epoch; `validate_refresh` requires the share's epoch; the demo also matches round numbers and exact dealer sets | `src/proactive.rs`, demo | unit tests **[E]** |

Malleability (review finding, `DESIGN.md`): the list of authorizations is not covered by any signature, so anyone can
append a junk authorization to a valid signed transaction. The result has the same `txid` and is rejected (strict
verification), but it changes no state, and the honest variant still applies. Relays and mempools must deduplicate
by `wtxid`, which commits to the authorizations (regression test `junk_authorization_keeps_txid_but_not_wtxid`).

Not covered: transport-level replay (no transport is implemented), mempool flooding and other denial of service.

### 2.5 Compromised participants

**Layer A (signing).** A corrupted member can refuse to sign, and can sign anything with its own key. One
authorization is never sufficient for `t >= 2`; fewer than `t` colluding members can neither authorize a transaction
nor rotate the key set (`verify_threshold` and `apply_transition` require `t` distinct current members) **[A]**,
exercised in `blockchain_auth_2026-12-06.txt` steps 4-6 **[E]**. `t` colluding members control the account; that is
the definition of the threshold. A transition carries no proof that new members hold their keys, so `t` members can
lock an account by installing unusable keys. Availability needs `t` honest, reachable members.

**Layer B (custody refresh) with malicious dealers: not robust.** HJKY obtain robustness from verifiable secret
sharing with Feldman/Pedersen commitments, which are not post-quantum (Feldman's commitments `g^a` reveal the
coefficients to a Shor-capable adversary; Pedersen's binding relies on discrete logarithms) **[L]**. qstate has no
replacement (gap G2). `validate_refresh` checks structure only: recipient, epoch, length, at least `t` distinct
nonzero dealers. Exactly what a dealer that deviates can do:

- **Non-zero constant term.** A contribution polynomial with `δ(0) = c != 0` shifts the shared secret to `s + c`. Every
  share stays consistent, so nothing detects it until the seed is used. Effect: silent corruption, not disclosure.
  (`ZeroPolyDealing::has_zero_constant` exists but needs all evaluations, so it is an in-process check only.)
- **Inconsistent evaluations** (points not on one polynomial of degree `t - 1`). Different `t`-subsets then
  reconstruct different values. `shamir::reconstruct` detects this only when given more than `t` shares
  (`InconsistentShares`); it cannot say which dealer cheated. The demo catches a corrupted seed at recovery time by
  checking the derived key against the on-chain key set, which detects the corruption but cannot repair it.
- **Withholding.** Demo nodes apply a round only after receiving exactly one contribution per sharing from every
  announced dealer. A dealer that withholds stalls the round; the coordinator gives up after its 120 s timeout and
  the demo aborts (`examples/distributed_demo.rs`, `collect`). While refresh is stalled, the current shares stay
  valid, so the custody window grows. There is no complaint, exclusion or re-dealing protocol.
- **Disclosure.** As long as at least one dealer per round is honest and the adversary holds fewer than `t` shares of
  each custody epoch, a malicious dealer's own (known) polynomial does not cancel the honest dealers' random ones, so
  the refreshed shares of honest nodes stay hidden **[A]** (the HJKY privacy argument; we have not written a proof
  for the passive-privacy/active-dealer combination).

**Recovery authorization (demo).** A replacement node receives `t` current custody shares of its owner's seed. Shares
are released only to the address of the share's owner, and nodes accept recovery requests only from the coordinator
(demo step 7 shows insider requests refused, `distributed_demo_2026-12-05.txt`) **[E]**. But whoever binds an owner's
address to a machine, here the coordinator, can receive that owner's seed: recovery authorization is a single point
of trust for Layer B. A `t`-of-`n` approval of each recovery over authenticated channels, or HJKY share recovery with
blinding polynomials, would remove it; neither is implemented.

**Owner re-deal.** After rotation and after replacement, each owner re-splits its own seed (`shamir::split_at_epoch`).
A malicious owner can deal bad shares of its own seed; this only harms its own recoverability.

## 3. Security goals and non-goals

| ID | goal | mechanism | holds if | evidence |
|---|---|---|---|---|
| SG1 | a single hybrid signature is unforgeable | ML-DSA-87 AND SLH-DSA over one bound message, both always verified | SLH-DSA secure, or ML-DSA secure and SHAKE256 a one-way PRF on the seed derivation | [L] components, [A] combination |
| SG2 | a stripped half is not a valid single-algorithm signature on the message | bound message with tag, version, parameter id | domain separation | [A], [E] tamper properties |
| SG3 | fewer than `t` keys authorize nothing and cannot rotate the key set | strict `verify_threshold`, `apply_transition` | SG1 for each key | [A], [E] unit tests, examples |
| SG4 | an authorization is valid for exactly one key set at one epoch | fingerprint + epoch in the authorization message | SHA3-256 collision resistance | [A], [E] |
| SG5 | no replay across nonce, chain, key-set epoch or expiry | ledger rules, `chain_id` in sighash | honest ledger | [E] `blockchain_auth` |
| SG6 | custody: fewer than `t` shares of each custody epoch reveal nothing about a seed | Shamir + HJKY refresh, in-place overwrite | honest dealers, synchronous rounds, erasure of old shares | [L], [E] simulator |
| SG7 | forward security of node keys: a stolen seed does not give earlier seeds | one-way SHAKE256 ratchet, erasure | SHAKE256 one-way; erasure (see G3 residue) | [A] |
| SG8 | post-compromise healing: after an evolution with entropy the adversary did not see, its stolen keys are useless | fresh-entropy ratchet + epoch-bound authorizations | adversary not resident during evolution; OS CSPRNG | [A], [E] simulator sections A vs C |
| SG9 | a crashed node recovers its seed; a wrong result is detected | checked reconstruct from `t` current shares, derived key compared with the on-chain key set | `t` honest custodians, honest dealers | [E] demo step 9 |
| SG10 | decoders never panic and accept only canonical encodings; hostile input costs memory proportional to its size | strict length-checked decoding, lazy ML-DSA public-key expansion | | [E] properties, fuzz smoke runs, `memory_profile` |
| SG11 | secrets never appear in `Debug` output or errors | redacted `Debug`, public-only error fields | | code review [A] |

| ID | non-goal (what qstate does not provide) | related gap |
|---|---|---|
| NG1 | robustness of custody refresh against malicious dealers (verifiable refresh, blame, exclusion) | G2 |
| NG2 | compact threshold signatures; one signature per authorizing member is sent and verified | G1 |
| NG3 | liveness, timeouts and asynchronous refresh; any participant can stall a demo refresh round | G5 |
| NG4 | guaranteed erasure: swap, dumps, caches, dependency stack residue (notably `ml-dsa` 0.1.2) | G3 |
| NG5 | machine-level constant time, fault-attack resistance, audited side-channel behaviour of the PQ crates | G4 |
| NG6 | secure channels between nodes (authentication, encryption, PQ key exchange) | |
| NG7 | any protection once `t` nodes are corrupted within one epoch | |
| NG8 | protecting a custody secret that was already reconstructed: refresh only delays recovery, rotation is what retires a stolen seed | |
| NG9 | consensus, fork choice, fees, mempool policy, denial-of-service resistance of the ledger | |
| NG10 | signer privacy: signer indices and public keys are public | |
| NG11 | security of the composition beyond FIPS 204/205's own claims; no new proof | |

## 4. Assumptions, collected

1. ML-DSA-87 and SLH-DSA-SHAKE-256f/s are unforgeable as claimed by FIPS 204 and FIPS 205, and the RustCrypto
   implementations used are correct (not audited by us or, per their READMEs, by anyone).
2. SHAKE256 and SHA3-256 behave as one-way functions, PRFs and collision-resistant hashes at their output lengths.
3. The OS CSPRNG (`getrandom` through `rand` 0.10) is sound on every node.
4. Refresh rounds are synchronous and atomic; the adversary is not resident on a node while it runs a round or an
   evolution; channels are authenticated and private.
5. Dealers in refresh are honest (passive adversary for custody).
6. Erasure of old shares, seeds and keys works, except where section 2.3 says it does not.
7. At most `t - 1` distinct nodes are corrupted within any custody epoch (custody goals) and within any key epoch
   (signing goals).
8. The ledger evaluates its rules honestly and is the authority on each account's current key set.
