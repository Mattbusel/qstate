# Evolving distributed secret state for post-quantum hybrid authorization: an engineering study

*qstate project, December 2026. Research prototype; not peer reviewed, not audited.*

## Abstract

We describe qstate, a Rust library that combines three established ideas: hybrid post-quantum signatures (ML-DSA-87
from FIPS 204 together with SLH-DSA-SHAKE-256f/s from FIPS 205, both required), `t`-of-`n` authorization by independent
keys that evolve through a one-way ratchet with fresh entropy, and proactively refreshed Shamir custody of each node's
evolving seed (Herzberg-Jarecki-Krawczyk-Yung). The goal is to limit how long a mobile adversary, one that keeps
breaking into nodes over time, can use what it steals. We introduce no new primitive and no new security proof. We
separate two kinds of security that are easy to conflate: *mathematical* post-quantum security, which qstate inherits
from FIPS 204/205 and their assumptions, and *temporal* security, which depends on how often state evolves, on
erasure, and on assumptions about synchrony and honest dealers. A simulator that runs the adversary against the real
objects, together with a closed-form count that matches all of its greedy-strategy cells, shows the expected
picture: with refresh and fresh-entropy evolution every epoch, an adversary that corrupts one or two nodes of a 3-of-5
committee per epoch neither reconstructs the custody secret nor gains signing capability in any of 16 seeded runs of
40 epochs, while against static state it gets both in every run (from epoch 1 or 2 onward against a greedy adversary). It also shows two less obvious results. A deterministic
ratchet (forward security without fresh entropy) leaves the signing window exactly as large as a static key. And in a
deployment where custody refresh is cheap but key rotation is an on-chain transaction, custody refresh does not shorten
the signing window at all; that window is the rotation period. On a shared desktop (Intel i7-13700KF) a hybrid
signature costs a median 95.41 ms to produce and 2.57 ms to verify, one key evolution 4.77 ms, and an in-process
refresh round for a 32-byte seed 10.44 µs (`n = 5`, one thread); batch verification scales 11.93x on 24 threads. We list
the research gaps (threshold ML-DSA/SLH-DSA, post-quantum verifiable refresh, secure erasure, machine-level side
channels, asynchronous refresh) that stand between this prototype and the stated goal, and we state plainly which
of our observations are engineering results rather than cryptographic contributions.

## 1. Introduction

A signature key that is never stolen does not need to evolve. Evolution matters against an adversary that steals
state over time: malware that moves between machines, insiders who rotate, backups that leak one at a time. Ostrovsky
and Yung [6] formalized this *mobile adversary*, and Herzberg, Jarecki, Krawczyk and Yung [5] showed how to keep a
Shamir-shared secret [4] safe against it by refreshing the shares periodically, so that an adversary must collect `t`
shares within one period. Forward-secure signatures [8], key-insulated cryptography [9] and post-compromise security
for messaging [10, 34] pursue related goals for single keys.

Post-quantum migration makes two things harder. First, the threshold signature schemes that would let a committee
sign without ever holding a full key are not available for the standardized PQ algorithms: FIPS 204 and FIPS 205 are
single-signer, NIST's threshold call [23] is at the submission stage, and the published lattice threshold schemes
[20, 21, 22] either output non-standard signatures or support only small groups. Second, the verifiable secret
sharing that HJKY use to make refresh robust relies on discrete logarithms [12, 13], which a quantum adversary breaks.

qstate takes the conservative route under those constraints. It never builds a homebrew threshold lattice signature
and never replaces a missing primitive with an approximation. Instead it composes standard pieces, measures the
composition, and writes down where it stops.

**Contributions.** All of them are engineering or analysis, not new cryptography:

1. A working, documented Rust implementation (`#![forbid(unsafe_code)]`) of the composition: hybrid ML-DSA-87 +
   SLH-DSA signing with non-separable binding, a policy-level `t`-of-`n` layer with epoch-bound authorizations and
   key-set rotation, a per-node fresh-entropy ratchet, HJKY custody refresh with salted integrity commitments, a
   replay-resistant ledger state machine, and rayon-parallel batch paths (section 3).
2. A mobile-adversary simulator that operates on the real objects (real shares, refresh rounds, ratchet, and
   optionally real hybrid keys that prove capability by signing), plus a closed-form count of the usable compromise
   window that matches all of its greedy-strategy results (section 4.3).
3. Two design findings about temporal security: healing needs fresh entropy (a deterministic ratchet gives a mobile
   adversary the same window as a static key), and custody refresh does not shorten a signing window when keys rotate
   less often than custody refreshes (sections 4.3 and 4.4).
4. Implementation findings that apply beyond this library: residue of per-signature secrets in `ml-dsa` 0.1.2 that
   undermines erasure-based forward security of the ML-DSA half; an offline guessing attack on unsalted hash
   commitments to Shamir shares; a 29x memory amplification when decoding untrusted ML-DSA public keys eagerly; a
   signature-list malleability that requires witness-style transaction ids; and branches that LLVM introduced on the
   (public) scalar operand of branch-free GF(2^8) code (section 5).
5. Measurements with every number traceable to a recorded file (section 6), and a list of concrete open problems
   (section 8).

**Non-contributions.** No new signature scheme, no threshold signature, no verifiable secret sharing, no security
proof of the composition, no claim of quantum resistance beyond what FIPS 204 and FIPS 205 claim.

**How to read the claims.** Every security statement is labelled: **[L]** established in prior literature, **[A]** our
argument (informal, not a proof), **[E]** observed in tests or the simulator (file cited), **[C]** conjecture.

## 2. Background

**ML-DSA (FIPS 204) [1].** A Fiat-Shamir-with-aborts lattice signature derived from CRYSTALS-Dilithium [17].
ML-DSA-87 targets NIST security category 5. Its key indistinguishability rests on Module-LWE and its unforgeability on
the SelfTargetMSIS problem, with SHAKE modeled as a (quantum) random oracle [16]. Verifying keys are 2,592 bytes and
signatures 4,627 bytes. Signing samples a mask vector `y` and publishes `z = y + c·s1`; leaking `y` therefore leaks
`s1`.

**SLH-DSA (FIPS 205) [2].** The standardized form of SPHINCS+ [18], a stateless hash-based signature whose security
rests only on properties of the underlying hash function. The SHAKE-256 parameter sets target category 5; `256f`
signs faster with 49,856-byte signatures, `256s` signs much more slowly with 29,792-byte signatures. Both FIPS 204 and
FIPS 205 define *context strings* (up to 255 bytes) and *hedged* signing, which mixes fresh randomness with the key.

**Hybrid signatures.** Signing with two schemes and requiring both is the usual hedge during a migration. Bindel,
Herath, McKague and Stebila [19] formalize combiners and *non-separability*: an adversary should not be able to strip a
hybrid signature into a valid single-scheme signature.

**Quantum algorithms.** Shor's algorithm [14] breaks factoring and discrete logarithms, and with them Feldman [12] and
the binding of Pedersen [13] commitments. Grover's algorithm [15] gives a quadratic speedup for unstructured search,
which is why category 5 schemes use 256-bit hash outputs. Shamir sharing is information-theoretic and unaffected.

**Shamir sharing and proactive refresh.** Shamir [4]: a secret is the constant term of a random degree-`(t-1)`
polynomial; any `t` evaluations reconstruct it, `t - 1` reveal nothing. qstate shares byte-wise over GF(2^8), as
SLIP-39 [35] does. HJKY [5] refresh: each node deals a random polynomial with zero constant term and every node adds
the contributions it receives, so the secret is unchanged but the shares move to an independent polynomial. Their
model is the mobile adversary of Ostrovsky and Yung [6]; robustness against malicious dealers comes from Feldman or
Pedersen VSS. Proactive signature schemes [7] apply the idea to discrete-log threshold signatures; CHURP [26] adapts
proactive sharing to changing committees using polynomial commitments that are not post-quantum; Cachin, Kursawe,
Lysyanskaya and Strobl [27] give verifiable sharing and proactive refresh for asynchronous networks, again for
discrete-log sharings.

**Forward security and healing.** Forward-secure signatures [8] update the secret key so that a compromise at time
`i` does not allow forging for earlier periods; XMSS [11] is a hash-based example. Key-insulated schemes [9] and
post-compromise security [10] (as in Signal's double ratchet [34]) add recovery: once the adversary is gone and fresh
secrets enter the state, the stolen state becomes useless.

**Threshold lattice signatures (state of the art, verified December 2026).** Threshold Raccoon [20] (EUROCRYPT 2024)
is a three-round threshold signature from standard lattice assumptions; Ringtail [21] (IEEE S&P 2025) has two rounds
under Module-LWE in the random oracle model. Both define their own signature formats. Celi, del Pino, Espitau, Niot and
Prest [22] (USENIX Security 2026; ePrint 2026/013, which supersedes the withdrawn ePrint 2025/1166) give a threshold
scheme compatible with ML-DSA for a small number of parties (average per-party communication bounded by 1 MB for up
to 6 parties, per its abstract). Unreviewed 2026 preprints also propose FIPS 204-compatible threshold ML-DSA for
larger groups [32, 33]; one of them records a substantial security revision after external cryptanalysis in its
version history. We have not evaluated any of these protocols' security and depend on none of them. NIST's first call
for multi-party threshold schemes [23] was finalized in January 2026.

**Post-quantum verifiable secret sharing.** Gentry, Halevi and Lyubashevsky [24] give a lattice-based publicly
verifiable secret sharing for thousands of parties; Atapoor, Baghery, Cozzo and Pedersen [25] give a non-interactive
VSS from distributed zero-knowledge proofs that uses a quantum random oracle and a quantum computationally hiding
commitment in a black-box way. Neither is a drop-in verifiable *zero-sharing refresh* for byte-wise GF(2^8) sharings
(section 8, G2).

**Erasure.** Cold-boot attacks recover keys from DRAM after power-off [28]; compilers remove "dead" stores that were
meant to wipe secrets [29]. Fault attacks on Dilithium show that part of the secret key, recovered through nonce
reuse, suffices to sign arbitrary messages with a modified signing algorithm [30, 31].

## 3. System design

### 3.1 Two layers

**Layer A, signing, never reconstructs a key.** Each node `i` holds `NodeKeyState { epoch e, seed_e, sk_e }`, where
`sk_e` (ML-DSA-87 + SLH-DSA) is derived from the 32-byte `seed_e` by domain-separated SHAKE256 (tags `mldsa-xi`,
`slh-sk-seed`, `slh-sk-prf`, `slh-pk-seed`, each also absorbing the algorithm name). A hybrid signature is the pair of
signatures over the bound message `qstate/v1/hybrid-sig ‖ 0x00 ‖ version ‖ slh id ‖ len ‖ msg` under the caller's
context string, both hedged; verification evaluates both halves and accepts iff both verify. A `KeySet { epoch, t,
members }` controls an account; member `i` authorizes `msg` by signing `ds_message("policy-authorization",
[fingerprint, epoch, t, i, msg])`. `verify_threshold` accepts iff at least `t` distinct members supplied
authorizations and every supplied one verifies. A `KeySetTransition` from epoch `e` to `e + 1` needs `t`
authorizations from the current key set. Evolution: `seed_{e+1} = SHAKE256("qstate/v1/ratchet", seed_e, fresh,
LE64(e))`, after which the old seed and key are erased; with fresh entropy the ratchet heals, with empty `fresh` it is
merely forward secure.

**Layer B, custody, reconstructs only to recover a node.** Every node's seed is Shamir-shared `t`-of-`n` to the
committee. Each refresh round runs HJKY zero-sharing; contributions are validated as a whole and applied by
overwriting each share in place. Holders publish salted SHAKE256 commitments to their shares for integrity. A
replacement node reconstructs its seed from `t` current-epoch shares, derives the key and accepts it only if it
matches the on-chain key set; the seed exists in full only on that node.

**Chain layer.** A ledger state machine binds accounts to key sets. Transactions carry `chain_id`, account, nonce,
key-set epoch, expiry height and payload; their 64-byte SHAKE256 sighash commits to all of it and to `chain_id`
again; members authorize the sighash through the policy layer. The ledger accepts a transaction only if `chain_id`
matches, the account exists, the height is within the expiry, the epoch equals the account's key-set epoch, the nonce
is exactly the next one, the payload is valid and the authorization verifies. Rotation is an ordinary transaction.

### 3.2 Two clocks

Custody epochs advance with refresh rounds; key epochs advance with rotations. A refresh round costs microseconds of
computation and one message round; a rotation costs `n` key generations, `t` hybrid signatures and a transaction of
176,888 bytes for 3-of-5 (section 6). A deployment will therefore refresh custody far more often than it rotates keys.
The simulator couples the two clocks (both advance every `p` epochs); the distributed demo does not, and section 4.4
shows why that matters.

### 3.3 Implementation

About 11,000 lines of Rust (library, examples, benches, tests). Signatures come from RustCrypto `ml-dsa` 0.1.2 and
`slh-dsa` 0.2.0 [36], hashing from `sha3` 0.12 and `shake` 0.1, randomness from the OS through `rand` 0.10. Every
encoding is length-prefixed and strictly decoded; every hash input is domain separated by one encoder. Batch signing
and verification, threshold verification and block pre-verification run on rayon. Details: `docs/ARCHITECTURE.md`.

## 4. Security analysis

### 4.1 Mathematical post-quantum security

- **Signatures.** Each component is as secure as its standard claims under its assumptions [1, 2, 16] **[L]**. The
  hybrid is unforgeable if SLH-DSA-SHAKE-256 is, or if ML-DSA-87 is and SHAKE256 is a one-way PRF for the shared-seed
  derivation **[A]**. Both halves derive from one seed and SLH-DSA's `PK.seed` (a SHAKE256 output of it) is public, so
  SHAKE256 is a common point of failure; independent halves would need two independently sampled seeds, which every
  layer above would then have to carry (a trade-off recorded, not taken).
- **Non-separability.** Because both halves sign a bound message that names the construction, a stripped half is not
  a valid single-scheme signature on `msg` **[A]**; tamper properties in `tests/properties.rs` check that flipping any
  bit of message, context, either half or the encoding fails verification **[E]**.
- **Hashing.** Fingerprints and transaction ids are SHA3-256; the sighash is 64 bytes of SHAKE256 for category-5
  collision resistance. Quantum generic attacks on these are bounded by Grover-type speedups [15] **[L]**.
- **Sharing.** Fewer than `t` Shamir shares reveal nothing, against any adversary [4] **[L]**. Publishing salted
  commitments makes the custody secret's privacy computational, resting on SHAKE256 as a PRF **[A]**.
- **What evolution does not buy.** Key evolution adds nothing against a mathematical break: the current key set is
  public, and an attack that recovers one key from its public key recovers the next. A rotation period shorter than a
  hypothetical per-key attack time would bound the payoff of a slow attack **[C]**; we make no claim based on that.

### 4.2 Temporal security: model

The adversary is mobile and adaptive in the sense of [6, 5]: in each epoch it corrupts up to `k` nodes, chosen with
knowledge of everything it has seen, copies their whole state, and may move on. A node occupied across a refresh
counts as corrupted in both epochs. For secrecy it is passive during refresh; section 4.5 covers active dealers.
Refresh and evolution are synchronous and the adversary is not resident on a node while that node runs them. Erasure
works unless stated otherwise.

### 4.3 Temporal security: results

**Custody.** With honest dealers, every custody epoch's polynomial has the secret as constant term and fresh uniform
higher coefficients, so given the secret, shares of different epochs are independent. The adversary learns the secret
iff some single custody epoch contributed at least `t` distinct captured indices **[L]** (this is the HJKY privacy
argument). The simulator checks it in two ways **[E]**: a property test asserts `secret_recovered == (max shares of one
epoch >= t)` on random configurations (`src/sim.rs`), and every cell tries cross-epoch mixes of `t` shares, up to
320,000 per cell, none of which ever produced the secret (`bench-results/adversary_sim_2026-12-05.txt`, column `hits`).
The mixes are a sanity check of an information-theoretic statement, not evidence that could establish it.

**Signing.** The adversary can authorize in key epoch `e` iff it holds the current key of at least `t` distinct nodes
**[A]**. A key captured earlier counts only if the adversary can ratchet it forward. With a deterministic ratchet it can
(it knows the seed and the public input); with fresh entropy it cannot, unless it observed that entropy. Authorizations
bind the key-set fingerprint and epoch and the ledger requires the transaction's epoch to equal the current one, so
keys of retired epochs authorize nothing, even for members whose key did not change **[A]**, shown end to end in the
examples (`bench-results/blockchain_auth_2026-12-06.txt` step 7, `distributed_demo_2026-12-05.txt` step 11) **[E]**.

**A closed-form window [A].** Consider an adversary that captures `k` *new* distinct nodes per epoch until it holds all
`n` (the simulator's greedy strategy does this; so does a sliding window with stride `k`), with refresh and evolution
every `p` epochs over `E` epochs, and let `m = ⌈t/k⌉`. Within one key epoch the adversary first holds `t` current keys
in its `m`-th epoch, so

- evolving with fresh entropy: signing-capable epochs `W = ⌊E/p⌋ · max(0, p - m + 1) + max(0, (E mod p) - m + 1)`,
  longest run `max(0, p - m + 1)`, and custody recovery iff `k · p >= t`, first possible in epoch `m - 1`;
- static keys and no refresh: `W = E - m + 1`, recovery in epoch `m - 1`;
- deterministic ratchet: same `W` as static (old keys can be ratcheted forward), custody as in the evolving case;
- erasure failure with `d` retained stale share epochs and `p = 1`: recovery iff `k · (d + 1) >= t`.

Table 1 compares this count with every greedy cell of the recorded simulator run. The stride-1 sliding-window cells of
section A agree as well, although with `k = 2` that window adds only one new node per epoch after the first; for
`t = 3` this gives the same counts. The random strategy, which repeats nodes, gives smaller windows.

*Table 1. Usable compromise window, closed form versus simulator (greedy adversary, `E = 40`, 16 seeded runs per cell;
source `bench-results/adversary_sim_2026-12-05.txt`, reproduced identically in `adversary_sim_2026-12-06_repro.txt`).*

| n | t | k | p | ratchet | W (formula) | win (sim, mean) | run (sim) | seed recovered (sim) | static W (formula) | static win (sim) |
|---|---|---|---|---|---|---|---|---|---|---|
| 5 | 3 | 1 | 1 | fresh | 0 | 0.0 | 0 | 0/16 | 38 | 38.0 |
| 5 | 3 | 1 | 2 | fresh | 0 | 0.0 | 0 | 0/16 | 38 | 38.0 |
| 5 | 3 | 1 | 4 | fresh | 20 | 20.0 | 2 | 16/16 at epoch 2.0 | 38 | 38.0 |
| 5 | 3 | 2 | 1 | fresh | 0 | 0.0 | 0 | 0/16 | 39 | 39.0 |
| 5 | 3 | 2 | 2 | fresh | 20 | 20.0 | 1 | 16/16 at epoch 1.0 | 39 | 39.0 |
| 5 | 3 | 2 | 4 | fresh | 30 | 30.0 | 3 | 16/16 at epoch 1.0 | 39 | 39.0 |
| 5 | 3 | 3 | 1, 2, 4 | fresh | 40 | 40.0 | 40 | 16/16 at epoch 0.0 | 40 | 40.0 |
| 7 | 4 | 2 | 1 | fresh | 0 | 0.0 | 0 | 0/16 | 39 | 39.0 |
| 7 | 4 | 2 | 2 | fresh | 20 | 20.0 | 1 | 16/16 at epoch 1.0 | 39 | 39.0 |
| 7 | 4 | 2 | 3 | fresh | 26 | 26.0 | 2 | 16/16 at epoch 1.0 | 39 | 39.0 |
| 7 | 4 | 3 | 1 | fresh | 0 | 0.0 | 0 | 0/16 | 39 | 39.0 |
| 7 | 4 | 3 | 2 | fresh | 20 | 20.0 | 1 | 16/16 at epoch 1.0 | 39 | 39.0 |
| 7 | 4 | 3 | 3 | fresh | 26 | 26.0 | 2 | 16/16 at epoch 1.0 | 39 | 39.0 |
| 5 | 3 | 1 | 1 | deterministic | 38 | 38.0 | 38 | 0/16 | 38 | 38.0 |
| 5 | 3 | 2 | 1 | deterministic | 39 | 39.0 | 39 | 0/16 | 39 | 39.0 |

In the static baseline every cell recovers the custody secret in 16/16 runs. With erasure failures (sections D1 and
D2 of the log, sliding and greedy strategies, `p = 1`): retaining one stale share epoch, `k = 1` still never recovers
(`1 · 2 < 3`) while `k = 2` recovers at epoch 1.0 (`2 · 2 >= 3`); retaining two, `k = 1` recovers at epoch 2.0
(`1 · 3 >= 3`). Signing stays at 0 in all four cells because stale *shares* do not help sign once keys evolve with
fresh entropy **[E]**.

Section E of the log repeats a small configuration with real ML-DSA-87 + SLH-DSA-SHAKE-256f node keys: with `n = 4,
t = 2, k = 2` the adversary is signing-capable in epochs 0, 1 and 2 and proves it by producing two signatures that
verify under the victims' real public keys (`attempted: 2, verified: 2`); with `k = 1` and a greedy strategy over 6
epochs, it holds one current key per epoch and is never capable, while against static keys it accumulates 1, 2, 3, 4,
4, 4 keys and is capable from epoch 1 on **[E]**.

**What the results mean.** Against a mobile adversary, the protection evolution buys is governed by one inequality per
layer: the adversary must not collect `t` distinct current secrets within one period, i.e. roughly `k · p < t`. A
committee that wants to tolerate `k` corruptions per epoch must evolve at least every `p <= ⌈t/k⌉ - 1` epochs. At
`k >= t` nothing helps. The "usable compromise window" is not reduced gradually: it is zero below the threshold and
grows linearly in `p` above it.

**Healing requires fresh entropy.** Section C of the log shows a deterministic ratchet with the same signing window as
a static key (38.0 and 39.0 epochs for greedy, 36.9 and 39.0 for random), even though the seed itself is never
recovered from custody **[E]**. Forward security protects the past, not the future: a mobile adversary that keeps
collecting simply follows every stolen seed forward.

### 4.4 Temporal security in a deployment: the two-clock problem

The simulator lets keys evolve at every refresh. In the distributed demo, as in any deployment where rotation is an
on-chain transaction, keys change only at rotations. The demo's adversary reads nodes 1, 2 and 4 in three consecutive
custody epochs within one key epoch (`distributed_demo_2026-12-05.txt`, step 6). Custody holds: the three shares of
node 5's seed come from three refresh epochs, the checked reconstruction refuses them and raw interpolation yields a
different key. Signing does not: the adversary holds three key-epoch-1 signing keys, and `Ledger::validate` accepts a
theft signed with them. The window closes only at the next rotation (step 11), after which the held theft, a re-signed
theft and keys ratcheted forward without the nodes' entropy are all rejected **[E]**.

The consequence for design **[A]**: the signing window is the rotation period, not the refresh period. Matching the
simulator's configuration means one rotation per refresh period, which costs, for 3-of-5 with 256f, five key
generations (about 4.8 ms each), three hybrid signatures (114.41 ms in parallel) and a 176,888-byte transaction, versus
microseconds for a custody refresh (section 6). That cost asymmetry, roughly four orders of magnitude in computation
and the whole difference between "local message" and "on-chain transaction", is a direct consequence of research gap
G1: with a threshold signature whose shares could be refreshed like custody shares, signing capability would expire at
the refresh cadence.

A second timing gap **[A]** (DESIGN.md Finding 2): between a node's `commit` (old seed erased) and the completion of the
custody re-deal for its new seed, `t` custodians can still reconstruct the erased seed from old custody shares.

### 4.5 Operational security: what breaks and how

- **Malicious dealers (G2).** `validate_refresh` checks structure only. A dealer can add a polynomial with non-zero
  constant term and silently shift the secret; deal inconsistent points so that different `t`-subsets reconstruct
  different values (detected only with more than `t` shares, and not attributable); or withhold contributions, which in
  the demo stalls the round until the coordinator's 120-second timeout aborts it, extending the custody window. Privacy
  against the passive view survives as long as one dealer per round is honest **[A]**. Corruption is detected at
  recovery time in the demo because the recovered key is checked against the chain, but it cannot be repaired.
- **Erasure (G3).** No memory locking, no exclusion from dumps. `ml-dsa` 0.1.2 leaves `rnd`, `rho''` and `y` of each
  signature on the stack; with the published `z = y + c·s1`, a leftover `y` gives `s1`, and the fault-attack
  literature shows that such a partial key suffices to sign arbitrary messages with a modified signing algorithm
  [30, 31] **[L]**. So a memory snapshot taken during or after signing compromises that key epoch's ML-DSA half even if
  the key was later erased; the SLH-DSA half and the master seed stay safe **[A]**.
- **Side channels (G4).** Our GF(2^8) code is branch-free in source, but LLVM branches on bits of its public scalar
  operand in the emitted code (section 5). The PQ crates' timing and fault behaviour was not audited by us, and their
  READMEs state that they have never been independently audited.
- **Synchrony and liveness (G5).** Refresh assumes synchronous, atomic rounds. There is no asynchronous variant, no
  timeout-and-exclude logic, and no defined behaviour when clocks disagree about epoch boundaries.
- **Recovery trust.** In the demo, whoever binds an owner's address to a machine (the coordinator) can receive that
  owner's seed during recovery. Nodes refuse insider requests (step 7 of the demo log), but the coordinator remains a
  single point of trust for Layer B.
- **Transport.** No authenticated or encrypted channel is implemented; the demo's in-process channels stand in for
  them.

### 4.6 Replay

The ledger rejects same-chain replay (exact next nonce), cross-chain replay (`chain_id` in the sighash and in the
ledger check), stale-epoch transactions and authorizations (fingerprint and epoch binding), and expired transactions;
`bench-results/blockchain_auth_2026-12-06.txt` exercises each case, including signatures moved to a rewritten
`chain_id`, a duplicated signer, a changed amount and an out-of-order nonce **[E]**. Because the list of authorizations
is not itself signed, anyone can append junk to a valid signed transaction; the junk variant shares the `txid`, is
rejected, and changes nothing, so relays must deduplicate by `wtxid` **[A]**, regression-tested **[E]**.

## 5. Engineering findings

These came out of review and measurement while building qstate. None is a cryptographic result; each is a concrete
pitfall that a similar system would meet.

1. **Dependency residue defeats erasure-based forward security for ML-DSA** (section 4.5). Fix belongs upstream:
   zeroize `y`, `rho''` and `rnd` in `ml-dsa`.
2. **Unsalted hash commitments break Shamir privacy.** Publishing `H(share)` lets an adversary with `t - 1` shares test
   any guess of the secret offline (interpolate through `(0, guess)`, evaluate at the committed index, hash, compare);
   a 2-byte secret fell to a 65,536-guess search in a regression test. qstate now salts each commitment with a secret
   32-byte value per share and epoch.
3. **Eager public-key decoding amplifies memory.** `ml-dsa`'s decoded verifying key caches the expanded public matrix
   (73,856 bytes of heap for a 2,592-byte key). Decoding a hostile 677,918-byte rotation transaction with 255 member
   keys eagerly would have cost about 19.5 MB before any signature check; with lazy expansion it costs 722,846 bytes,
   and expanding all 255 keys would take another 18,833,280 (`memory_profile_2026-12-05.txt`).
4. **Multi-signature malleability.** Strict threshold verification plus an unsigned authorization list means the same
   `txid` can name a valid and an invalid transaction; witness-style ids (`wtxid`) are required for deduplication.
5. **Compilers re-introduce branches.** The GF(2^8) multiply kernels compute every conditional as a mask, and LLVM
   (rustc 1.100.0) vectorizes the secret operand with SSE2 masks as intended, but it compiles the masks of the *scalar*
   operand into conditional branches (`bench-results/gf256_asm_2026-12-06.txt`). Every caller passes a public scalar,
   so nothing leaks today, but source-level constant time is not a machine-level guarantee.
6. **Thread pools are not free.** An in-process refresh round for `n <= 16` is 2.1x (`n = 16`) to 11.7x (`n = 5`) slower
   on rayon's 24-thread pool than on one thread (80.82-122.47 µs versus 7.72-46.15 µs), because the work is
   microseconds.

## 6. Evaluation

### 6.1 Setup

Intel Core i7-13700KF (16 cores, 24 logical CPUs; per Intel's specification 8 performance cores with SMT and 8
efficiency cores; MaxClockSpeed reported by Windows 3400 MHz), 31.9 GiB RAM, Windows 11 Pro 10.0.26200, rustc 1.100.0 (LLVM 23.1.5), default `bench` profile (opt-level 3,
no LTO, no `target-cpu`), `CARGO_BUILD_JOBS=4`, criterion 0.8.2 (`bench-results/SUMMARY.md`). The machine is a shared
desktop that was in normal use during the runs. The clearest evidence of noise: the same operation (a 256f hybrid
signature with a fixed key) has a median of 95.41 ms in one run and 120.27 ms in another a few minutes later.
Differences under about 25% between separate runs of the slow benchmarks are not meaningful. Medians and their 95%
bootstrap intervals come from `bench-results/medians_2026-12-05.txt`, generated from a snapshot of criterion's own
data; the raw console logs are kept alongside.

### 6.2 Signing and verification (single thread)

*Table 2. Median latency (source: `medians_2026-12-05.txt`).*

| operation | ML-DSA-87 | SLH-DSA-SHAKE-256f | SLH-DSA-SHAKE-256s | hybrid (87 + 256f) | hybrid (87 + 256s) |
|---|---|---|---|---|---|
| keygen | 297.07 µs | 4.70 ms | 74.83 ms | 4.85 ms | 68.25 ms |
| sign | 1.15 ms | 93.18 ms | 880.35 ms | 95.41 ms | 828.33 ms |
| verify | 138.59 µs | 2.25 ms | 1.16 ms | 2.57 ms | 1.30 ms |

The hybrid costs roughly the sum of its parts, and SLH-DSA dominates every row (even 256s verification: 1.16 of
1.30 ms). The 256s hybrid rows came out below SLH-DSA-256s alone for keygen and signing, which is run-to-run noise on
this machine, not a real effect (section 6.1). Derived from the
medians (arithmetic only): one thread produces about 10.5 hybrid 256f signatures per second (1 / 95.41 ms) and verifies
about 389 (1 / 2.57 ms). Hybrid public-key decoding is 4.61 µs lazily and 120.40 µs including the ML-DSA matrix
expansion that the first verification pays.

### 6.3 Comparison with a static-key baseline

The baseline is the same hybrid scheme with one long-lived key per node and no custody refresh. Per signature,
evolving and static keys cost the same: they run identical algorithms (`static_vs_evolving_256f/static/sign` measured
120.27 ms in the noisier run; `static/verify` 2.58 ms). What evolution adds, per node and key epoch:

| cost | 256f | 256s | source |
|---|---|---|---|
| ratchet step (seed hash only) | 260.1 ns | 261.3 ns | `medians_2026-12-05.txt` |
| full evolution (ratchet + keygen + erase) | 4.77 ms | 80.63 ms | same |
| evolution as a share of one signature from the same run | 4.0% | 9.0% | `SUMMARY.md` section 2 (arithmetic) |
| rotation transaction, 3-of-5 | 176,888 bytes, 3 signatures (114.41 ms in parallel), 3-of-5 verification 3.34 ms parallel / 8.36 ms sequential | | `memory_profile_2026-12-05.txt`, `medians_2026-12-05.txt` |

The size overhead visible to a ledger comes from the policy threshold, not from evolution: a 3-of-5 signed transfer
is 163,582 bytes against 54,602 for a single key. Security, in the simulator's terms, is the other column of the
comparison: Table 1's static windows (38-40 of 40 epochs) against zero for the evolving configurations with `k · p <
t`.

### 6.4 Custody: sharing and refresh latency

| operation (32-byte seed) | median | source |
|---|---|---|
| Shamir split, 3-of-5 / 9-of-16 | 305.4 ns / 1.32 µs | `medians_2026-12-05.txt` |
| Shamir reconstruct, 3-of-5 / 9-of-16 | 334.5 ns / 923.2 ns | same |
| refresh round in process, 1 thread, n = 3 / 5 / 7 / 10 / 16 | 7.72 / 10.44 / 14.47 / 22.51 / 46.15 µs | same |
| refresh round in process, 24-thread pool, n = 3 / 5 / 7 / 10 / 16 | 80.82 / 122.47 / 92.94 / 98.82 / 98.31 µs | same |
| per-node work per round at n = 16: deal / apply | 1.47 µs / 39.0 ns | same |
| demo refresh round end to end (5 nodes x 5 seeds, in-process channels, 14 rounds) | median 101.1 µs (46.1-183.7 µs) | `distributed_demo_2026-12-05.txt` |

A 4 KiB secret (3-of-5) splits at 342.2 MiB/s and reconstructs at 1,838.8 MiB/s. In a real deployment the cost of a
refresh round is one network round; computation is negligible. No network latency is included anywhere.

### 6.5 Multicore scaling

*Table 3. Batch verification of 96 hybrid 256f signatures (source: `bench-results/SUMMARY.md` section 4).*

| threads | 1 | 2 | 4 | 8 | 12 | 16 | 24 |
|---|---|---|---|---|---|---|---|
| median (ms) | 247.75 | 125.30 | 67.36 | 41.10 | 30.29 | 25.19 | 20.76 |
| signatures/s | 387 | 766 | 1,425 | 2,336 | 3,169 | 3,811 | 4,624 |
| speedup | 1.00x | 1.98x | 3.68x | 6.03x | 8.18x | 9.84x | 11.93x |

Scaling is near linear to 4 threads and flattens past 8, the number of performance cores. A plain sequential loop
without rayon takes 250.63 ms, so rayon costs nothing measurable at one thread. Multicore scaling of *signing* was not
benchmarked beyond the 3-signature parallel case.

**What is vectorized.** Our GF(2^8) kernels compile to SSE2; Keccak (and therefore SLH-DSA, which is almost entirely
Keccak) runs on the `keccak` crate's portable scalar backend on x86-64; ML-DSA's internals were not examined
(`docs/ARCHITECTURE.md` section 8). Multi-buffer Keccak and AVX2 builds are unexplored.

### 6.6 Memory

From a counting global allocator (`memory_profile_2026-12-05.txt`; stack not measured): a hybrid secret key retains
255,242 bytes of heap; a hybrid 256f signing operation peaks at 88,575 bytes including the signature; verification
peaks at 9,311 bytes; an evolution peaks at 255,274 bytes and retains nothing; a refresh round at `n = 16` peaks at
30,208 bytes; a 3-of-5 key set of expanded keys holds 383,450 bytes. The process high-water mark of the whole profile
run was 26,000,856 bytes.

### 6.7 Distributed demonstration

Five node threads and a coordinator exchange 739 serialized frames (1,692,145 bytes) through keygen, custody deal, 14
refresh rounds, three payments, two rotations, a node crash and recovery, insider-request refusals, a mobile adversary
and a control experiment (`distributed_demo_2026-12-05.txt`). Single-run readings: keygen 4.7-5.4 ms per node; a 3-of-5
authorization round 87.8-91.7 ms until three valid signatures arrived; rotations 114.5 ms and 128.5 ms end to end;
recovery of the crashed node 4.7 ms. The control (step 12) shows that three shares of one refresh epoch do reveal node
5's seed, so the custody result of step 6 is due to refresh rather than to a weak attack.

### 6.8 Testing and fuzzing

`cargo test --release` ran 145 tests, all passing: 129 unit tests, 15 property-test functions (proptest; Shamir round
trips for `1 <= t <= n <= 20`, refresh invariance, cross-epoch mixes, hybrid round trip and single-bit tamper for 256f
and 256s, encoding round trips, and decoders fed arbitrary, mutated and exact-length bodies) and the crate-level
doctest (`bench-results/tests_2026-12-06.txt`). Four libFuzzer targets ran for 60 seconds each with AddressSanitizer
and found no crash (`bench-results/fuzz_2026-12-05.txt`): 999 to 2,733,295 executions per target. That is a smoke test,
not a fuzzing campaign, and it predates the lazy-decoding change.

### 6.9 Evaluation harness and lab network

The evaluation infrastructure (`qstate-eval`, the `qstate-node` lab network; `docs/ARCHITECTURE.md` section 11) adds
measurements the sections above lack: the security checks run against the configured scenario, and the protocol runs
over HTTP. Everything in this subsection is from one run, `results/2026-12-06-baseline` (`report.md`, with every raw
and derived table under `csv/` and `json/`): `qstate-eval all --config scenarios/baseline.toml --set
bench.compare_suites=...`, 3-of-5, ML-DSA-87 + SLH-DSA-SHAKE-256f, custody refresh every 1000 ms, key-set rotation
every 10 refreshes, 4 worker threads, adversary seed 1, on the machine of section 6.1, 168.9 s, from commit `92e083f`
with uncommitted changes (recorded in the run metadata). Adversary results are a simulated operational attack
(classical simulation; no quantum cryptanalysis performed).

**Security checks** (5 PASS, 0 FAIL, 6 BOUNDARY). The NIST ACVP vectors pass (864 cases, 0 failed). Against an adaptive
greedy adversary reading one node per refresh interval (16 runs of 40 epochs), the custody secret is never recovered,
but signing capability is reached in 16 of 16 runs for a mean of 32.0 of 40 epochs: with rotation every 10 refreshes,
the key epoch spans 10 custody epochs, enough to collect `t` current keys. This is the two-clock result of section 4.4
measured with the custody path to signing counted (custody shares are shares of the signing seeds). The
compromise-window sweep shows the same split: the custody secret is recovered at refresh intervals of 4000 and 8000 ms
and without refresh, not at 250-2000 ms, while signing is possible at every interval. Threshold compromise locates the
boundary at `k = t = 3` (at and above it the secret, valid signatures and a theft transaction accepted by
`Ledger::validate` follow); node failures locate the liveness boundary at `n - t + 1 = 3` crashed nodes. Replay,
equivocation and junk-authorization checks pass (12/12, 9/9, 9/9 steps as specified); share combination passes (0 of
960 historical and current share mixes gave the secret). Memory exposure and malicious dealing report BOUNDARY: erasure
of past buffers is not observable from safe Rust, and a shifting dealer passes every consistency check (gap G2).

*Table 4. Static key versus evolving key, and single key versus 3-of-5, in the evaluation harness (p50; source:
`results/2026-12-06-baseline`, sections `sign-verify` and `authorization`).*

| operation | static | evolving / 3-of-5 |
|---|---|---|
| hybrid sign | 99.00 ms | 104.3 ms (evolving key) |
| hybrid verify | 2.456 ms | 2.428 ms (evolving key) |
| key evolution per node and rotation | n/a | 4.570 ms |
| transaction through `Ledger::apply`, total | 88.90 ms, 53.5 KiB signed | 101.6 ms, 160.0 KiB signed (3-of-5; signatures produced in parallel) |

The harness measures with its own loop rather than criterion, so its medians are not interchangeable with Table 2.
Multicore scaling of the same suite, batches of 32: signing 11.8 operations per second on one thread and 6.84x on 8
threads; verification 419.7 per second and 6.47x on 8 threads (section `scaling`).

*Table 5. Lab network on one machine, localhost HTTP, no injected latency (source: same run, sections `network-e2e` and
`network-refresh`).*

| measurement | result |
|---|---|
| 200 synthetic transactions, end to end | 200 authorized in 24.0 s (8.34 per second); p50 114.9 ms, p95 149.2 ms, p99 158.1 ms, max 161.2 ms; 322.8 KiB on the wire per transaction (JSON bodies, every alive node asked to sign) |
| refresh round, n = 5 / n = 33 | p50 0.681 ms, 16.8 KiB, 35 messages / p50 44.26 ms, 4.19 MiB, 1155 messages |
| key-set rotation, n = 5 (including the custody re-deal) | p50 179.7 ms, 614.5 KiB, 481.7 ms of process CPU |

**Tradeoff.** Combining the simulator with these unit costs (section `tradeoff`, 16 runs per interval): refreshing every
250 ms with rotation every 10 refreshes leaves signing capability 10% of the time at 728.059 CPU-seconds and 1100.54 MiB
of protocol traffic per hour; every 1000 ms, 80% at 182.015 CPU-seconds and 275.13 MiB per hour; every 4000 ms the
custody secret also falls (16 of 16 runs) and signing reaches 95% (censored at the 40 s horizon). The signing exposure
falls with the interval here only because rotation is tied to refreshes; the cost is dominated by rotations (481.7 ms
of CPU each) rather than refresh rounds (2.393 ms each).

These are single-run readings from one shared desktop over localhost; they measure protocol and serialization cost, not
a wide-area deployment.

## 7. Limitations

- Nothing is audited: not qstate, and per their READMEs not the `ml-dsa` and `slh-dsa` crates it builds on.
- No threshold signature: size and verification cost grow linearly in `t` (G1).
- Custody refresh is not verifiable or robust against malicious dealers, and any participant can stall it (G2).
- Erasure is best effort and is known to fail for ML-DSA signing intermediates in the dependency (G3).
- Machine-level constant time is not established, for our code or the dependencies (G4).
- Refresh assumes synchrony and there is no secure channel (G5); the lab network (section 6.9) runs the rounds over
  plaintext, unauthenticated HTTP with injected delay and loss.
- Recovery in the demo trusts the coordinator to bind owners to machines.
- The simulator's adversary is passive during refresh, erasure is perfect unless configured otherwise, and the custody
  secret is static once recovered; its numbers are outcomes of the model, not measurements of a deployment.
- Benchmarks come from one shared desktop in use; they are indicative, and network costs are measured only over
  localhost HTTP in the lab (section 6.9), not across machines.
- The chain layer is an authorization state machine, not a blockchain.

## 8. Research gaps and open questions

**G1. Threshold signing with standard-size PQ signatures.** No standardized threshold ML-DSA or SLH-DSA exists, so
qstate pays `t` full signatures per authorization and an on-chain transaction per rotation.
- Can a threshold ML-DSA protocol that outputs FIPS 204-verifiable signatures [22] support HJKY-style proactive refresh
  of its key shares, given that such protocols rely on short (small-norm) sharings rather than uniform ones? What
  does a refresh do to the norm bounds the signing protocol needs?
- What is the right mobile-adversary model for such protocols, and which signing-session state (nonces,
  preprocessing) must also be refreshed or erased for the custody argument to carry over to signing?
- Is there any practical threshold SLH-DSA, given that signing walks a hash tree with secret-dependent PRF calls?
- If keys could be refreshed like custody shares, the two clocks of section 4.4 would merge; how much of the
  rotation cost (176,888 bytes per 3-of-5 rotation here) would remain?

**G2. Post-quantum verifiable refresh.** Feldman and Pedersen VSS are not post-quantum.
- Can the PQ VSS constructions of [24] or [25] be specialized to prove, cheaply, that a dealing is a zero-sharing
  (`δ(0) = 0`, degree at most `t - 1`) for byte-wise GF(2^8) sharings, or should custody move to a prime field?
- What does a complaint-and-exclusion protocol (who withheld, who dealt garbage) cost per round with hash-based
  commitments, and how does it interact with the synchrony assumption?
- Can HJKY share recovery (blinding polynomials) replace the demo's trusted recovery authorization?

**G3. Secure erasure on general-purpose hardware.**
- How much secret residue do the PQ crates actually leave (stack, registers, heap reallocations)? A measurement
  harness that searches process memory for known secrets after operations would turn this from a code-reading finding
  into data.
- Which mitigations are worth their cost in Rust without `unsafe` in the library: memory locking in a dedicated
  allocator crate, dump exclusion, stack-scrubbing calls after signing, or enclave execution?
- The simulator's erasure-failure model (stale share epochs) gives `k · (d + 1) >= t`; what is the analogous model for
  residue of ML-DSA intermediates, and does it change Layer A's window in practice?

**G4. Side channels of pure-Rust PQ implementations.**
- Machine-level constant-time verification for the hot paths (our GF(2^8) kernels already show compiler-introduced
  branches on public data), and statistical timing tests of `ml-dsa` and `slh-dsa` signing on real hardware.
- Fault resistance: hedged signing is used, but its effect against the fault attacks of [30, 31] in these
  implementations was not evaluated.

**G5. Time and liveness for refresh epochs.**
- How should epoch boundaries be defined when clocks disagree and messages are delayed, and what is the adversary's
  gain from a node that lags one epoch?
- Can a post-quantum asynchronous proactive refresh, analogous to [27] for discrete-log sharings, be built from the
  hash- or lattice-based VSS of G2?
- What is the cost of guaranteeing progress when up to `t - 1` participants withhold?

## 9. What is new and what is composition

Everything cryptographic in qstate is prior work: FIPS 204 and 205, hybrid combiners [19], Shamir [4], HJKY refresh
[5], forward-secure and healing key evolution [8, 9, 10], policy thresholds as in any multisignature wallet. The
composition (independent evolving hybrid keys for signing, proactive custody of their seeds for recovery) is a
straightforward engineering choice under the constraint that no PQ threshold signature or PQ VSS is available.

What we consider useful, stated modestly:
- an implementation that refuses to approximate missing primitives and records each gap where it occurs;
- a simulator over real objects plus a closed-form window count that agrees with it, which makes the dependence of
  temporal security on `k`, `t`, `p` and erasure explicit and checkable;
- the observation, measured in a running system, that custody refresh and key rotation run on different clocks and
  that the signing window follows the expensive one;
- the observation that a deterministic ratchet buys nothing against a mobile adversary's signing window;
- the implementation findings of section 5, each with a regression test or a recorded measurement.

We do not claim a new architecture in the cryptographic sense; whether evolving PQ state can achieve the refresh-rate
security the project aims for depends on G1 and G2, which remain open here.

## 10. Conclusion

With standard PQ primitives and no threshold signature, temporal security can be had for custody cheaply (a refresh
round costs microseconds) and for signing only at the price of an on-chain rotation per period. Below the threshold
`k · p < t` a mobile adversary's usable window is zero; above it, it grows linearly with the period. Healing needs
fresh entropy. Erasure, side channels, honest dealers and synchrony are where the real risks sit, and each is a named
gap rather than a solved problem.

## References

1. NIST. *FIPS 204: Module-Lattice-Based Digital Signature Standard.* August 2024.
2. NIST. *FIPS 205: Stateless Hash-Based Digital Signature Standard.* August 2024.
3. NIST. *FIPS 202: SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions.* August 2015.
4. A. Shamir. How to share a secret. *Communications of the ACM* 22(11), 1979.
5. A. Herzberg, S. Jarecki, H. Krawczyk, M. Yung. Proactive Secret Sharing Or: How to Cope With Perpetual Leakage.
   CRYPTO 1995.
6. R. Ostrovsky, M. Yung. How to Withstand Mobile Virus Attacks. PODC 1991.
7. A. Herzberg, M. Jakobsson, S. Jarecki, H. Krawczyk, M. Yung. Proactive Public Key and Signature Systems. ACM CCS
   1997.
8. M. Bellare, S. Miner. A Forward-Secure Digital Signature Scheme. CRYPTO 1999.
9. Y. Dodis, J. Katz, S. Xu, M. Yung. Key-Insulated Public Key Cryptosystems. EUROCRYPT 2002.
10. K. Cohn-Gordon, C. Cremers, L. Garratt. On Post-Compromise Security. IEEE CSF 2016.
11. J. Buchmann, E. Dahmen, A. Hülsing. XMSS: A Practical Forward Secure Signature Scheme Based on Minimal Security
    Assumptions. PQCrypto 2011.
12. P. Feldman. A Practical Scheme for Non-interactive Verifiable Secret Sharing. FOCS 1987.
13. T. P. Pedersen. Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing. CRYPTO 1991.
14. P. W. Shor. Algorithms for Quantum Computation: Discrete Logarithms and Factoring. FOCS 1994.
15. L. K. Grover. A Fast Quantum Mechanical Algorithm for Database Search. STOC 1996.
16. E. Kiltz, V. Lyubashevsky, C. Schaffner. A Concrete Treatment of Fiat-Shamir Signatures in the Quantum
    Random-Oracle Model. EUROCRYPT 2018.
17. L. Ducas, E. Kiltz, T. Lepoint, V. Lyubashevsky, P. Schwabe, G. Seiler, D. Stehlé. CRYSTALS-Dilithium: A
    Lattice-Based Digital Signature Scheme. IACR TCHES 2018(1).
18. D. J. Bernstein, A. Hülsing, S. Kölbl, R. Niederhagen, J. Rijneveld, P. Schwabe. The SPHINCS+ Signature
    Framework. ACM CCS 2019.
19. N. Bindel, U. Herath, M. McKague, D. Stebila. Transitioning to a Quantum-Resistant Public Key Infrastructure.
    PQCrypto 2017 (ePrint 2017/460).
20. R. del Pino, S. Katsumata, M. Maller, F. Mouhartem, T. Prest, M.-J. Saarinen. Threshold Raccoon: Practical
    Threshold Signatures from Standard Lattice Assumptions. EUROCRYPT 2024 (ePrint 2024/184).
21. C. Boschini, D. Kaviani, R. W. F. Lai, G. Malavolta, A. Takahashi, M. Tibouchi. Ringtail: Practical Two-Round
    Threshold Signatures from Learning with Errors. IEEE S&P 2025 (ePrint 2024/1113).
22. S. Celi, R. del Pino, T. Espitau, G. Niot, T. Prest. Efficient Threshold ML-DSA. USENIX Security 2026 (ePrint
    2026/013; supersedes G. Borin et al., "Threshold Signatures Reloaded: ML-DSA and Enhanced Raccoon with
    Identifiable Aborts", ePrint 2025/1166, withdrawn).
23. NIST. *NIST IR 8214C: NIST First Call for Multi-Party Threshold Schemes.* Final, January 2026.
24. C. Gentry, S. Halevi, V. Lyubashevsky. Practical Non-interactive Publicly Verifiable Secret Sharing with Thousands
    of Parties. EUROCRYPT 2022 (ePrint 2021/1397).
25. S. Atapoor, K. Baghery, D. Cozzo, R. Pedersen. VSS from Distributed ZK Proofs and Applications. ASIACRYPT 2023
    (ePrint 2023/992).
26. S. K. D. Maram, F. Zhang, L. Wang, A. Low, Y. Zhang, A. Juels, D. Song. CHURP: Dynamic-Committee Proactive Secret
    Sharing. ACM CCS 2019.
27. C. Cachin, K. Kursawe, A. Lysyanskaya, R. Strobl. Asynchronous Verifiable Secret Sharing and Proactive
    Cryptosystems. ACM CCS 2002.
28. J. A. Halderman, S. D. Schoen, N. Heninger, W. Clarkson, W. Paul, J. A. Calandrino, A. J. Feldman, J. Appelbaum,
    E. W. Felten. Lest We Remember: Cold Boot Attacks on Encryption Keys. USENIX Security 2008.
29. Z. Yang, B. Johannesmeyer, A. T. Olesen, S. Lerner, K. Levchenko. Dead Store Elimination (Still) Considered
    Harmful. USENIX Security 2017.
30. L. Groot Bruinderink, P. Pessl. Differential Fault Attacks on Deterministic Lattice Signatures. IACR TCHES 2018(3)
    (ePrint 2018/355).
31. P. Ravi, M. P. Jhanwar, J. Howe, A. Chattopadhyay, S. Bhasin. Exploiting Determinism in Lattice-based Signatures:
    Practical Fault Attacks on pqm4 Implementations of NIST Candidates. ACM AsiaCCS 2019 (ePrint 2019/769).
32. L. Kao. FIPS 204-Compatible Threshold ML-DSA via Shamir Nonce DKG. arXiv:2601.20917, 2026 (unreviewed preprint).
33. L. Kao, R. Chang. TALUS: FIPS-204-Exact Threshold ML-DSA via Boundary Clearance. arXiv:2603.22109, 2026
    (unreviewed preprint).
34. T. Perrin, M. Marlinspike. The Double Ratchet Algorithm. Signal specification, 2016.
35. SatoshiLabs. SLIP-0039: Shamir's Secret-Sharing for Mnemonic Codes.
36. RustCrypto. `ml-dsa` 0.1.2 and `slh-dsa` 0.2.0 crates (README: "The implementation contained in this crate has
    never been independently audited!").

Bibliographic details of [19]-[27], [29]-[33] were checked against the IACR ePrint archive, arXiv, publisher or
conference pages on 2026-12-06. For [30] and [31] the abstracts state partial key recovery through nonce reuse and
signing of arbitrary messages with the recovered part; that the part recoverable from leftover `y` is `s1` follows from
the signing equation `z = y + c·s1` and is our reading, not a quotation.
