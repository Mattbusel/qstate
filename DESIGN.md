# qstate design contract

This file is the build contract for every module. Agents implement against it; if something here is wrong,
fix it here as well as in code and say why.

## Ground rules

1. **No invented primitives.** Signatures come only from RustCrypto `ml-dsa` 0.1.2 (FIPS 204, ML-DSA-87 by
   default; 44 and 65 selectable) and `slh-dsa` 0.2.0 (FIPS 205, SLH-DSA-SHAKE-256f by default; every SHAKE and
   SHA2 parameter set selectable through `suite::SignatureSuite`, see "Signature suite notes"). Hashing/KDF/XOF: SHA3-256 from `sha3` 0.12,
   SHAKE256 from the RustCrypto `shake` 0.1 crate (sha3 0.12 dropped SHAKE; `shake` was already in the tree via
   ml-dsa/slh-dsa). Randomness: OS CSPRNG via `rand` 0.10 / `getrandom`. Secret sharing: Shamir over GF(2^8)
   (byte-wise, as in SLIP-39). Proactive refresh: Herzberg-Jarecki-Krawczyk-Yung 1995 zero-sharing update.
2. **No threshold ML-DSA / SLH-DSA.** No audited, standardized threshold protocol exists for either. We do NOT
   build a homebrew one. Distributed authorization is done at the *policy* layer (t-of-n independent hybrid
   keys, nothing ever reconstructed). This is documented as research gap G1.
3. **No fabricated numbers.** Every number in docs comes from a run recorded in `bench-results/`: raw console
   logs (`*.txt`) plus, for criterion medians, a snapshot of criterion's JSON (`bench-results/criterion-<date>/`,
   made with `medians.py --snapshot`) and the table generated from it (`medians_<date>.txt`). Criterion's own
   target directory is not a record: the next `cargo bench` overwrites it.
4. Secrets: every secret-holding type derives/impls `Zeroize` + `ZeroizeOnDrop`, has a redacted `Debug`, no
   `Clone` unless needed (and then documented), compares with `subtle::ConstantTimeEq`. No secret-dependent
   branches or table lookups in our own code (GF(2^8) mul is shift-and-xor with masks, inversion by
   exponentiation a^254).
5. Domain separation: every hash input starts with a fixed ASCII tag `b"qstate/v1/<purpose>"` plus
   length-prefixed fields. Implemented once in `hash.rs`: `tag ‖ 0x00 ‖ (u64-LE len ‖ field)*`.

## Module map (src/)

| module | contents |
|---|---|
| `error.rs` | `Error` enum (thiserror), `Result<T>` |
| `suite.rs` | `SignatureSuite` (`Hybrid { ml_dsa, slh_dsa }` / `MlDsaOnly` / `SlhDsaOnly`), `MlDsaLevel` 44/65/87, `SlhDsaParams` SHAKE/SHA2 x 128/192/256 x s/f; stable string ids, one-byte wire codes, NIST categories, FIPS lengths. Added Dec 6 for the evaluation build (EVAL_DESIGN.md) |
| `hash.rs` | `shake256_ds`, `shake256_ds_secret32` (zeroizing), `sha3_256_ds`, `to_hex`: the one domain-separation encoder every module uses |
| `gf256.rs` | constant-time GF(2^8) (AES poly 0x11B): `mul`, `inv`, slice ops `mul_scalar_add_assign(dst,src,c)`, written so LLVM auto-vectorizes (fixed-size chunks, no branches) |
| `shamir.rs` | `Share { index: u8 (1..=255), epoch: u64, data: Zeroizing<Vec<u8>> }`, `split(secret,&Params{t,n},rng)`, `reconstruct(&[Share]) -> Result<Zeroizing<Vec<u8>>>`; reconstruct REJECTS mixed epochs, duplicate indices, < t shares |
| `proactive.rs` | Proactive refresh. `ZeroPolyDealing` (node i's random poly with f(0)=0, evaluations for each j, zeroized), `refresh_share(old: Share, received: &[ZeroShare]) -> Share` (epoch+1, old zeroized). `Committee` helper that runs one full refresh round for in-process nodes (parallel with rayon). Also `hash_commitment(share, salt)` (SHAKE256 of epoch‖index‖threshold‖salt‖data, with a secret 32-byte per-share, per-epoch `CommitmentSalt` kept by the holder) published per epoch for integrity checks; the salt is what makes it hiding (see notes). NOT verifiable secret sharing: PQ VSS = gap G2 |
| `keys.rs` | `HybridSecretKey` (ML-DSA-87 SigningKey + SLH-DSA SigningKey, derived from one 32-byte `MasterSeed` via SHAKE256 with tags `mldsa-xi`, `slh-sk-seed`, `slh-sk-prf`, `slh-pk-seed`), `HybridPublicKey` (both encoded vks, `fingerprint()` = SHA3-256 of tag‖both), `SlhParams` enum {Shake256f (default), Shake256s} via generics or enum dispatch. Since Dec 6 every `SignatureSuite` (see "Signature suite notes"); `SlhParams` kept as the legacy name of the two ML-DSA-87 + SHAKE-256 suites |
| `hybrid.rs` | `HybridSignature { ml_dsa: Vec<u8>, slh_dsa: Vec<u8> }`; `sign(sk, msg, ctx)` uses FIPS 204/205 *context strings* (ctx ≤ 255 bytes) and hedged/randomized signing; `verify(pk, msg, ctx, sig)` = AND of both, both always evaluated (no early return). Encode/decode with length checks |
| `ratchet.rs` | Per-node evolving key state. `NodeKeyState { epoch, seed: MasterSeed, sk: HybridSecretKey }`. `evolve(fresh_entropy) -> (new_state, RotationStatement)`: seed_{e+1} = SHAKE256(tag‖seed_e‖fresh‖epoch). Old seed/key zeroized. One-way ratchet gives forward security; fresh entropy gives post-compromise healing (assuming the attacker is gone at refresh time) |
| `policy.rs` | `KeySet { epoch, threshold t, members: Vec<HybridPublicKey> }`, `Authorization { signer_index, sig }`, `verify_threshold(keyset, msg, ctx, &[Authorization])`: t distinct members, each hybrid-valid. Rotation: `KeySetTransition { from_epoch, new_keyset }` is valid only if signed by ≥ t members of the CURRENT keyset (single compromised node cannot rotate alone) |
| `parallel.rs` | rayon batch APIs: `batch_verify(&[(pk,msg,ctx,sig)]) -> Vec<bool>`, `batch_sign`, parallel threshold verification; thread-count control for scaling benches |
| `chain/` | blockchain authorization layer, independent of any real consensus: `Transaction { chain_id, account, nonce, epoch, expiry_height, payload }`, canonical length-prefixed encoding, `sighash` = SHAKE256 domain-separated; `Ledger` state machine: accounts bound to a `KeySet`, monotonic nonces (replay), chain_id (cross-chain replay), epoch match (stale-epoch replay), expiry; applies `KeySetTransition` txs |
| `sim.rs` | Mobile-adversary simulator: n nodes, t, E epochs, adversary corrupts up to k nodes per epoch (strategies: random, fixed, sliding window, adaptive-greedy), records captured shares/seeds per epoch, then tries every reconstruction it can (same-epoch subsets and cross-epoch mixes). Reports: secret recovered?, epochs where signing was possible, "usable compromise window" = epochs in which adversary holds ≥ t valid current-epoch signing capabilities |
| `demo` (examples/) | `distributed_demo.rs`: n node threads + coordinator over std mpsc channels with serialized messages: keygen, refresh rounds on a timer, threshold-authorized tx signing, key-set rotation, node crash + recovery from shares. `blockchain_auth.rs`: ledger example incl. replay attempts rejected |

## Two layers, stated plainly

- **Layer A: signing (no reconstruction ever).** Each node owns its own hybrid key, evolving per epoch
  (`ratchet`). A tx is authorized by t-of-n hybrid signatures (`policy`). Key-set rotation per epoch needs t
  current signatures. Mobile adversary holding < t nodes in any epoch cannot authorize anything.
- **Layer B: custody/recovery (proactive Shamir).** Each node's master seed is ALSO Shamir-shared across the
  committee and proactively refreshed, so a crashed node's key can be recovered and so an adversary must get
  ≥ t shares *within one epoch* to steal a seed. Recovery reconstructs a seed transiently on the recovering
  node only, then zeroizes. This layer does reconstruct, and says so.

## Research gaps (to be written up, not faked)

- G1 threshold ML-DSA/SLH-DSA signing with a single standard-size signature.
- G2 post-quantum verifiable secret sharing / verifiable refresh (Feldman/Pedersen rely on discrete log).
- G3 secure erasure on general-purpose hardware (zeroize is best effort: swap, copies made by dependencies,
  CPU caches, compiler moves). One concrete dependency copy: `ml-dsa` 0.1.2 never zeroizes its per-signature
  intermediates (`rnd` in `raw_sign_randomized`; `rho''` and the mask vector `y` in `try_raw_sign_mu`). A leftover
  `y` plus the published `z = y + c·s1` of the same signature gives `s1`, which is reported sufficient to forge
  (Bruinderink and Pessl, TCHES 2018; Ravi et al., AsiaCCS 2019: both recover part of a Dilithium key through nonce
  reuse and sign arbitrary messages with it using a modified signing algorithm. Citation corrected Dec 6: it read
  "Ravi et al., COSADE 2019", whose abstract covers nonce-reuse key recovery but not forgery from a partial key; see
  docs/PAPER.md references). So erasing or ratcheting past a key does not protect its ML-DSA half
  against a later memory read that finds such residue: threat model rule, any memory snapshot taken during or
  after a signing operation (before that stack is overwritten) compromises that key epoch's ML-DSA key. It does
  not reveal the master seed or later keys, and a hybrid forgery still needs the SLH-DSA half (`slh-dsa` 0.2.0
  residue not examined). The simulator's capability model is unaffected: a corrupted node already yields its
  full current key, and retired keys are useless against the ledger's epoch binding. Not mitigated in code
  (stack scrubbing from safe Rust is unverifiable here); the fix belongs upstream.
- G4 side-channel guarantees of the underlying pure-Rust PQ crates (not formally audited by us; see G3 for the
  one residue issue found by reading the `ml-dsa` source).
- G5 time-synchronization and liveness assumptions for refresh epochs in an asynchronous network.

## Build rules on this machine

At most 2 cargo builds at once, `CARGO_BUILD_JOBS=4`. Run `cargo test --release` for anything touching
SLH-DSA signing (debug builds are very slow). Never open browsers. Commit locally only; never push.

## Core-module implementation notes (deviations from the table above, and why)

- `Share` also carries `threshold: u8`. Without it `reconstruct(&[Share])` cannot reject `< t` shares. Fields are
  private (`Share::new(index, threshold, epoch, data)`, `expose_data()`); `Clone` is implemented because transport
  and the simulator's adversary need copies (each copy zeroizes itself). `reconstruct` uses the first `t` shares and
  checks any extra shares against the interpolated polynomial in constant time (`InconsistentShares`).
  `reconstruct_unchecked` ignores epoch/threshold tags: it is the adversary's view, for `sim` and tests only.
  Both accept `&[Share]` or `&[&Share]` (`Borrow<Share>`).
- `proactive`: `validate_refresh` + `refresh_share_in_place` (keeps the share on error, overwrites it in place on
  success) next to the by-value `refresh_share` (fails closed: drops/zeroizes on error). `Committee::{deal,
  from_shares, refresh_round (OS RNG), refresh_round_with(|dealer, epoch| rng), reconstruct(&[idx]), commitments,
  verify_integrity}`; a round is atomic (all dealings + validation before any share changes).
  `ZeroPolyDealing::has_zero_constant` is an in-process check only (needs all evaluations: gap G2).
  Commitments are salted (review finding): an unsalted SHAKE256 of a share let `t - 1` captured shares plus one
  published commitment test secret guesses offline (a 2-byte secret fell to a 65,536-guess search, reproduced as
  a regression test). Each holder now keeps a secret 32-byte `CommitmentSalt` per share per epoch (drawn from its
  own RNG after its dealing, so seeded runs keep their dealings), and commitments are SHAKE256 over
  `epoch ‖ index ‖ t ‖ salt ‖ data`. Privacy of a committed sharing is therefore computational, not
  information-theoretic (stated in `shamir` and `proactive` docs).
- `keys`: every derivation also absorbs the algorithm name (`ML-DSA-87`, `SLH-DSA-SHAKE-256f/s`) so the two SLH
  parameter sets never share seeds. `MasterSeed` is boxed (moves do not copy the bytes). `HybridSecretKey` holds
  `Option<Box<..>>`: `zeroize()` erases it and later signing returns `KeyErased`. `HybridPublicKey` encoding:
  `version(1) ‖ slh id ‖ ML-DSA vk (2592) ‖ SLH vk (64)` = 2658 bytes, strict decode; fingerprint =
  SHA3-256(`hybrid-pk-fingerprint`, encoding). The ML-DSA half is decoded lazily (`OnceLock`, on first
  verification or `expand()`): ml-dsa's `decode` expands and caches the public matrix (about 76.5 KB), which made
  decoding untrusted input cost about 29x its size before any signature was checked (review finding on
  `Transaction::from_bytes`). Deferring it changes no verdict because ML-DSA-87 `pkDecode` accepts every
  2592-byte string and `pkEncode` inverts it (tested); keys derived from a secret key start expanded.
- Hybrid security claim (review finding): the halves are NOT independent. Both derive from one master seed via
  SHAKE256 and SLH-DSA's `PK.seed` (a SHAKE256 output of that seed) is public. Claim: unforgeable if SLH-DSA is
  secure, or if ML-DSA-87 is secure and SHAKE256 is a one-way PRF for the shared-seed derivation. SHAKE256 is a
  common dependency. Trade-off recorded, not taken: independent halves need two independently sampled seeds,
  which doubles what `ratchet` evolves and what custody shares (two sharings per node or a 64-byte secret).
- `hybrid`: `HybridSignature` also carries `params: SlhParams`. Encoding `version ‖ slh id ‖ ML-DSA sig (4627) ‖
  SLH sig (49856 | 29792)`, strict. Both algorithms sign the bound message `qstate/v1/hybrid-sig ‖ 0x00 ‖ version ‖
  slh id ‖ len ‖ msg` (with the caller's FIPS context string), so a stripped half is not a valid plain signature
  on `msg`. `verify_report` gives per-half results; `verify` = AND, both halves always evaluated.
  ML-DSA hedged signing with a context string goes through `SigningKey::expanded_key().sign_randomized(..)`
  (the only such route in ml-dsa 0.1.2; `expanded_key` is `#[doc(hidden)]` but public).
- `ratchet`: `prepare_evolve(&self, fresh) -> PendingEvolution` + `commit(self, pending)` in addition to
  `evolve(self, fresh)`, because the policy layer needs the OLD keys to sign the key-set transition before they are
  erased. `RotationStatement { params, from_epoch, to_epoch, old_fingerprint, new_fingerprint }`, 82-byte encoding,
  `signing_message()` = `qstate/v1/rotation-statement ‖ 0x00 ‖ encoding`. Ratchet input epoch is the OLD epoch `e`.
- Constant time: `gf256` is branch-free and table-free at source level; the slice kernels compile to SSE2
  (`pcmpgtb/paddb/pand/pxor`) on baseline x86-64 (checked in emitted asm, Dec 5). Machine-code constant-time is
  not formally verified (same class of caveat as G4). Dec 6 re-check (`bench-results/gf256_asm_2026-12-06.txt`): in
  `horner_step`, `mul_scalar_assign` and `mul_scalar_add_assign` LLVM turned the per-bit masks of the SCALAR operand
  into conditional branches (`testb $2^i, reg; je`); the vector operand (the secret bytes) stays branch-free. Every
  call site passes a public scalar (share index or Lagrange coefficient of public indices), so nothing secret is
  branched on today, but these kernels and `gf256::mul` must never get a secret scalar.

## Policy / parallel / chain implementation notes

- `hash.rs` gained `ds_message(purpose, fields) -> Vec<u8>`: the same `tag ‖ 0x00 ‖ (u64-LE len ‖ field)*`
  encoding as bytes, for messages handed to a signature algorithm (which hashes them itself).
- `error.rs` gained `ThreadPool(String)` (rayon pool construction in `parallel::with_threads`).
- `policy::KeySet { epoch, threshold, members }` also caches `fingerprint` = SHA3-256(`keyset-fingerprint`,
  encoding), encoding `version ‖ epoch LE64 ‖ t ‖ n ‖ n × 2658-byte pk`, strict decode. Members may not share an
  ML-DSA vk OR an SLH vk (the same master seed under 256f and 256s yields the same ML-DSA key, so fingerprint
  uniqueness alone would let one seed count twice). `t = 1` is allowed (single-key accounts) but documented.
- Authorization message (what member `i` hybrid-signs, caller's FIPS ctx): `ds_message("policy-authorization",
  [keyset fingerprint, LE64 epoch, t, i, msg])`. Binding the fingerprint + epoch means an authorization made
  under key set epoch `e` is rejected under `e + 1` even for a member whose key did not change (tested).
- `verify_threshold` is STRICT: rejects more than `n` authorizations, out-of-range or duplicate signer indices
  (`Policy`), fewer than `t` supplied (`ThresholdNotMet`, checked before any signature work), and ANY supplied
  authorization that fails (`Policy`). Strictness keeps verdicts canonical; coordinators filter first with
  `KeySet::verify_authorization`. Returns `ThresholdApproval { keyset_epoch, keyset_fingerprint, signers }`.
  `parallel::verify_threshold` has identical semantics (shared `precheck`/`tally`), signatures checked with rayon.
  Consequence (review finding): the authorization list is not covered by any signature, so anyone can turn a valid
  signed transaction into a rejected one with the same `txid` (append one junk authorization). Kept strict; the
  chain layer adds `SignedTransaction::wtxid` and relays must deduplicate by it (see `chain` below).
- `KeySetTransition { from_epoch, from_fingerprint, new_keyset }` (encoding `version ‖ LE64 ‖ fp ‖ keyset`, strict,
  enforces `to = from + 1`). `KeySet::check_transition` (structure), `authorize_transition`, `apply_transition`
  (≥ t current-member authorizations over `ds_message("keyset-transition", [encoding])` under ctx
  `qstate/v1/keyset-transition`). `from_rotations(current, &[RotationStatement], new_keys)` ties ratchet output to
  a transition (each statement must retire member i's current key and introduce new_keys[i]). No proof of
  possession of the new keys: a bad transition can lock an account, but only ≥ t current members can make one.
- `parallel`: `batch_verify`, `batch_verify_all` (no early exit), `batch_sign`, `batch_sign_seeded` (per-index
  `StdRng`, reproducible output for benches), `batch_sign_many`, `sign_threshold`, `verify_threshold`,
  `batch_verify_threshold`, `with_threads(n, f)` (dedicated rayon pool for scaling runs), `current_threads`.
- `chain`: `Transaction { chain_id: u64, account: AccountId, nonce, epoch, expiry_height, payload }`, payload
  `Transfer | RotateKeySet(KeySetTransition) | Data(≤ 64 KiB)`. Encoding: fixed-width LE ints, u32-LE length
  prefixes with per-field maxima, known tags only, no trailing bytes (proptested: decode never panics, flipped
  bytes never decode to the same tx). `sighash` = 64-byte SHAKE256(`chain-sighash`, [LE64 chain_id, encoding]);
  64 bytes for 256-bit collision resistance (category 5). `txid` = SHA3-256(`chain-txid`, encoding), excludes sigs:
  shared by every signed variant, valid or not, so it is for nonce/replay bookkeeping only. `wtxid` =
  SHA3-256(`chain-wtxid`, signed encoding) commits to the authorizations too; relays, mempools and block builders
  deduplicate by `wtxid` (or validate before marking a `txid` seen). A rejected junk variant changes no state, so
  the honest variant still applies (regression test `junk_authorization_keeps_txid_but_not_wtxid`).
  Authorizations = policy authorizations over the sighash under ctx `qstate/v1/chain-tx`.
- `AccountId` = SHA3-256(`chain-account-id`, genesis key set fingerprint); fixed across rotations.
- Ledger rules, checked cheapest first: chain_id, account exists, `height <= expiry_height` (inclusive), tx epoch
  == account key set epoch, nonce == account's next nonce (STRICTLY sequential: gaps and reorders are rejected,
  the reordered tx becomes valid once the gap is filled), payload rules, then t-of-n authorization. Rejections are
  the structured `chain::Rejection` enum (`From<Rejection> for Error` gives `Error::Ledger(String)`); a rejected tx
  changes nothing.
- Rotation on chain is a normal transaction: its t-of-n authorizations are over the sighash, which commits to the
  whole `KeySetTransition` AND to chain_id/nonce/epoch. We deliberately do NOT accept a bare policy-level
  transition signature on chain: `KeySetTransition::signing_message` has no chain_id, so it would be replayable
  across chains that share a key set.
- `Ledger::apply_block`: phase 1 pre-verifies, in parallel, every tx whose account exists, chain/expiry pass,
  `epoch == current` and `nonce >= next` (others can never become valid in this block); phase 2 applies
  sequentially and reuses a verdict only if the account's key set fingerprint is unchanged (otherwise re-verifies,
  e.g. after an in-block rotation). Tested equal to one-by-one application (same results, same `state_root`).


## Sim implementation notes (src/sim.rs, examples/adversary_sim.rs)

- API: `SimConfig { n, t, k, epochs, refresh_period (0 = static), ratchet: Off | Deterministic | FreshEntropy,
  strategy: Random | Fixed(Vec<u8>) (empty = 1..=k, otherwise exactly k nodes) | SlidingWindow { stride } (0 = k)
  | AdaptiveGreedy,
  key_model: SeedOnly | FullHybrid { params, prove_with_signatures }, retained_stale_epochs, max_reconstructions,
  rng_seed: Option<u64> }` with `with_*` builders and `static_baseline()`. `run(&cfg) -> SimReport`,
  `run_with_baseline(&cfg) -> Comparison { evolving, baseline }` (same randomness root, so a Random adversary hits
  the same nodes in both), `sweep(&SweepSpec) -> Vec<SweepRow>` (per-cell `Aggregate` of evolving and baseline
  runs; run r of every cell uses seed base + r), `format_table(&rows)`. Error variant `Error::Simulation(String)`.
- Real objects: one 32-byte custody `MasterSeed` dealt with `Committee::deal` and refreshed with
  `Committee::refresh_round_with` every `refresh_period` epochs; node key states evolve at the same boundaries.
  `KeyModel::SeedOnly` evolves seeds with `ratchet::ratchet_seed` (a `pub(crate)` fn extracted from
  `NodeKeyState::next_seed`, so both always compute the same thing); `FullHybrid` uses real `NodeKeyState`s and
  checks capability by public-key fingerprint, optionally signing a probe with t stolen keys and verifying under the
  victims' real public keys. A test shows both key models give identical results.
- Policy layer modeled abstractly (no dependency on `policy.rs`): "can sign in epoch e" iff the adversary holds the
  current key of >= t nodes. A captured key counts if it was captured in the current key epoch or the adversary
  can ratchet it forward with empty entropy (works for Deterministic, fails for FreshEntropy; checked against the
  node's real state, not assumed).
- Timeline per epoch: corrupt + copy (current share, stale shares if `retained_stale_epochs > 0`, seed) -> evaluate
  signing capability -> refresh/evolve with the adversary absent. A node occupied across a refresh = corrupted in
  both epochs (HJKY convention; the refresh inbox reveals nothing beyond the two shares).
- Post-run attack: every same-epoch t-subset via checked `reconstruct`; cross-epoch mixes (t distinct indices, >= 2
  share epochs) via `reconstruct_unchecked`, exhaustive when the exact count (elementary symmetric polynomial of
  per-index capture counts minus same-epoch subsets) fits `max_reconstructions` (and the enumeration, which also
  walks past same-epoch subsets, visits at most 256x the cap: a guard against pathological capture patterns),
  otherwise a random sample of `min(cap, count)` DISTINCT mixes (flagged `cross_epoch_exhaustive = false`; the
  sample gives up after 64 draws per wanted mix and then sets `cross_epoch_sample_aborted`). Review fix: the old
  rule also required `all distinct-index subsets <= 4 x cap`, counted repeated draws, and stopped the whole sample
  after 64 consecutive rejections. Re-running the recorded sweep changed no count (every sampled run there reached
  its cap with distinct mixes); `format_table` gained an `exh` column. At least one subset per eligible same-epoch group is always
  tried, so the recovery verdict never depends on the cap. Recovery is dated by the capture epoch of the last
  share needed.
- Model limits (documented in the module): passive adversary by default (active dealing = G2, see the Dec 6
  extensions below), perfect erasure unless `retained_stale_epochs` (G3), no network timing (G5), signing capability
  in any key epoch also suffices to sign a key-set transition (so a non-empty window is a lower bound on damage),
  custody secret is static once recovered.
- Dec 6 extensions for the evaluation build (all default to the original model, so every earlier seeded result is
  unchanged; new `SimConfig`/`SimReport` fields carry `serde(default)`): `Strategy::Targeted(list)` (adaptive-greedy
  restricted to a priority list, empty = `1..=t`; `Strategy::reach` = most distinct nodes a strategy can ever touch);
  `compromise_every` (adversary acts in epochs `e % c == 0`); `rotation_every_refreshes` (keys evolve at every R-th
  COMPLETED refresh, 1 = old behaviour, 0 = never: makes Finding 1 measurable, a refresh every epoch with rotation
  every 10 refreshes gives a signing window in the last epochs of every key epoch); `Capabilities { read_shares,
  read_seed, memory_snapshot, malicious_dealer: Option<DealerAttack>, crash }` with `from_names`/`names`
  (`PASSIVE` = the old adversary; stale shares now reach the adversary only with `memory_snapshot`). Crash: corrupted
  nodes are down until the end of the epoch; fewer than t live nodes = an epoch without liveness, and a scheduled
  refresh (with any rotation due) is skipped (`refreshes_skipped`); with t > (n+1)/2 a crash-and-read adversary with
  k = n - t + 1 < t then collects t shares of the stalled share epoch (tested). Malicious dealer: a node corrupted in
  epoch e deals the refresh closing e (stronger than the passive timeline); `ShiftSecret` adds a nonzero constant to
  every evaluation (all shares stay consistent, secret moved: undetectable from the shares), `Inconsistent` adds an
  error to one recipient (detected by a consistency check over more than t shares, never with exactly t, no
  attribution). Honest dealers in that round draw exactly the streams `Committee::refresh_round_with` would give them.
  The adversary remembers what it injected and corrects captured shares, so confidentiality results stay comparable;
  `SimReport::dealer` classifies every later share epoch by simulator ground truth (all-n `shamir::reconstruct`).
  `IntervalSweepSpec` / `interval_sweep`: refresh intervals in ms against an adversary of fixed speed, tick = gcd of
  the compromise period and the intervals, windows and recovery times converted to ms, per-run `IntervalRun` rows.
- Determinism: `rng_seed: Some(s)` -> every random choice from a ChaCha20 stream keyed by
  SHAKE256(`sim-rng-stream`, root, label, ids), root = SHAKE256(`sim-root-seed`, s). `ChaCha20Rng` is rand's
  portable generator (rand feature `chacha`, enabled in Cargo.toml; chacha20 was already in the tree via
  `std_rng`). `None` -> root from the OS CSPRNG. Sim RNG state is not zeroized (research tooling only).

## Validation suite notes (tests/properties.rs, fuzz/, benches/, examples/distributed_demo.rs, examples/memory_profile.rs)

- `tests/properties.rs` (proptest, public API only, run with `--release`): Shamir round trip for random
  `1 <= t <= n <= 20` and lengths 1..96 (plus `t - 1` refused, one corrupted share among `t + 1` detected); refresh
  invariance over 0..12 rounds (and every share moves when `t >= 2`); cross-epoch mixes of `t` distinct shares
  (raw API: checked reconstruct refuses, unchecked interpolation and relabelled tags give a wrong value, an extra
  relabelled share gives `InconsistentShares`, same-epoch positive control succeeds); hybrid 256f (8 cases) and
  256s (2 cases) round trip plus single-bit tamper of message, context, each half and the encoding; chain
  `decode(encode(x)) == x`; and every public decoder fed arbitrary and mutated bytes (no panic, accepted input
  re-encodes to itself), plus valid headers with arbitrary bodies of exactly the expected length for the long
  encodings (hybrid signature, authorization, public key, key set), which purely arbitrary inputs under 4 KiB never
  get past the length checks of. Secret lengths in the cross-epoch property are >= 16 bytes so "wrong value" fails only with
  probability 2^-128.
- `fuzz/`: cargo-fuzz layout (standalone workspace, never part of the main build) with targets
  `hybrid_signature_decode`, `public_key_decode`, `transaction_decode`, `share_decode`. cargo-fuzz is not installed
  on the dev machine; the targets were built by hand with nightly and cargo-fuzz's flags (exact command in the
  `fuzz/Cargo.toml` header; two Windows/MSVC requirements found: `-Zsanitizer=address` supplies the
  `__start___sancov_cntrs` section symbols and `-Clink-arg=/include:main` pulls in libFuzzer's `main`; the ASan
  runtime DLL comes from the VS Build Tools `bin/Hostx64/x64` directory). One-minute runs per target found no
  crashes (bench-results/fuzz_2026-12-05.txt, SUMMARY.md section 7); that is a smoke test, not a campaign.
- `benches/`: `primitives`, `evolving`, `sharing`, `scaling` (criterion, `harness = false`). Results, machine and
  reproduction commands: bench-results/SUMMARY.md; raw logs bench-results/<bench>.txt (and `*_rerun_*.txt` for the
  post-review re-runs); medians from criterion's estimates.json by bench-results/medians.py, which also snapshots
  that JSON into bench-results/criterion-2026-12-05/ so the tables (`medians_2026-12-05.txt`) stay reproducible.
- `examples/memory_profile.rs` has the only `unsafe` in the tree: a counting `GlobalAlloc` that forwards to `System`.
  The library keeps `#![forbid(unsafe_code)]`.
- `examples/distributed_demo.rs` protocol (in-process mpsc channels stand in for authenticated encrypted links,
  which are not implemented): node ids `1..=n` are the Shamir x-coordinates and signer index is `id - 1`. Every node
  holds one custody share of every node's seed (`n` sharings, `t`-of-`n`), all at one lockstep custody epoch. A
  refresh round: each node deals one `ZeroPolyDealing` per sharing, sends one message per recipient, and applies
  only after checking that every sharing has exactly one contribution from every announced dealer and none from
  anyone else (review fix: `validate_refresh` alone accepts any `>= t` distinct dealers, so a missing or stray
  contribution gave a node a different dealer set than its peers and silently corrupted the sharing) and validating
  every sharing's contribution set (all or nothing). Recovery reconstructs the lost seed on the replacement node
  only, from the listed helpers' current-epoch shares (each must carry its sender's index; extras
  consistency-checked), and is accepted only if the derived key equals the on-chain key set entry.
- Demo trust model (review fix, high): nodes accept control messages (announce, deal, refresh, sign, rotate, begin
  recovery, recovery help, and the crash/compromise hooks) only from the coordinator, and release a custody share
  for recovery only to the share's owner (`RecoverHelp { to } == owner`). Before, any single node could ask the
  others to send it another node's current custody shares (t shares of one epoch, so every seed in one custody
  epoch) and could request signatures. Remaining trust, documented in the demo header: whoever binds an owner's
  address to a machine (the coordinator, which starts the replacement) can receive that owner's seed, so recovery
  authorization is a single point of trust for Layer B. A t-of-n approval of each recovery over authenticated
  channels, or HJKY share recovery with blinding polynomials, would remove it; neither is implemented. Demo step 7
  injects the insider requests and shows the refusals; `cargo test --release --example distributed_demo` runs unit
  tests of the checks.
- Re-deal instead of share recovery: after a key rotation (new seeds) and after a node replacement, every owner
  re-splits its current seed at custody epoch + 1 and the holders replace (zeroize) the old shares. The textbook
  HJKY share-recovery protocol needs dealings that vanish at `x = i` instead of `x = 0`; `proactive` does not
  implement those, so the demo uses `shamir::split_at_epoch` by the (honest) owner. Same G2 caveat as refresh.
- Finding 1 (demo steps 6 and 11): custody refresh does NOT shorten the signing window. Signing keys change only
  at key-set rotations; an adversary reading one node per custody epoch collects `t` keys of one key epoch and
  `Ledger::validate` accepts a theft signed with them until the next rotation. Layer A's usable window is the
  rotation period. Rotation costs an on-chain transaction (176,888 bytes for 3-of-5 with 256f, one parallel signing
  round) plus `n` keygens, while a custody refresh round costs microseconds, so the cadences differ by orders of
  magnitude in cost. The simulator's configuration (keys evolve at every refresh boundary) is the one its tables
  describe; matching it in a deployment means one rotation transaction per refresh period (gap G1 again).
- Finding 2: between a node's `commit` (old seed erased) and the end of the custody re-deal, `t` custodians can still
  reconstruct the erased seed. Forward security of an erased key therefore depends on the re-deal completing.
- Finding 3 (benches): for committees up to 16, `Committee::refresh_round` on rayon's 24-thread global pool
  (81-122 µs) is slower than on one thread (8-46 µs, re-run with salted commitments); the per-round work is
  microseconds. Not changed (core module).
- Finding 4 (memory profile): an expanded `HybridPublicKey` holds 76,514 heap bytes (2,658 for the encoding plus
  73,856 for ML-DSA-87's cached expanded matrix); a 3-of-5 `KeySet` of expanded keys holds 383,450 bytes. Since the
  lazy-decoding fix a decoded key holds only the 2,658 bytes until it is first used to verify, so a hostile
  677,918-byte rotation transaction with 255 random members decodes into 722,846 bytes instead of about 19.5 MB.
  A ledger still pays the expanded size for every member key it verifies with. (Dec 5 numbers. Re-recorded Dec 6
  after the suite generalization, bench-results/memory_profile_2026-12-06_suites.txt: encodings unchanged, the
  3-of-5 key set 383,490 bytes and the hostile transaction 724,710 bytes, because each in-memory key grew by 8
  bytes of enum tag; docs/PAPER.md and bench-results/SUMMARY.md still quote the Dec 5 run.)

## Signature suite notes (src/suite.rs; keys, hybrid, ratchet, policy, chain, parallel, sim generalized Dec 6)

- `SignatureSuite` = `Hybrid { ml_dsa: MlDsaLevel, slh_dsa: SlhDsaParams }` | `MlDsaOnly(MlDsaLevel)` |
  `SlhDsaOnly(SlhDsaParams)`: 36 hybrids + 3 + 12 = 51 suites (`list_all()`, stable order). Default
  `SignatureSuite::DEFAULT` = ML-DSA-87 + SLH-DSA-SHAKE-256f. String ids (`Display`/`FromStr`, exact lowercase):
  `mldsa87+slh-shake-256f`, `mldsa65`, `slh-sha2-128s`. Unknown ids give `Error::UnknownSuite(String)`.
- `nist_category()`: FIPS 204 (44 = 2, 65 = 3, 87 = 5) and FIPS 205 (128 = 1, 192 = 3, 256 = 5); a hybrid reports
  the LOWER of its halves (no higher category is claimed for the combination).
- Wire code (one byte, replaces the old SLH parameter id byte in every encoding): hybrid = `ml_nibble << 4 |
  slh_nibble` with ML-DSA-87 = 0, 65 = 1, 44 = 2 and SLH SHAKE-256f = 1, 256s = 2, SHAKE-128s/128f/192s/192f =
  3..6, SHA2-128s/128f/192s/192f/256s/256f = 7..12; ML-DSA-only = `0x40 | ml_nibble`; SLH-DSA-only = `0x80 |
  slh_nibble`. Codes 1 and 2 are the old ids, so every default-suite encoding (public key 2658 B, signature,
  rotation statement, key set, transaction) and the hybrid bound message are byte-for-byte unchanged; recorded
  sizes and numbers in docs/bench-results stay valid. Every other byte is rejected (tested over all 256 values).
- Keys: enum dispatch generated by two macros in `keys.rs` (one variant per `ml_dsa`/`slh_dsa` parameter type,
  variant names = type names). Derivation is unchanged for the default suite; SLH-DSA seeds for n = 16/24 are
  the first n bytes of the same 32-byte SHAKE256 output (a truncated SHAKE output is the shorter SHAKE output).
  Suites that share a parameter set derive the same half from one seed (e.g. `mldsa87` and the default share the
  ML-DSA key); signatures still never cross suites because the bound message carries the suite code (tested:
  stripping the SLH half of a hybrid signature and relabelling it `mldsa87` fails under the `mldsa87` key of the
  same seed, and vice versa).
- Signatures: `HybridSignature { suite, ml_dsa, slh_dsa }`; a half the suite does not define is an EMPTY vector.
  Verification requires the signature's suite components to equal the key's, every defined half to verify, and
  every undefined half to be empty. `VerifyReport { ml_dsa, slh_dsa }`: for an undefined half the flag means
  "correctly absent". SLH-DSA hedging randomness is exactly n bytes (`slh-dsa` panics on any other length, so
  `SlhSigningKey::sign` checks first). RNG draw order is unchanged (ML-DSA 32 B, then SLH n B), so seeded default
  runs reproduce earlier signatures (tested).
- Key sets: members normally share one suite (`KeySet::suite() -> Option<SignatureSuite>`, `None` when mixed).
  Mixed sets stay accepted because the pre-suite API accepted SHAKE-256f and 256s members together (the
  proptest pool relies on it); such a set is only as strong as its weakest member (`min_nist_category()`), and
  each authorization is verified under its own member's key and suite. Encoding unchanged; decoding reads each
  member's length from its own suite code, then rejects trailing bytes. Duplicate-key detection skips absent
  (empty) halves and still catches one seed used under two suites that share a half (e.g. `mldsa87` and the
  default); two suites with disjoint halves from one seed cannot be detected from public data.
- Legacy API kept: `keys::SlhParams { Shake256f, Shake256s }` still exists (`id()`, `name()`, `signature_len()`)
  and converts into the matching ML-DSA-87 hybrid suite; every constructor takes `impl Into<SignatureSuite>`
  (`HybridSecretKey::{from_seed, generate}`, `NodeKeyState::{new, generate}`, `HybridSignature::encoded_len`).
  Renamed: `.params()` -> `.suite()` (keys, node states), fields `HybridSignature::params`,
  `RotationStatement::params` -> `suite`, `sim::KeyModel::FullHybrid { params }` -> `{ suite }` (variant name kept).
- `serde` feature (off by default): suites/levels/params serialize as their string ids; `HybridPublicKey`,
  `HybridSignature`, `KeySet`, `KeySetTransition` as hex of their canonical encoding (deserialized with the strict
  `from_bytes`); `AccountId` and 32-byte fingerprints as hex; `Authorization`, `ThresholdApproval`,
  `RotationStatement`, `VerifyReport`, `chain::{Receipt, Effect}` and every public `sim` config/report type derive
  (sim enums kebab-case). `hash::from_hex` added. No secret type (`MasterSeed`, `HybridSecretKey`,
  `NodeKeyState`, `PendingEvolution`, `Share`, `ZeroPolyDealing`, `CommitmentSalt`, `Committee`) implements serde.
- Workspace: the root `Cargo.toml` is the `qstate` package AND the workspace root (`members = ["crates/*"]`,
  `exclude = ["fuzz"]`, shared `[workspace.dependencies]`); placeholder crates `qstate-eval` (lib + bin),
  `qstate-node` (bin), `qstate-cli` (bin `qstate`), `qstate-adapters` (lib), all `publish = false`, depending on
  `qstate` with `serde`. The root no longer has `publish = false` (EVAL_DESIGN.md: qstate is the one crate meant
  for crates.io); publishing itself is the lead's call.

## Lab network notes (crates/qstate-node, crates/qstate-cli, deploy/; Dec 6)

- Roles: `qstate-node coordinator | node | lab`. `lab` = coordinator + n node servers in one process talking real
  localhost HTTP through the same client as Docker, so serialization, latency injection and byte counts are identical.
  The crate has a lib target (`qstate_node`) so integration tests start a lab in-process.
- Protocol = `examples/distributed_demo.rs` over HTTP (internal API, port 9000, JSON). Every coordinator step is a
  request/response round: custody `deal` (nodes send shares node to node) then `finalize`; refresh `deal` (zero
  sharings node to node) then `validate` on every dealer then `commit` (all-or-nothing per round; `abort` on any
  failure); rotation `prepare` -> ledger tx signed by t CURRENT keys (`rotate-sign`) -> `commit` -> custody re-deal;
  recovery `begin` -> helpers `help` (share + salt sent straight to the owner) -> `finish`. Control messages are accepted
  only with `from = 0`; `from` is trusted as if authenticated (lab simplification, plaintext HTTP; no PQ channels).
  Every message carries a session id so stragglers from an earlier network are refused.
- The coordinator never receives a share, seed, salt or signing key. `POST /internal/v1/compromise` returns public
  metadata only (key fingerprint and epoch, custody epoch, share owners, memory inventory). In lab mode the simulated
  adversary copies node memory in-process (`NodeShared::read_memory`) and proves capabilities: checked reconstruction
  of same-epoch shares, key derivation compared with the real public key, cross-epoch mixes via
  `reconstruct_unchecked`, and a forged theft through `Ledger::validate` (never applied). In Docker mode capabilities are
  inferred from the metadata by the same rules. Signing window = first time the adversary holds t current keys (read
  directly or rebuilt from t same-custody-epoch shares of the current key epoch) until the next rotation.
- Commitments: after every deal and refresh each holder draws a fresh `CommitmentSalt` per share and publishes the
  salted commitment to the coordinator; a recovering node checks each helper's share + salt against it, so a helper
  that sends a different share is named (detection needs honest commitments: gap G2).
- Custody after a crash: a crashed node loses its shares (`has_custody = false`) and is left out of refresh dealer sets;
  the survivors keep refreshing every sharing, including the crashed node's own seed. After recovery the node re-enters
  custody at the next re-deal, which needs every node alive (`redeal_pending` otherwise). Rotation also needs every node
  alive (every member's key is replaced); a due rotation is retried after each refresh and reported once per reason
  (`rotation-deferred`). With fewer than t custody holders, refresh is skipped and a crashed node's seed is lost.
- Network simulation lives in the client (`net.rs`): per message leg a delay `mean +- jitter` (uniform, clamped at 0),
  request drops with probability `loss` retried after `retry_timeout_ms` up to `max_attempts`. Bytes = JSON request +
  response bodies at the serialization layer (headers not counted), per message kind and category; bytes per tx =
  `tx` category / transactions that ran a signing round (rotation signing is its own `rotate-sign` kind).
- Secret hex on the wire (`secret_hex.rs`) is branch-free and table-free, in zeroizing buffers sized exactly; request
  bodies are `Bytes::from_owner` over the zeroizing buffer and received bodies are wiped when uniquely owned. hyper,
  the socket buffers and the kernel still keep copies (gap G3). Malformed-message errors report positions only.
- Metrics: every series keeps raw microsecond samples (cap 10^6); p50/p95/p99 are nearest-rank over them
  (`/api/v1/metrics/samples` serves the raw data). Process CPU time and RSS via `sysinfo` 0.40; in lab mode all nodes
  share the coordinator's process, which the metrics say.
- `tests/secret_leak.rs` scans every response body, the SSE stream and every log line for every secret the test hook
  `Lab::secret_snapshot` saw (seeds, shares and encodings, salts, buffered deal / refresh / recovery material) and for
  signing-key material re-derived from the seeds with the `ml-dsa` / `slh-dsa` crates (checked against the real public
  keys): raw, hex, upper hex, base64 (standard and URL-safe, every alignment), decimal arrays.
- `docs/api/openapi.yaml` (OpenAPI 3.1) is served at `/api/v1/openapi.yaml`; `tests/openapi_routes.rs` checks it
  against the route table the router is built from (`api::route_list`), both directions. `sim/run`, `bench/run`,
  `reports`, `reports/{file}` are wired to qstate-eval since Dec 6 (see "Performance harness and evaluation wiring
  notes" below; they answered 501 before).


- Review fixes (Dec 6, second review; regression tests in `crates/qstate-node/tests/review_fixes.rs`):
  - Custody stays consistent when a deal fails. Deals use a fresh custody epoch number every time (never reused, so
    a retried deal cannot mix with a failed one). A failure before any node finalized keeps the current sharing; after
    a rotation that sharing is of erased seeds, so it is dropped (`custody/drop`) and nobody holds custody until the
    re-deal succeeds. A partial finalize keeps the new sharing on the nodes that finalized and erases it elsewhere.
    The rotation's bookkeeping (counter, history, adversary window, event) always runs once the ledger moved on.
    Refresh carries each sharing's own key epoch into `custody_to_key` (it used to write the current key epoch).
    Recovery refuses while the held sharing is not of the current key epoch. Pending re-deals and unconfirmed
    erasures are retried after every refresh attempt, whether or not the round ran.
  - A node that misses a refresh commit is told to erase its old shares and open rounds (`custody/drop`), listed in
    `stale_custody_nodes` until it confirms. Before, it kept epoch-e shares until a re-deal, which let two reads many
    epochs apart combine.
  - Nodes drop every buffered round older than a new round and refuse stragglers, so lost aborts cannot fill
    `MAX_OPEN_ROUNDS` and wedge refresh; 3 failed rounds in a row are reported as `refresh_stalled`.
  - A health and session probe (every 5 s, and after a failed refresh) marks a node that lost its memory outside the
    crash API as crashed (`node-lost`); `recover/begin` carries the node's identity so a blank process can rejoin.
  - Every internal call has a per-kind deadline and a timed-out request is never resent (a hung peer used to stall the
    coordinator for up to 600 s x attempts under the protocol lock). Cancelling in-flight rounds on reset is not
    implemented: a reset waits for the bounded deadlines.
  - Latency settings, health probes and registration heartbeats bypass the loss simulation (control plane); a node
    that does not acknowledge a latency change is listed in `latency_unsynced` and the PUT answers 502.
  - Registrations expire after 30 s without a heartbeat and setup picks the first `n` registered processes that
    answer a health probe.
  - Compromise takes the refresh lock, so metadata and the in-process copy describe the same custody epoch.
  - The node's key slot holds `Arc<NodeKeyState>`: a signature runs after the slot lock is released, so handlers
    that read key metadata never wait behind an SLH-DSA signature on a tokio worker.
  - Public API: Host allowlist (DNS rebinding), cross-origin / cross-site state-changing requests refused, CORS-simple
    content types refused (415); at most 64 SSE subscribers, replay serialized lazily (at most 500 events); raw
    samples paged; summaries sorted outside the metrics lock and process sampling off the async workers; epoch maps
    pruned to what retained captures can use; adversary windows and proof caches capped.
  - API-started evaluation runs are held to a budget (`qstate-eval --api-budget`), can be cancelled
    (`POST /api/v1/reports/{id}/cancel`) and are killed after `QSTATE_EVAL_MAX_SECONDS` (default 3600).
  - Defaults bind every listener to `127.0.0.1` outside Docker; the node's adversary variables are
    `QSTATE_LAB_ADVERSARY_*`. The lab's transport and trust model are in docs/THREAT_MODEL.md section 5 and
    docs/PROTOCOL.md.
  - `--worker-threads` sizes tokio's workers, its blocking pool and rayon's global pool (it used to size only the
    async workers, so signing and verification used every core).

## Evaluation harness notes (crates/qstate-eval, tests/acvp.rs, tests/vectors/, scenarios/; Dec 6)

- Scenario config = EVAL_DESIGN.md schema, `deny_unknown_fields`, every field optional; `config::DEFAULT_TOML` is the
  documented default and a test parses it back to `ScenarioConfig::default()`. Additions to the EVAL_DESIGN schema
  (all optional): `network.ratchet`, `adversary.{targets, window_stride, retained_stale_epochs, max_reconstructions,
  refresh_sweep_ms}`. Overrides: `QSTATE_<SECTION>_<FIELD>` env vars (generated from the key list, so names are
  unambiguous) then `--set key=value` (typed by the field; lists take `a,b` or JSON). Mapping onto the simulator: one
  epoch = one refresh interval (`refresh_interval_ms = 0`: no refresh, 1000 ms per epoch for time conversions).
- Status semantics: PASS = a property the design claims for these parameters held in every recorded sample; FAIL = a
  claimed property was violated or could not be established (including a check that errors); BOUNDARY = the
  parameters reach a documented boundary or stated limitation. Which claim applies comes from `security::model`: an
  adversary that reaches at most `min(reach, k * ceil(w / c))` nodes in the window `w` that matters (share epoch,
  widened by readable stale epochs; key epoch; all epochs for static or deterministic-ratchet keys) below t is a
  guarantee; crash with k >= n - t + 1 and any malicious dealer are outside the guarantees.
- Checks (`qstate-eval checks`): primitive-conformance, adaptive-adversary (plus every strategy), threshold-compromise
  (k = t-1, t, t+1 with real keys of the configured suite: FullHybrid sim with signature proof + a theft transaction
  through `Ledger::validate`), compromise-window (`interval_sweep`), share-combination, memory-exposure,
  malicious-dealer, replay, equivocating-signer, junk-authorization, node-failures. `KeySet::authorize` refuses a
  non-member key, so attacks that sign with the wrong key build `authorization_message` + `hybrid::sign` directly.
  The ledger checks the key-set epoch before the nonce, so a pre-rotation transaction replayed after a rotation is
  `EpochMismatch`, not `BadNonce`.
- Memory exposure scans every window of a snapshot of the node's structures reachable from safe Rust (seed, encoded
  share, salt, public key, epochs) for SHA3-256 hashes of each epoch's seed/share/salt recorded before erasure; a
  deliberately retained old seed is the negative control. Review fix (Dec 6): the scanned regions are the current
  values read through the public API, so "no past value found" holds by construction and cannot catch an erasure bug;
  the check now reports BOUNDARY (what a memory read yields; erasure of past buffers not observable from safe Rust)
  and FAILs only if the scanner or the controls fail. Share-combination and memory-exposure test the library
  mechanism and say so; a scenario without refresh (or without key evolution) gets BOUNDARY, not PASS.
- Review fixes (Dec 6): the simulator gained `SimConfig::custody_of_seeds` (qstate's Layer B: `t` shares of a sharing
  whose seeds are current give every current key until a fresh-entropy rotation) and qstate-eval sets it, so the
  security model, the adaptive-adversary check, the compromise-window sweep and the tradeoff count the custody path
  to signing as the lab adversary does (`keys_via_custody`). Hourly refresh and rotation rates come from the configured
  cadence, not from event counts inside the short simulated horizon (which dropped the last boundary and every
  rotation longer than the horizon); rows whose rotation period reaches the horizon are flagged
  `signing_window_censored`, and totals stay empty when a needed rotation cost was not measured. The
  threshold-compromise theft is signed with keys re-derived from the fixture members' copied seeds and labelled as
  the policy consequence it is. Exported tables of simulated checks and sections carry the honesty label in their
  own files. `network.latency` carries fractional ms, `max_attempts`, `retry_timeout_ms` and `network.sign_fanout`
  to the lab; `loss` is bounded by the lab's 0.9; `workload.file` contents are validated before a run (lab format,
  plus the qstate-ledger subset of the adapters' schema). An existing run directory is never overwritten without
  `--force`. Out of scope and stated in the report: swap, allocator
  remnants, dependency copies, registers/caches, and the ml-dsa per-signature intermediates (G3).
- Reports: `Results` (metadata: machine via sysinfo without host or user names, git commit + dirty flag, crate
  versions read from Cargo.lock by build.rs, rustc, profile, target, exact config + provenance, command line with the
  program path stripped, UTC timestamps, disclaimer, honesty label) -> `results.json`, `csv/<table>.csv`, `report.md`,
  `report.html` (inline CSS, no scripts or external assets). Check metrics are computed from the rows written to the
  raw tables. `tests/secret_leak.rs` registers every secret the checks create (seeds, custody secrets, shares, salts,
  injected errors) and searches every output file for each (raw, hex, upper hex).
- ACVP: `usnistgov/ACVP-Server` commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`; vendored filtered subset (14.0 MB,
  gzip) with `tests/vectors/MANIFEST.md` (original SHA-256s, selection rules) and `scripts/fetch-vectors.(sh|ps1)` +
  `scripts/make-vector-subset.py`. `tests/support/acvp_runner.rs` is shared by `tests/acvp.rs` and the eval check
  (`#[path]`), and marks which groups go through calls qstate makes (keygen from seed, `sign_randomized` with
  caller randomness / `try_sign_with_context(.., Some(opt_rand))`, `verify_with_context` / `try_verify_with_context`).
  Pre-hash groups cannot be driven (no HashML-DSA / HashSLH-DSA in either crate) and are reported as skipped.

## Adapter notes (crates/qstate-adapters, workloads/, docs/ADAPTERS.md, new examples/; Dec 6)

- Every adapter is application-level (`IntegrationLevel::ApplicationLevel`): qstate authorizes the chain-native digest
  off chain and a `gate::PolicyGate` releases it to the classical signer only with t valid authorizations
  (`qstate::parallel::verify_threshold`, strict semantics), each (context, message) at most once. On-chain security is
  unchanged (ECDSA / Schnorr / Ed25519, not post-quantum). Each module's `CAPABILITIES` table lists the
  requires-consensus-change rows; a unit test refuses any of them marked implemented, `tests/docs.rs` keeps
  docs/ADAPTERS.md naming every row.
- Domain separation: authorized bytes = `ds_message("adapters/<chain>/<kind>", [digest or message])` under FIPS context
  `qstate/adapters/v1/<chain>`; custody approvals `qstate/adapters/v1/custody-approval`, audit `.../custody-audit`.
- Bitcoin: sighashes from the `bitcoin` crate 0.32.102 (0.33 is beta); BIP-143 example reproduced including its RFC 6979
  ECDSA signature; all 7 BIP-341 key-path sighashes, and the exact witness of the no-script-tree input (the vector used
  zero aux randomness = libsecp256k1 `sign_schnorr_no_aux_rand`). `CoSigner::approve` returns a `Released` token bound
  to that co-signer; `CoSigner::sign` consumes it (classical signing is outside the timed verification).
- Ethereum: Keccak-256 from `sha3::Keccak256` (not SHA3-256); EIP-712 encoder written here (structs, recursion, fixed and
  dynamic arrays, every atomic type, 256-bit integers from decimal / hex strings), checked against Example.js and,
  for arrays / nested structs / salted domains, against ethers 6.17.0 (`scripts/workloads/eip712_ref.js`). The
  EIP712Domain type is inferred (name, version, chainId, verifyingContract, salt) when omitted, as ethers does.
- Solana: no solana-sdk; layout and limits read from the crates' sources (`solana-message` 6.0.0, `solana-short-vec`
  3.3.0, `solana-system-interface` 3.3.0, `solana-packet` 4.5.0, `solana-program-runtime` 4.4.2). The gate authorizes the
  full message bytes (Ed25519 signs messages without pre-hash). Strict compact-u16 decoding rejects alias encodings.
- Custody: `Vault` checks the clock first in every mutating call and writes the audit entry before the state change it
  describes (found when the custody example appended an earlier time after a later one: verification caught it, the
  API now refuses it). Approvals are policy authorizations over the request id, so they are bound to key set
  fingerprint and epoch; `apply_transition` voids open requests. `SigningCommittee::commit_rotation` records t old-key
  authorizations of each `KeySetTransition` so the evaluation's vault follows rotations made on the native ledger.
- Evaluation hook `qstate_adapters::evaluate_workload(path, &EvalParams)` (also `evaluate_items`, `eval::evaluate_with`
  with a custom `Registry`): one rayon pool of `threads` for signing and verification; per-item timings are single
  samples (prepare = total - sign - verify); custody verify includes one signed audit entry per approval.
  `tests/secret_leak.rs` re-derives every secret of a seeded run and searches JSON / CSV output for it.
- Workload format (`workloads/schema.json`, `qstate_adapters::workload`): a superset of qstate-node's upload format
  (`chain` defaults to `qstate`; node's three line shapes validate), with `expect` and `expect_digest` so a workload
  doubles as a conformance check. qstate-node's own parser still uses `deny_unknown_fields` on its narrower shape.


## Performance harness and evaluation wiring notes (crates/qstate-eval perf, qstate-node eval endpoints, qstate CLI; Dec 6)

- Dependency direction: `qstate-eval` depends on `qstate-node` (lib) and drives an in-process lab network for the
  network-level measurements. `qstate-node` does NOT depend on `qstate-eval` (that would be a package cycle): its
  `POST /api/v1/sim/run` and `POST /api/v1/bench/run` start the `qstate-eval` binary as a child process
  (`evaljobs.rs`; one run at a time; the binary from `--eval-bin` / `QSTATE_EVAL_BIN`, else next to the executable,
  else `PATH`), which also keeps a benchmark's process CPU and memory figures free of the coordinator's own work.
  `GET /api/v1/reports` lists `<reports dir>/<run id>/results.json` runs plus this process's jobs;
  `GET /api/v1/reports/{id}.{json,md,html,toml,csv}` downloads (`.csv` = index, `?table=<name>` = one table). The `qstate`
  CLI depends on `qstate-eval` and runs `qstate_eval::cli::run` in process (`qstate sim` = `qstate-eval security`,
  `qstate bench [--kind K]`, `qstate eval <any qstate-eval command>`); `--remote [--wait]` uses the API instead, and
  `qstate reports [get FILE]` lists / downloads.
- API scenario rules: the scenario starts from the live network's shape (`evaljobs::scenario_from_lab`) and the body's
  `config` merge-patches it; `report.*` and `workload.file` are refused (the API chooses the output and never reads
  server files); the scenario is validated with `qstate-eval config` before the run starts (400 with qstate-eval's
  message). The child's environment is stripped of `QSTATE_{NETWORK,WORKLOAD,ADVERSARY,BENCH,REPORT}_*` (a shell's
  qstate-eval overrides must not leak into an API-started run). Review fix (Dec 6): the node's own adversary variables
  were `QSTATE_ADVERSARY_{STRATEGY,CAPABILITIES,SEED,...}`, the same names as qstate-eval's overrides with a different
  schema; they are now `QSTATE_LAB_ADVERSARY_*`, so the two never collide.
- Run kinds (`RunKind`, `run_eval`): `security`, `bench` (sign-verify, authorization, scaling, refresh), `network`
  (network-e2e, network-refresh), `tradeoff` (refresh and network-refresh at the configured n, then tradeoff), `all`.
  A section that errors becomes an error section (no measurements, exit status 1) and the run continues.
- What is measured: sign/verify static key vs evolving key (`NodeKeyState::evolve` before every signature; evolve and
  public-key decode+expand timed separately), per suite; authorization through the real `Ledger::apply`, static 1-of-1
  vs t-of-n, same suite; multicore scaling of `parallel::batch_sign_seeded` AND `batch_verify` in dedicated pools;
  library refresh rounds (n Committees per round) vs n; lab end-to-end authorization (`tx_latency` series), bytes per
  transaction / refresh / rotation from the lab client's serialization-layer counters; tradeoff = `interval_sweep`
  windows next to measured per-operation costs x simulator rates. Percentiles are nearest rank (same as qstate-node).
- Finding (measured, `bench-results/eval_probe_calibration_2026-12-06.txt`): a `sysinfo` 0.40 process refresh of this
  process only still enumerates every process on Windows: 200 refreshes took 1015 ms of process CPU. The harness
  therefore samples with `cpu-time` (GetProcessTimes / clock_gettime) and `memory-stats` (GetProcessMemoryInfo /
  statm): 200 samples took 42.7 us, and a meter over 3 s of sleep (sampler every 20 ms) recorded 0 ms of CPU.
  `qstate-node`'s own `metrics::ProcessProbe` still uses sysinfo on every `GET /api/v1/metrics` (once per node), which
  matters if a dashboard polls it.
- Windows accounts process CPU time at timer-tick granularity. CPU ratios over windows shorter than 1 s are omitted
  (`resources::MIN_CPU_WINDOW_MS`); loops that report CPU per operation run at least `bench.cpu_window_ms` (lab refresh
  rounds until the window, rotations up to 10x their configured minimum; the library refresh uses a separate untimed
  loop of whole rounds).
- Finding (measured, same file): the lab's injected latency uses `tokio::time::sleep`, which on this Windows machine
  waits for timer ticks: 1 ms and 2 ms sleeps took p50 15.5 ms, a 5 ms sleep p50 15.1 ms, a 20 ms sleep p50 31.2 ms
  (20 samples each). Configured per-leg latencies are therefore rounded up. Reports of runs with latency > 0 carry a
  `*_timer_check` table and finding. The baseline uses 0 ms (no sleeps).
- Lab signing fan-out (default `all`): every alive node is asked to sign and the coordinator keeps the first t valid
  authorizations, so lab CPU per transaction and per rotation include up to n signatures; the reports state it.
- Exports: every table as `csv/<name>.csv` (leading `#` comment lines with run id, command, scenario, overrides, git
  commit, build, machine; read with `pandas.read_csv(p, comment="#")`) and `json/<name>.json` (`{metadata, table}`);
  `config.toml` (effective configuration, re-runnable with `--config`); `sections.csv`; `RawTable::derived_from` names
  the tables a summary was computed from (raw tables have none); `Results::sections` (`serde(default)`).
- Memory: peak RSS sampled every 20 ms; heap figures from a counting global allocator (`cap` 0.1.2 with `stats`) in the
  `qstate-eval` and `qstate` binaries. `#![forbid(unsafe_code)]` stays: the `#[global_allocator]` static uses cap's safe
  API (its `unsafe impl GlobalAlloc` lives in that crate). Its atomic counters add a small cost to every allocation;
  reports say so.
- Scenario schema additions (optional, documented in `config::DEFAULT_TOML`, not in EVAL_DESIGN.md):
  `bench.{compare_suites, refresh_nodes, scaling_batch, scaling_reps, network_rounds, rotations, cpu_window_ms}`.
- Docker image: also builds and installs `qstate-eval`, copies `tests/vectors` and `scenarios/` to
  `/usr/local/share/qstate/`, and sets `QSTATE_EVAL_BIN`, `QSTATE_ACVP_DIR` and `QSTATE_REPORTS_DIR=/var/lib/qstate/reports`
  (not built or run in this phase).
- First published result: `results/2026-12-06-baseline/` (`qstate-eval all --config scenarios/baseline.toml` plus a
  suite comparison list; command, console log and every raw table in the directory). Regenerated with the same
  command after the second review's fixes (results/README.md says what changed).

## CI, auditing, fuzzing and reproducibility notes (.github/, deny.toml, rustfmt.toml, fuzz/, scripts/, docs/REPRODUCIBILITY.md; Dec 6)

- `rustfmt.toml` (`max_width = 120`, `use_small_heuristics = "Max"`) matches how the code was written: with
  rustfmt's defaults `cargo fmt --all --check` reported 1702 hunks, with these two settings 347. `cargo fmt --all`
  was then run once over the workspace and fuzz/ (formatting only; no code changes). CI checks both.
- `.github/workflows/ci.yml`: fmt, clippy (`--workspace --all-targets -D warnings`, plus the library alone
  without `serde`), release tests (workspace, plus the library alone), NIST ACVP (vendored subset, then the
  complete files at the pinned commit with SHA-256 checks), `cargo doc -D warnings`, `cargo audit` +
  `cargo deny --workspace check`, a nightly fuzz smoke (`scripts/fuzz-smoke.sh 30`), a Buildx build of
  `deploy/Dockerfile` (plus `docker compose config`), and `scripts/reproduce.sh --quick --strict`. Validated
  locally with PyYAML and actionlint 1.7.12; it has not run on GitHub yet. Action versions are the latest
  major tags on 2026-12-06 (`git ls-remote`). No publish job.
- `deny.toml`: the license allow list is exactly what Cargo.lock needs (MIT, Apache-2.0, BSD-3-Clause,
  Unicode-3.0, CC0-1.0, MITNFA, Zlib); duplicates warn; unknown registries/git sources are denied.
  `--workspace` is required: the root manifest is also the `qstate` package, so without it cargo-deny's graph
  is only qstate's own dependencies (CC0 / MITNFA / Zlib then show as "not encountered").
  cargo-deny 0.22.3 also leaves dev-only crates out of its graph (criterion, proptest, serde_yaml_ng), even
  with `exclude-dev = false`; `cargo audit` scans all of Cargo.lock and covers them.
- `scripts/reproduce.sh` / `.ps1`: see docs/REPRODUCIBILITY.md. Seeded results (check statuses + summaries,
  the adversary_sim tables, ACVP and test counts) are compared with the published files; timings never are.
  The ACVP tests run in parallel, so their TOTAL lines are sorted (ordinal) before going into the summary.
  The PowerShell script runs every command through `cmd /d /s /c "<line> >> log 2>&1"` started with
  `ProcessStartInfo` (PowerShell 5.1 rewrites quotes in native arguments and turns stderr lines into errors);
  it is pure ASCII (PS 5.1 reads BOM-less scripts as ANSI), so the micro sign in the time mask is written as the regex escape `\u00B5`.
- Fuzz targets added: `suite_serde_decode` (suite codes and ids, serde JSON forms of the public types),
  `scenario_config_parse` (TOML / JSON / `--set`; a validated config must survive its own `config.toml`),
  `workload_parse` (adapters loader + per-chain validation, node `WorkItem` lines), `adapter_message_decode`
  (Solana legacy messages and compact-u16 must be canonical, EIP-712 hashing), `rest_body_decode` (config merge
  patches, workload bodies, every internal wire message, and `SecretHex` checked against
  `qstate::hash::from_hex` on every input). The fuzz crate now depends on the three evaluation crates, so its
  build needs a C compiler (secp256k1-sys) like the workspace. First run: 30 s per target, no findings
  (bench-results/fuzz_2026-12-06.txt). cargo-fuzz 0.13.2 works on Windows/MSVC once the Build Tools directory
  with `clang_rt.asan_dynamic-x86_64.dll` is on PATH (`scripts/fuzz-smoke.sh` does that).
- `cargo audit` (advisory DB of 2026-12-05): 0 vulnerabilities; 1 warning, RUSTSEC-2024-0449 (unsafe-libyaml
  unmaintained) via serde_yaml_ng, a dev-dependency of qstate-node (tests/openapi_routes.rs). `cargo deny
  --workspace check`: advisories ok, bans ok (2 duplicate warnings: syn 2/3, windows-sys 0.52/0.61), licenses
  ok, sources ok.
- Docker test (Docker Desktop 29.6.1, Compose 5.3.0): `docker compose -f deploy/docker-compose.yml --env-file
  deploy/.env.example up --build -d` from a cold cache took 1 min 12.8 s (16.7 s pulling rust:1-bookworm,
  47.8 s cargo build in the builder with CARGO_BUILD_JOBS=4); a warm rebuild 2.5 s. Image qstate-lab:local:
  200 MB unpacked (`docker images`), 56,306,748 bytes of content (`docker image inspect`). Coordinator and 5
  nodes healthy, `registered_processes` 5; transfer and data transactions authorized, replay rejected ("bad
  nonce"); `--scale node=7` then `POST /network/reset {"nodes":7,"threshold":4}` gave a working 4-of-7 network
  (transactions, crash, recover with commitment checks, simulated compromise); `POST /sim/run` inside the
  container ran the eval binary (864 ACVP cases passed). Nothing in deploy/ or qstate-node needed a fix.
  Reports written in the container record "not a git checkout" (.git is not in the build context).

## Dashboard notes (web/dashboard/, qstate-node static routes; Dec 6)

- `GET /` serves `web/dashboard/index.html`, plus `GET /dashboard/app.js` and `GET /dashboard/style.css`, compiled in
  with `include_str!` (`api::DASHBOARD_HTML/JS/CSS`): editing the files needs a rebuild of qstate-node. No build step, no
  external assets. Headers: `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src
  'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` (`api::DASHBOARD_CSP`),
  `nosniff`, `no-referrer`, `no-cache`. No inline script, style attribute or handler; every server string goes into the
  DOM as a text node. Both asset routes are in `docs/api/openapi.yaml` (the route test checks both directions), so
  `tests/secret_leak.rs` also scans them.
- Data: polls `network`, `nodes`, `epochs` (3 s), `metrics` (3 s), `adversary?limit=500` (5 s), `transactions?limit=12`
  (5 s), `workload` (4 s), `config` (10 s), `reports` (15 s, every 1.5 s while a run is active); SSE
  `/api/v1/events?replay=2000` with a listener per `Event.type` (a test keeps the list equal to the OpenAPI enum). Events
  are deduplicated by `seq`; a `seq` that goes back while `ts_ms` moves forward means the coordinator restarted.
  Each `metrics` poll makes the coordinator query every node's stats, which the `control` byte category includes.
- Derived on the page, and labelled as such: throughput and p50 / p95 / p99 per time bin from `tx` events (authorized
  only, nearest rank as on the server; the bin in progress is left out; bins before the first received event are empty,
  not zero); bytes per second from differences between `metrics` polls (start when the page opens); signing-capable
  time = overlap of the adversary's windows with the observed part of the time range. The server's own summaries over
  all samples are shown separately.
- Benchmarks and simulation read a report's `results.json` (`/api/v1/reports/{id}.json`): `sign_verify_summary`,
  `authorization_summary`, `scaling_summary`, `suite_comparison`, `refresh_summary`, `network_e2e_latency_summary`,
  `tradeoff`, `window_sweep`. The simulation form posts `sim/run` with `only: ["compromise-window"]` by default; the
  benchmark form posts `bench/run`. Parameter panel: `PUT /api/v1/config` for live fields, `POST /api/v1/network/reset`
  for n, t and suite (structural fields disable "Apply live").
- Honesty: the label is in static markup on both adversary panels and on every adversary event in the feed; the header
  carries the notice. `tests/dashboard.rs` checks label and notice, no overclaiming words, no external URLs, no
  HTML-parsing or eval APIs, that every `/api/v1/...` path the page uses is a route, and the served headers.
- Colors: the dataviz reference palette. Categorical slots in fixed order (a byte category keeps its slot); p50 / p95 /
  p99 on a single-hue blue ordinal ramp validated with `validate_palette.js --ordinal` (light steps 250 / 450 / 650, dark
  600 / 400 / 200); status colors only next to an icon and a text label. Light and dark are selected separately
  (`prefers-color-scheme` plus a toggle kept in localStorage; `?theme=light|dark|auto`).
- Verified (Dec 6): headless Chrome over CDP against `lab --nodes 5 --threshold 3 --suite mldsa65` under a 10 tx/s CLI
  workload with automatic compromises every 2 refreshes, a crash / recovery and a replay. The page's own controls
  (apply live latency, simulation run, benchmark run, one transfer, replay from the table) all succeeded through the
  API; no console message, exception, failed request or horizontal overflow. Screenshots: `docs/img/dashboard-*.png`
  (benchmark panel showing `results/2026-12-06-baseline`).
- Finding: runs started through the API record the absolute `--config` / `--out` paths in `metadata.command_line` when
  `--reports-dir` is absolute, so a reports directory under a home folder puts the OS user name into reports and into
  the dashboard. Docker's `/var/lib/qstate/reports` and the default relative `eval-out` are unaffected.

## Documentation and publish-preparation notes (README, docs/, root Cargo.toml; Dec 6)

- README.md is the short front door (status, launch, CLI one-liners, own scenario and report, headline numbers with
  their source files, one line per adapter, limitations, links). The step-by-step guide for external engineers is
  docs/EVALUATION_GUIDE.md; its configuration tables were generated from the config structs' doc comments, the
  `qstate-eval config` / `config --keys` output, `GET /api/v1/config` of a freshly started default lab, the
  `qstate-node` flag definitions and deploy/.env.example + docker-compose.yml. Regenerate them after changing a config
  field (the binaries are authoritative: `qstate-eval config --keys`, `qstate-node lab --help`).
- docs/PROTOCOL.md is the protocol as implemented (message catalogue, encodings, rounds, ledger rules, timing, what is
  and is not authenticated); docs/THREAT_MODEL.md gained sections 6 (simulated operational attacks vs quantum
  cryptanalysis), 7 (outputs: API, dashboard, reports) and 8 (adapters); docs/ARCHITECTURE.md gained section 11
  (evaluation infrastructure) and its suite-era encodings and heap figures were updated
  (memory_profile_2026-12-06_suites.txt); docs/PAPER.md gained section 6.9 from results/2026-12-06-baseline.
- Root package: `rust-version = "1.88"` (the highest among the library's dependencies, sha2 0.11 and proptest 1.12;
  checked with `cargo +1.88.0 check -p qstate --features serde --lib --tests`). `include` packages src/, the tests that
  run from the package alone (tests/acvp.rs skips without tests/vectors/), README.md, LICENSE, DESIGN.md and docs/*.md;
  examples/ and benches/ are not packaged, so `cargo package` warns that it ignores those targets (expected).
- `qstate-cli`'s `qstate` binary has `doc = false`: it shares its name with the `qstate` library, and documenting both
  collided in target/doc (cargo issue 6313), the only warning of `cargo doc --workspace --no-deps`.
