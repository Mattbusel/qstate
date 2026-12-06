# qstate design contract

This file is the build contract for every module. Agents implement against it; if something here is wrong,
fix it here as well as in code and say why.

## Ground rules

1. **No invented primitives.** Signatures come only from RustCrypto `ml-dsa` 0.1.2 (FIPS 204, ML-DSA-87) and
   `slh-dsa` 0.2.0 (FIPS 205, SLH-DSA-SHAKE-256f by default, 256s optional). Hashing/KDF/XOF: SHA3-256 from `sha3` 0.12,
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
| `hash.rs` | `shake256_ds`, `shake256_ds_secret32` (zeroizing), `sha3_256_ds`, `to_hex`: the one domain-separation encoder every module uses |
| `gf256.rs` | constant-time GF(2^8) (AES poly 0x11B): `mul`, `inv`, slice ops `mul_scalar_add_assign(dst,src,c)`, written so LLVM auto-vectorizes (fixed-size chunks, no branches) |
| `shamir.rs` | `Share { index: u8 (1..=255), epoch: u64, data: Zeroizing<Vec<u8>> }`, `split(secret,&Params{t,n},rng)`, `reconstruct(&[Share]) -> Result<Zeroizing<Vec<u8>>>`; reconstruct REJECTS mixed epochs, duplicate indices, < t shares |
| `proactive.rs` | Proactive refresh. `ZeroPolyDealing` (node i's random poly with f(0)=0, evaluations for each j, zeroized), `refresh_share(old: Share, received: &[ZeroShare]) -> Share` (epoch+1, old zeroized). `Committee` helper that runs one full refresh round for in-process nodes (parallel with rayon). Also `hash_commitment(share, salt)` (SHAKE256 of epoch‖index‖threshold‖salt‖data, with a secret 32-byte per-share, per-epoch `CommitmentSalt` kept by the holder) published per epoch for integrity checks; the salt is what makes it hiding (see notes). NOT verifiable secret sharing: PQ VSS = gap G2 |
| `keys.rs` | `HybridSecretKey` (ML-DSA-87 SigningKey + SLH-DSA SigningKey, derived from one 32-byte `MasterSeed` via SHAKE256 with tags `mldsa-xi`, `slh-sk-seed`, `slh-sk-prf`, `slh-pk-seed`), `HybridPublicKey` (both encoded vks, `fingerprint()` = SHA3-256 of tag‖both), `SlhParams` enum {Shake256f (default), Shake256s} via generics or enum dispatch |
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
- Model limits (documented in the module): passive adversary only (active dealing = G2), perfect erasure unless
  `retained_stale_epochs` (G3), no network timing (G5), signing capability in any key epoch also suffices to sign
  a key-set transition (so a non-empty window is a lower bound on damage), custody secret is static once recovered.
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
  A ledger still pays the expanded size for every member key it verifies with.
