# qstate lab network protocol

Experimental research software. Not audited. Not production-certified.

This is the protocol of the evaluation lab network (`crates/qstate-node`) as implemented: a coordinator and `n` nodes
running the qstate design (DESIGN.md "Two layers") over HTTP. It is the protocol of `examples/distributed_demo.rs`
carried over a network with simulated delay and loss. **The internal transport is plaintext, unauthenticated HTTP and
the `from` field is trusted** (section 11); the protocol is a measurement and test vehicle, not a deployable design.

Source of truth: `crates/qstate-node/src/{wire.rs, net.rs, node.rs, coordinator.rs}` for the messages and rounds,
`src/` (the library) for the binary encodings and the ledger. If this document and the code disagree, the code is
right and this document is a bug.

Contents: [1 Roles](#1-roles-and-identifiers) · [2 Transport](#2-transport-and-encodings) ·
[3 Messages](#3-message-catalogue) · [4 Registration and setup](#4-registration-and-setup) ·
[5 Custody deal](#5-custody-deal) · [6 Refresh](#6-refresh-round-hjky) · [7 Transactions](#7-transaction-authorization) ·
[8 Ledger rules](#8-ledger-rules) · [9 Rotation](#9-key-set-rotation) · [10 Crash and recovery](#10-crash-loss-and-recovery) ·
[11 Authentication](#11-what-is-authenticated-and-what-is-not) · [12 Epochs and timing](#12-epochs-and-timing-assumptions) ·
[13 Not provided](#13-what-this-protocol-does-not-provide)

## 1. Roles and identifiers

| item | meaning |
|---|---|
| coordinator | drives every round, owns the synthetic ledger, hosts the simulated adversary; address `from = 0` |
| node `i` | `1..=n`: Shamir x-coordinate; signer index `i - 1` in the key set; holds its own evolving key and one custody share of every node's seed |
| session | `u64` chosen by the coordinator at each network setup (a millisecond timestamp, strictly increasing); every message carries it, and a node refuses any other session (409) |
| key epoch | epoch of the key set (`KeySet::epoch`); starts at 0, advances by one at every rotation |
| custody epoch | epoch of the custody sharings (`Share::epoch`); advances by one at every refresh round and jumps to a fresh, never reused number at every deal |
| round | refresh round number, increasing within a session |
| `req` | signing request number, increasing within a session |

Ports: each node serves the internal API on `9000` in Docker (`--listen`, default `127.0.0.1:9000`; lab nodes use
ephemeral localhost ports). The coordinator serves `register` and `health` on its internal port (`--internal-addr`,
default `127.0.0.1:9000`) and the public REST API on `8080` (`docs/api/openapi.yaml`). Only `8080` is ever published.

## 2. Transport and encodings

- HTTP/1.1, `POST /internal/v1/<path>` with a JSON body and `content-type: application/json`; `health` and `stats` are
  `GET` without a body. Success is `200` with the response type of section 3; `Ack` is `{"ok": true}`.
- Errors: `{"error": "<reason>"}` with `400` (malformed message; the reason gives only a line and column, never
  content), `403` (refused: a rule of the protocol, e.g. a control message not from the coordinator) or `409`
  (conflict: stale session, wrong epoch or round, crashed node, missing state). Error texts carry public data only.
- Binary objects travel as lower-case hex strings of the library's canonical encodings. Secret fields (shares,
  zero-shares, salts) use `SecretHex`: branch-free, table-free hex in zeroizing buffers; request bodies are built in a
  zeroizing buffer and received bodies are wiped when uniquely owned. The HTTP stack and the kernel keep their own
  copies (gap G3).
- Library encodings (all strictly decoded: known version and suite code, exact lengths, no trailing bytes):

| object | encoding | source |
|---|---|---|
| hybrid public key | `version ‖ suite code ‖ ML-DSA vk ‖ SLH-DSA vk` (each half present iff the suite has it) | `src/keys.rs` |
| hybrid signature | `version ‖ suite code ‖ ML-DSA sig ‖ SLH-DSA sig` | `src/hybrid.rs` |
| key set | `version ‖ LE64 epoch ‖ t ‖ n ‖ n x public key` | `src/policy.rs` |
| authorization | `signer index ‖ hybrid signature` | `src/policy.rs` |
| rotation statement | `version ‖ suite code ‖ LE64 from ‖ LE64 to ‖ old fingerprint ‖ new fingerprint` (82 bytes) | `src/ratchet.rs` |
| key set transition | `version ‖ LE64 from epoch ‖ from fingerprint ‖ new key set` | `src/policy.rs` |
| transaction | `version ‖ LE64 chain_id ‖ account (32) ‖ LE64 nonce ‖ LE64 epoch ‖ LE64 expiry_height ‖ tag ‖ payload` (transfer: `to ‖ LE64 amount`; rotation: length-prefixed transition; data: length-prefixed bytes, at most 64 KiB) | `src/chain/tx.rs` |
| Shamir share (secret) | `index ‖ t ‖ LE64 custody epoch ‖ LE32 len ‖ data` (46 bytes for a 32-byte seed) | `src/shamir.rs` |
| zero-share (secret) | `dealer ‖ recipient ‖ LE64 epoch ‖ LE32 len ‖ data` | `src/proactive.rs` |
| share commitment | 32 bytes: `SHAKE256("qstate/v1/share-commitment" ‖ 0x00 ‖ LE64-length-prefixed fields: LE64 epoch, index, t, 32-byte salt, data)` | `src/proactive.rs` |

Suite codes are listed in `src/suite.rs` (the default ML-DSA-87 + SLH-DSA-SHAKE-256f is code 1). Every hash input is
domain-separated as `qstate/v1/<purpose> ‖ 0x00 ‖ (LE64 length ‖ field)*` (`src/hash.rs`).

## 3. Message catalogue

Every request except `register`, `health` and `stats` carries `from` (`u8`) and `session` (`u64`). "Control" below
means the receiver requires `from == 0`. The three **secret** kinds go node to node only; the coordinator never sends,
receives or relays one.

| kind (metrics name) | method and path | sender -> receiver | request fields | response |
|---|---|---|---|---|
| `register` | `POST /internal/v1/register` | node -> coordinator, every 5 s | `listen_port`, `advertise` (optional base URL) | `url` the coordinator will use, `position` |
| `health` | `GET /internal/v1/health` | coordinator -> node (and container probes) | none | `ok`, `id`, `session`, `crashed`, `key_epoch`, `custody_epoch` |
| `stats` | `GET /internal/v1/stats` | coordinator -> node | none | `id`, `session`, `crashed`, per-kind `traffic`, `process` (CPU, RSS) |
| `setup` | `POST /internal/v1/setup` | control | `id`, `n`, `t`, `suite`, `chain_id`, `latency` | `public_key` (hex), `keygen_us` |
| `announce` | `POST /internal/v1/announce` | control | `keyset` (hex), `peers` (id -> base URL) | `Ack` |
| `latency-config` | `POST /internal/v1/latency` | control | `latency` (mean, jitter, loss, attempts, retry timeout) | `Ack` |
| `reset` | `POST /internal/v1/reset` | control (to processes not selected) | none | `Ack` |
| `custody-deal` | `POST /internal/v1/custody/deal` | control | `epoch`, `participants` | `Ack` (after the node's shares were delivered) |
| `custody-share` | `POST /internal/v1/custody/share` | **node -> node, secret** | `share` (SecretHex of a share of the sender's seed) | `Ack` |
| `custody-finalize` | `POST /internal/v1/custody/finalize` | control | `epoch`, `participants` | `epoch`, `commitments` [{`owner`, `commitment`}], `compute_us` |
| `custody-drop` | `POST /internal/v1/custody/drop` | control | `current` (also erase the held sharing and salts) | `Ack` |
| `refresh-deal` | `POST /internal/v1/refresh/deal` | control | `round`, `epoch`, `dealers` | `compute_us` (after contributions were delivered) |
| `refresh-contrib` | `POST /internal/v1/refresh/contrib` | **dealer -> dealer, secret** | `round`, `items` [{`owner`, `zero_share` (SecretHex)}] | `Ack` |
| `refresh-validate` | `POST /internal/v1/refresh/validate` | control | `round`, `epoch`, `dealers` | `Ack` |
| `refresh-commit` | `POST /internal/v1/refresh/commit` | control | `round`, `epoch`, `dealers` | `epoch` (+1), `commitments`, `compute_us` |
| `refresh-abort` | `POST /internal/v1/refresh/abort` | control | `round`, `epoch`, `dealers` | `Ack` |
| `sign` | `POST /internal/v1/sign` | control | `req`, `tx` (hex transaction) | `authorization` (hex), `sign_us` |
| `rotate-sign` | `POST /internal/v1/sign` | control | as `sign`, for the rotation transaction (counted separately) | as `sign` |
| `rotate-prepare` | `POST /internal/v1/rotate/prepare` | control | none | `statement` (hex), `public_key` (hex, next key), `prepare_us` |
| `rotate-commit` | `POST /internal/v1/rotate/commit` | control | `keyset` (hex, the key set the ledger accepted) | `epoch`, `fingerprint`, `commit_us` |
| `rotate-abort` | `POST /internal/v1/rotate/abort` | control | none | `Ack` |
| `crash` | `POST /internal/v1/crash` | control | none | `Ack` |
| `recover-begin` | `POST /internal/v1/recover/begin` | control, to the crashed node | `keyset`, `peers`, `helpers` (>= t), `custody_epoch`, `commitments` (helper -> hex), `identity` (optional: id, n, t, suite, chain id, latency) | `Ack` |
| `recover-help` | `POST /internal/v1/recover/help` | control, to each helper | `owner`, `to` (must equal `owner`) | `Ack` (after the share was delivered) |
| `recovery-share` | `POST /internal/v1/recover/share` | **helper -> owner, secret** | `share` (SecretHex), `salt` (SecretHex) | `Ack` |
| `recover-finish` | `POST /internal/v1/recover/finish` | control | none | `epoch`, `fingerprint`, `shares_used`, `commitments_checked`, `compute_us` |
| `compromise` | `POST /internal/v1/compromise` | control (simulated adversary) | `capabilities` | public metadata only (section 10) |

Byte counters (`stats`, `GET /api/v1/metrics`) group kinds into categories: `control`, `setup`, `custody`, `refresh`,
`tx` (`sign`), `rotation` (the `rotate-*` kinds), `recovery`, `adversary`. Bytes are JSON request and response bodies
at the serialization layer, resends included, headers excluded.

## 4. Registration and setup

1. A node process starts, binds its internal API and sends `register` to the coordinator every second until it answers,
   then every 5 s (heartbeat; idempotent). The coordinator records the URL (`advertise`, or the request's source IP
   plus `listen_port`). A registration not renewed for 30 s is stale and never selected.
2. Setup (at start in Docker, at `POST /api/v1/network/reset`, and at lab start): the coordinator waits for `n`
   registered processes, health-probes them, and selects the first `n` that answer; extra processes get `reset`.
3. `setup` to each selected process with `id = 1..=n`: the node wipes all state, adopts the new session and parameters,
   and generates a key from a fresh OS-random 32-byte seed (key epoch 0). Only the public key leaves the node.
4. The coordinator builds the key set (epoch 0, threshold `t`), creates the ledger (chain id, a treasury account
   controlled by the key set with `network.initial_balance`, and a synthetic payee), and sends `announce` (key set and
   peer directory) to every node; a node refuses a key set that does not list its own key at its index.
5. Initial custody deal (section 5). The network is `ready`.

## 5. Custody deal

Used at setup, after every rotation (the seeds changed) and after a recovery. Requires every node alive; otherwise
`redeal_pending` is set and the deal is retried after every refresh attempt.

1. The coordinator picks a fresh custody epoch number `E` (never reused) and sends `custody-deal {epoch: E,
   participants: all ids}` to every node.
2. Each node Shamir-splits its **current seed** `t`-of-`n` at epoch `E` (`shamir::split_at_epoch`), keeps its own share
   and sends each peer its share (`custody-share`). The receiver checks the session, that it is alive, that the share
   carries its own index and the network's `t`, and buffers it under `(E, from)` (at most 4 open deals).
3. `custody-finalize {epoch: E, participants}` to every node: the node requires exactly one share from every
   participant, replaces its held sharing (the old shares are dropped and zeroized), draws a fresh secret 32-byte salt
   per share and answers one salted commitment per share.
4. The coordinator stores the commitments and records `custody epoch E -> current key epoch`.

Failure handling: if any node fails before any node finalized, every node keeps its current sharing and drops the
buffered shares (`custody-drop {current: false}`); after a rotation the current sharing is of **erased** seeds, so it
is dropped as well (`custody-drop {current: true}`) and nobody holds custody until a re-deal succeeds. If some nodes
finalized, they keep the new sharing and the others are told to erase what they hold (`custody-drop {current: true}`)
and leave custody. Either way `redeal_pending` is set.

## 6. Refresh round (HJKY)

Started by the refresh timer (every `network.refresh_interval_ms`) or by `POST /api/v1/epochs/refresh`. Dealers = alive
nodes holding current custody; with fewer than `t` dealers the round is skipped (`refresh-skipped` event).

1. `refresh-deal {round, epoch, dealers}` to each dealer. The dealer checks it holds custody epoch `epoch` and is in
   `dealers`; for every sharing it holds (one per owner) it draws a random polynomial of degree `t - 1` with zero
   constant term (`ZeroPolyDealing`), keeps its own evaluation and sends each other dealer one `refresh-contrib` with one
   zero-share per owner. Evaluations for non-dealers are zeroized unsent. A node drops the buffered state of every older
   round when a newer round starts and refuses stragglers of older rounds (at most 16 open rounds).
2. `refresh-validate` to each dealer: it checks that it holds exactly one contribution per dealer per sharing, with the
   right dealer, recipient, epoch and length (`validate_refresh`).
3. Any failure in steps 1-2: `refresh-abort` to every dealer; **no share changed**.
4. `refresh-commit` to each dealer: it validates again, adds every contribution to the corresponding share in place
   (custody epoch `epoch + 1`), zeroizes the contributions, draws fresh salts and answers new commitments.
5. A dealer whose commit failed still holds epoch-`epoch` shares: it is told to erase them (`custody-drop {current:
   true}`), leaves custody, and is listed in `stale_custody_nodes` until it confirms; `redeal_pending` is set.
6. The new custody epoch maps to the **same key epoch as the old sharing**: a refresh re-randomizes a sharing, it does
   not change which seeds are shared.

Three failed rounds in a row are reported as `refresh_stalled` (`can_refresh = false`). After every round the
coordinator retries pending erasures and re-deals, then runs a due rotation (section 9) and the automatic compromise
schedule (`adversary.auto_every_refreshes`).

## 7. Transaction authorization

Layer A; nothing is reconstructed.

1. The coordinator builds a transaction for the treasury account: the account's next nonce, its current key-set epoch,
   `expiry_height = height + 100`, and a payload (`transfer` to the payee, or `data`).
2. `sign {req, tx}` to every alive node (`network.sign_fanout = all`) or to exactly `t` alive nodes chosen round-robin
   (`threshold`). Each node checks the session, that it is alive, that `tx.chain_id` is its chain and `tx.epoch` is its
   key set's epoch, and returns an authorization: a hybrid signature by member `id - 1` over
   `ds_message("policy-authorization", [key set fingerprint, LE64 key epoch, t, signer index, sighash])`, where
   `sighash = SHAKE256("chain-sighash", [LE64 chain_id, transaction encoding])` (64 bytes), under the FIPS 204/205
   context string `qstate/v1/chain-tx`. For a rotation transaction the node first checks that the transition starts
   from its key set and installs the next key it prepared.
3. The coordinator verifies each answer as it arrives (correct signer index, valid hybrid signature under the current
   key set) and keeps the first `t` valid ones; an invalid or missing answer counts as a refusal for that node.
4. With `t` authorizations it applies the signed transaction to the ledger (section 8); the height advances by one per
   applied transaction. Fewer than `t`: the transaction is recorded as `failed`.

Transactions run one at a time; they run concurrently with refresh rounds, and never during a rotation, setup or
recovery. `POST /api/v1/transactions {"type":"replay","seq":k}` resubmits a stored signed transaction unchanged, which
the ledger must reject.

## 8. Ledger rules

`qstate::chain::Ledger` (the library's reference state machine; not a blockchain, no consensus). Checked in this order,
cheapest first; a rejected transaction changes nothing:

1. `chain_id` equals the ledger's (cross-chain replay);
2. the account exists;
3. `height <= expiry_height` (expiry);
4. `epoch` equals the account's current key-set epoch (stale-epoch replay; a pre-rotation transaction is rejected here);
5. `nonce` equals the account's next nonce exactly (replay and reordering);
6. payload rules: transfer to an existing account within the balance, no overflow; rotation starts from the account's
   current key set (epoch and fingerprint) and moves exactly one epoch forward; data at most 64 KiB;
7. at least `t` distinct, valid authorizations from members of the account's **current** key set over the sighash
   (strict: duplicates, out-of-range indices, more than `n` authorizations or any invalid one reject the transaction;
   verified in parallel).

Then the effect applies atomically and the nonce increments. A rotation replaces the account's key set; authorizations
bind the key set fingerprint and epoch, so every authorization made under the old key set is dead afterwards.
`txid` (SHA3-256 of the unsigned encoding) is shared by every signed variant; relays must deduplicate by `wtxid`.

## 9. Key-set rotation

Due after a refresh when `network.rotation_every_refreshes > 0` and that many refreshes completed since the last
rotation, or on `POST /api/v1/epochs/rotate`. Requires every node alive and no pending re-deal; otherwise it is deferred
(`rotation-deferred` event, once per reason) and retried after the next refresh.

1. `rotate-prepare` to every node: the node draws 32 bytes of OS entropy and prepares the next key
   (`seed' = SHAKE256("ratchet", seed, fresh, LE64 epoch)`, key generation), keeping the current key usable. It answers
   the rotation statement and the next public key.
2. The coordinator builds a `KeySetTransition` from the statements (statement `i` must retire member `i`'s current key
   and introduce the new key `i`) and a rotation transaction for the treasury account.
3. `t` nodes sign it with their **current** keys (`rotate-sign`, section 7); the ledger applies it (key epoch `e ->
   e + 1`).
4. `rotate-commit {keyset}` to every node: the node checks the key set's epoch is `e + 1` and carries its prepared key
   at its index, installs it and erases the old seed and key.
5. Custody re-deal of the new seeds (section 5).

Any failure before the ledger applied the rotation: `rotate-abort` to every node (prepared keys dropped). A node that
fails to commit after the ledger moved on puts the network in an error phase (reset required). A failed re-deal never
undoes a rotation; it stays pending.

## 10. Crash, loss and recovery

- `crash` (from `POST /api/v1/nodes/{id}/crash`): the node wipes every secret and protocol buffer and reports itself
  crashed. The coordinator excludes it from signing, dealer and custody sets.
- A node that loses its memory **without** this message (restarted process, OOM kill) is found by the coordinator's
  health probe, every 5 s and after a failed refresh: an answer with another id or session, or `crashed: true`, marks
  it crashed (`node-lost` event).
- Recovery of node `i` (`POST /api/v1/nodes/{i}/recover`) requires at least `t` alive custody holders and a held sharing
  of the **current** key epoch's seeds (otherwise it waits for the pending re-deal):
  1. `recover-begin` to `i`: key set, peers, helper list (every alive custody holder), custody epoch, the commitment each
     helper published for its share of `i`'s seed, and `i`'s identity for a process that restarted blank.
  2. `recover-help {owner: i, to: i}` to each helper; a helper refuses `to != owner`, then sends its share of `i`'s seed
     and that share's salt **straight to `i`** (`recovery-share`). Node `i` accepts only listed helpers, the helper's
     own index, and the expected custody epoch.
  3. `recover-finish` to `i`: it checks every share against the commitment its helper published (a mismatch names the
     helper), reconstructs the seed with the checked API (shares beyond `t` must be consistent), derives the key, checks
     it equals its entry in the on-chain key set, and erases the shares.
  4. The recovered node signs again at once. It lost its shares of the other seeds, so custody is re-dealt right away
     when every node is alive (section 5); otherwise `redeal_pending` is set and the survivors keep their current
     sharing.
- Simulated compromise (`POST /api/v1/nodes/{id}/compromise`, or the automatic schedule): `compromise {capabilities}`
  returns public metadata only: key fingerprint and epoch (`read-seed`), custody epoch and share owners
  (`read-shares`), a memory inventory of which epochs are present (`memory-snapshot`). In lab mode the coordinator's
  simulated adversary also copies the node's memory **in-process** (never serialized) and proves what it can do; the
  copy and the metadata are taken with refresh rounds and deals excluded, so they describe the same custody epoch. In
  Docker mode capabilities are inferred from the metadata by the same rules.

## 11. What is authenticated and what is not

| property | provided? | how, or why not |
|---|---|---|
| transaction authorization | **yes** | `t` hybrid ML-DSA + SLH-DSA signatures bound to the key set fingerprint, epoch, signer index and sighash; verified by the coordinator and by the ledger |
| key-set rotation | **yes** | an ordinary ledger transaction signed by `t` current keys; nodes commit only a key set that carries their prepared key |
| recovered key | **yes** | the reconstructed seed must derive the node's on-chain public key |
| recovery shares | partly | each share is checked against the salted commitment its helper published after the last deal or refresh; that detects a helper that changes its share, not one that published a wrong commitment (no post-quantum VSS, gap G2) |
| refresh contributions | **no** | structure only (dealer, recipient, epoch, length, one per dealer); a dealer can shift or corrupt the secret undetected (gap G2) |
| sender of any internal message | **no** | the `from` field is trusted; control messages are accepted when `from == 0` and the session matches, and the session id is public (`GET /api/v1/network`, node `health`) |
| confidentiality of shares on the wire | **no** | custody shares, refresh contributions, recovery shares and salts cross plaintext HTTP |
| integrity and replay protection of the transport | **no** | none beyond session ids, round numbers, epochs and the receivers' state checks |
| public REST API | **no** | no authentication; only a `Host` allowlist, cross-origin / cross-site refusal and content-type checks against browser-borne requests |

Consequence: anyone who can reach a node's internal port can impersonate the coordinator (request an authorization on
any transaction, wipe a node, start deals or recoveries) or another node, and anyone on the path can read shares. The
lab keeps every listener on `127.0.0.1` outside Docker and the internal port inside the compose network. Authenticated,
encrypted post-quantum channels are not implemented (gap G5 and the lab simplification in `DESIGN.md`).

## 12. Epochs and timing assumptions

- Two clocks: custody epochs advance with refresh rounds (and deals), key epochs with rotations. The signing window of
  an adversary is bounded by the rotation period, not the refresh period; custody shares are shares of the signing
  seeds, so `t` shares of one custody epoch give every key of the key epoch they belong to.
- The refresh timer ticks every `network.refresh_interval_ms` (0 = manual only); a round that overruns the next tick
  makes the following one start late, with no burst of catch-up rounds. Rotation is checked after each successful
  round. Setup, rotation and recovery exclude every other round; refresh rounds are serialized; transactions are
  serialized and may overlap a refresh round.
- Rounds are synchronous from the coordinator's view: it waits for every answer of a step before the next step. The
  security argument additionally assumes the adversary is not resident on a node during a round or an evolution, which
  the lab does not enforce.
- Simulated network (`net.rs`): per message leg a delay `mean +- jitter` (uniform, clamped at 0); a request is dropped
  with probability `loss` and resent after `retry_timeout_ms`, up to `max_attempts`; a refused or reset connection is
  retried the same way. Delays are timer sleeps, which the OS rounds up (about 15.6 ms ticks on Windows).
- Deadlines per attempt (plus two simulated legs): 120 s for kinds whose receiver does heavy work (`setup`, `sign`,
  `rotate-sign`, `rotate-prepare`, `rotate-commit`, `recover-finish`, `custody-finalize`, `refresh-commit`,
  `refresh-validate`), 15 s plus the receiver's own retry budget for kinds whose receiver calls its peers
  (`custody-deal`, `refresh-deal`, `recover-help`), 10 s otherwise. A request whose attempt timed out is never resent
  (the peer may have acted on it).
- Control-plane messages (`latency-config`, `health`, `register`) bypass the loss simulation, so a lossy setting cannot
  keep itself from being changed; a node that does not acknowledge a latency change is listed in `latency_unsynced` and
  retried by the probe.
- Registration heartbeat every 5 s, stale after 30 s; health probe every 5 s.

## 13. What this protocol does not provide

Authenticated or private channels, a verifiable refresh (no post-quantum VSS: gap G2), robustness against a malicious
dealer or helper beyond the commitment check, protection against a malicious coordinator (it decides who deals, signs,
crashes and recovers, and binds node identities to addresses during recovery), Byzantine agreement on rounds,
asynchronous operation, rotation with a dead member (every member's key is replaced, so every node must be alive), or
cancellation of an in-flight round by a reset (a reset waits for the round's bounded deadlines). See
[`THREAT_MODEL.md`](THREAT_MODEL.md) section 5.
