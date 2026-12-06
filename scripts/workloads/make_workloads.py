# Regenerates workloads/*.jsonl (the committed files are the artifacts; this documents where every value came from).
#
# Usage (from the repository root):
#   node scripts/workloads/eip712_ref.js <dir containing node_modules/ethers 6.17.0> scripts/workloads/typed.json
#       -> prints the ethers TypedDataEncoder digests hard-coded in `ref` below (independent cross-check)
#   python -I scripts/workloads/make_workloads.py workloads crates/qstate-adapters/tests/vectors/bip341-wallet-test-vectors.json scripts/workloads/typed.json
#
# Official vectors: BIP-143 Native P2WPKH, BIP-341 wallet-test-vectors.json, EIP-712 Example.js (see
# crates/qstate-adapters/tests/vectors/MANIFEST.md). Everything else is synthetic.
import hashlib, json, os, sys
out = sys.argv[1]; vec = sys.argv[2]; typed = sys.argv[3]
def w(name, header, items):
    with open(os.path.join(out, name), 'w', encoding='utf-8', newline='\n') as f:
        for h in header: f.write('# ' + h + '\n')
        for it in items: f.write(json.dumps(it, separators=(',', ':')) + '\n')

# 1. payments-small.jsonl: the library's native ledger.
p = []
for k, amt in enumerate([250, 1200, 75, 9000, 40]):
    p.append({"id": f"pay-{k+1:03}", "type": "transfer", "amount": amt, "expect": "authorized"})
p.append({"id": "memo-1", "type": "data", "bytes": 256, "expect": "authorized"})
p.append({"id": "memo-2", "type": "data", "hex": "71737461746520737966746865746963206d656d6f", "expect": "authorized", "note": "ASCII 'qstate synthetic memo'"})
p.append({"id": "short-quorum", "type": "transfer", "amount": 10, "signers": 2, "expect": "rejected", "note": "t-1 authorizations"})
p.append({"id": "tampered", "type": "transfer", "amount": 10, "tamper": True, "expect": "rejected", "note": "members signed a different message"})
p.append({"id": "replay-pay-1", "type": "transfer", "replay_of": "pay-001", "expect": "rejected", "note": "same signed transaction again: stale nonce"})
p.append({"id": "overspend", "type": "transfer", "amount": 5000000000000, "expect": "rejected", "note": "above the treasury balance"})
p.append({"id": "big-memo", "type": "data", "bytes": 16384, "expect": "authorized"})
p.append({"id": "rotate-1", "type": "rotate", "expect": "authorized", "note": "every member key evolves; t current keys sign the RotateKeySet transaction"})
for k, amt in enumerate([500, 3300]):
    p.append({"id": f"post-rotation-{k+1}", "type": "transfer", "amount": amt, "expect": "authorized"})
p.append({"id": "replay-pre-rotation", "type": "transfer", "replay_of": "memo-1", "expect": "rejected", "note": "signed under the retired key set epoch"})
p.append({"id": "all-signers", "type": "transfer", "amount": 1, "signers": 5, "expect": "authorized", "note": "more than t valid authorizations are accepted"})
w("payments-small.jsonl", [
  "qstate native-ledger payments (chain defaults to qstate). Synthetic data only.",
  "Evaluate: cargo run --release -p qstate-adapters --example load_workload -- workloads/payments-small.jsonl",
  "Expectations assume the default committee (n = 5, t = 3) and treasury balance 10^12.",
], p)

# 2. custody-mixed.jsonl: custody workflow under CustodyPolicy::example(5, 3), plus chain settlements.
c = [
 {"id": "wd-small-1", "chain": "custody", "type": "withdrawal", "asset": "BTC", "amount": 2500, "to": "cold-storage-1", "expect": "authorized"},
 {"id": "settle-wd-small-1", "chain": "bitcoin", "type": "p2wpkh", "amount": 2500, "expect": "authorized", "note": "the executed withdrawal's on-chain spend, gated again by the co-signer"},
 {"id": "wd-small-2", "chain": "custody", "type": "withdrawal", "asset": "ETH", "amount": 9000, "to": "exchange-settlement-1", "expect": "authorized"},
 {"id": "settle-wd-small-2", "chain": "ethereum", "type": "eip191", "message": "qstate synthetic withdrawal approval #7", "expect": "authorized"},
 {"id": "wd-medium-locked", "chain": "custody", "type": "withdrawal", "asset": "BTC", "amount": 250000, "to": "treasury-ops-2", "expect": "rejected", "note": "medium tier has a 1 h time lock; executed immediately"},
 {"id": "wd-medium-1", "chain": "custody", "type": "withdrawal", "asset": "BTC", "amount": 250000, "to": "treasury-ops-2", "wait_s": 3600, "expect": "authorized"},
 {"id": "wd-medium-no-quorum", "chain": "custody", "type": "withdrawal", "asset": "BTC", "amount": 400000, "to": "cold-storage-1", "signers": 3, "wait_s": 3600, "expect": "rejected", "note": "medium tier needs 4 approvals"},
 {"id": "wd-large-1", "chain": "custody", "type": "withdrawal", "asset": "BTC", "amount": 60000000, "to": "cold-storage-1", "wait_s": 86400, "expect": "authorized", "note": "all 5 approvers incl. risk and compliance, 24 h lock"},
 {"id": "wd-not-allowlisted", "chain": "custody", "type": "withdrawal", "asset": "BTC", "amount": 100, "to": "unknown-wallet-9", "expect": "rejected"},
 {"id": "wd-above-tiers", "chain": "custody", "type": "withdrawal", "asset": "BTC", "amount": 150000000, "to": "cold-storage-1", "expect": "rejected"},
 {"id": "wd-short-quorum", "chain": "custody", "type": "withdrawal", "asset": "SOL", "amount": 700, "to": "exchange-settlement-1", "signers": 2, "expect": "rejected"},
 {"id": "wd-tampered", "chain": "custody", "type": "withdrawal", "asset": "SOL", "amount": 700, "to": "exchange-settlement-1", "tamper": True, "expect": "rejected"},
 {"id": "wd-replay", "chain": "custody", "type": "withdrawal", "replay_of": "wd-small-1", "expect": "rejected", "note": "resubmitted signed bundle of an executed request"},
 {"id": "settle-replay", "chain": "bitcoin", "type": "p2wpkh", "replay_of": "settle-wd-small-1", "expect": "rejected", "note": "the co-signer releases each sighash once"},
 {"id": "wd-small-3", "chain": "custody", "type": "withdrawal", "asset": "USDC", "amount": 10000, "to": "treasury-ops-2", "expect": "authorized", "note": "tier boundary is inclusive"},
]
w("custody-mixed.jsonl", [
  "Custody workflow (application level) under CustodyPolicy::example(5, 3), with on-chain settlement items. Synthetic data only.",
  "Logical clock: +60 s per custody item, plus wait_s between quorum and the execution attempt.",
], c)

# 3. bitcoin-psbt-like.jsonl: official vectors as conformance lines + synthetic spends.
v = json.load(open(vec))
kp = v["keyPathSpending"][0]
tx = kp["given"]["rawUnsignedTx"]
prev = [{"value": u["amountSats"], "script_pubkey": u["scriptPubKey"]} for u in kp["given"]["utxosSpent"]]
names = {0: "default", 1: "all", 2: "none", 3: "single", 129: "all|anyonecanpay", 130: "none|anyonecanpay", 131: "single|anyonecanpay"}
b = [{"id": "bip143-native-p2wpkh", "chain": "bitcoin", "type": "psbt-like",
      "hex": "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000",
      "input": 1, "prevouts": [{"value": 625000000, "script_pubkey": "2103c9f4836b9a4f77fc0d81f7bcb01b7f1b35916864b9476c241ce9fc198bd25432ac"}, {"value": 600000000, "script_pubkey": "00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1"}],
      "sighash_type": "all", "expect": "authorized", "expect_digest": "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670",
      "note": "BIP-143 Native P2WPKH example"}]
for s in kp["inputSpending"]:
    i = s["given"]["txinIndex"]; ht = s["given"]["hashType"]
    b.append({"id": f"bip341-keypath-in{i}", "chain": "bitcoin", "type": "psbt-like", "hex": tx, "input": i, "prevouts": prev,
              "sighash_type": names[ht], "expect": "authorized", "expect_digest": s["intermediary"]["sigHash"],
              "note": f"BIP-341 wallet-test-vectors keyPathSpending input {i}, hashType {ht}"})
b += [
 {"id": "synthetic-p2wpkh-1", "chain": "bitcoin", "type": "p2wpkh", "amount": 150000, "expect": "authorized"},
 {"id": "synthetic-p2tr-1", "chain": "bitcoin", "type": "p2tr", "amount": 2000000, "expect": "authorized"},
 {"id": "synthetic-p2tr-single", "chain": "bitcoin", "type": "p2tr", "amount": 50000, "sighash_type": "single|anyonecanpay", "expect": "authorized"},
 {"id": "short-quorum", "chain": "bitcoin", "type": "p2wpkh", "amount": 150000, "signers": 2, "expect": "rejected"},
 {"id": "tampered", "chain": "bitcoin", "type": "p2tr", "amount": 150000, "tamper": True, "expect": "rejected"},
 {"id": "replay-sighash", "chain": "bitcoin", "type": "p2tr", "replay_of": "synthetic-p2tr-1", "expect": "rejected"},
 {"id": "replay-vector", "chain": "bitcoin", "type": "psbt-like", "replay_of": "bip143-native-p2wpkh", "expect": "rejected"},
 {"id": "raw-sighash", "chain": "bitcoin", "type": "raw-sighash", "hex": hashlib.sha256(b"qstate synthetic sighash").hexdigest(), "expect": "authorized"},
]
w("bitcoin-psbt-like.jsonl", [
  "Bitcoin co-signing gate. psbt-like lines = unsigned transaction + every spent output (like PSBT witness_utxo).",
  "Conformance lines use official vectors: BIP-143 'Native P2WPKH' and BIP-341 wallet-test-vectors.json keyPathSpending",
  "(see crates/qstate-adapters/tests/vectors/MANIFEST.md); expect_digest is the vector's sigHash. Other lines are synthetic.",
], b)

# 4. ethereum-eip712.jsonl
mail = {"types": {"EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"}, {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
                  "Person": [{"name": "name", "type": "string"}, {"name": "wallet", "type": "address"}],
                  "Mail": [{"name": "from", "type": "Person"}, {"name": "to", "type": "Person"}, {"name": "contents", "type": "string"}]},
        "primaryType": "Mail",
        "domain": {"name": "Ether Mail", "version": "1", "chainId": 1, "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"},
        "message": {"from": {"name": "Cow", "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"}, "to": {"name": "Bob", "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"}, "contents": "Hello, Bob!"}}
ref = {"permit": "ee3e051e1ae4d64de7704fc1bacbc12e0fdbda8b1a397994a087c74ddcb83bd3",
       "batch": "aa343e53e2e6824f95416a69de63cefec41a7e1e428cada392499faa4a1320e3",
       "order": "960692fe264632df57578875ab1148c5ef789a24c864b6ba572065c2d165d750"}
tds = {t["name"]: t["typed_data"] for t in json.load(open(typed))}
import copy
permit2 = copy.deepcopy(tds["permit"]); permit2["message"]["nonce"] = 1
order2 = copy.deepcopy(tds["order"]); order2["message"]["expiry"] = 1900000000
e = [{"id": "eip712-mail", "chain": "ethereum", "type": "eip712", "typed_data": mail, "expect": "authorized",
      "expect_digest": "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2", "note": "EIP-712 reference example (Example.js)"}]
for name in ["permit", "batch", "order"]:
    e.append({"id": f"eip712-{name}", "chain": "ethereum", "type": "eip712", "typed_data": tds[name], "expect": "authorized",
              "expect_digest": ref[name], "note": "synthetic; expect_digest computed with ethers 6.17.0 TypedDataEncoder.hash"})
e += [
 {"id": "eip191-hello", "chain": "ethereum", "type": "eip191", "message": "Hello World", "expect": "authorized",
  "expect_digest": "a1de988600a42c4b4ab089b619297c17d53cffae5d5120d82d8a92d0bb3b78f2", "note": "ethers v6.17.0 docs hashMessage example"},
 {"id": "eip191-bytes", "chain": "ethereum", "type": "eip191", "hex": "0x4243", "expect": "authorized",
  "expect_digest": "0d3abc18ec299cf9b42ba439ac6f7e3e6ec9f5c048943704e30fc2d9c7981438", "note": "ethers v6.17.0 docs hashMessage(Uint8Array [0x42, 0x43])"},
 {"id": "raw-digest", "chain": "ethereum", "type": "raw-digest", "hex": "0x" + hashlib.sha256(b"qstate synthetic digest").hexdigest(), "expect": "authorized"},
 {"id": "short-quorum", "chain": "ethereum", "type": "eip712", "typed_data": permit2, "signers": 2, "expect": "rejected", "note": "permit with nonce 1: fresh digest, t-1 authorizations"},
 {"id": "tampered", "chain": "ethereum", "type": "eip712", "typed_data": order2, "tamper": True, "expect": "rejected", "note": "order with another expiry: fresh digest, wrong message signed"},
 {"id": "replay-mail", "chain": "ethereum", "type": "eip712", "replay_of": "eip712-mail", "expect": "rejected"},
]
w("ethereum-eip712.jsonl", [
  "Ethereum: EIP-712 / EIP-191 digests authorized off chain (application level; the chain still checks ECDSA only).",
  "eip712-mail is the EIP's own example; the other expect_digest values come from ethers 6.17.0 (independent implementation).",
], e)

# 5. solana-messages.jsonl
def cu16(n):
    o = bytearray()
    while True:
        b = n & 0x7f; n >>= 7
        if n == 0: o.append(b); return bytes(o)
        o.append(b | 0x80)
def transfer_msg(frm, to, lamports, bh):
    data = (2).to_bytes(4, 'little') + lamports.to_bytes(8, 'little')
    m = bytes([1, 0, 1]) + cu16(3) + frm + to + bytes(32) + bh + cu16(1) + bytes([2]) + cu16(2) + bytes([0, 1]) + cu16(len(data)) + data
    return m
frm = hashlib.sha256(b"synthetic payer").digest(); to = hashlib.sha256(b"synthetic payee").digest(); bh = hashlib.sha256(b"synthetic blockhash").digest()
m1 = transfer_msg(frm, to, 1_500_000_000, bh)
# Two-instruction legacy message: memo-like program (synthetic id) + transfer, 4 keys.
memo_prog = hashlib.sha256(b"synthetic memo program").digest()
data = (2).to_bytes(4, 'little') + (42).to_bytes(8, 'little')
m2 = bytes([1, 0, 2]) + cu16(4) + frm + to + bytes(32) + memo_prog + bh + cu16(2) \
     + bytes([3]) + cu16(1) + bytes([0]) + cu16(9) + b"synthetic" \
     + bytes([2]) + cu16(2) + bytes([0, 1]) + cu16(len(data)) + data
v0 = bytes([0x80]) + m1 + cu16(0)   # versioned (v0) message: prefix + legacy body + empty address-table lookups
s = [
 {"id": "sol-transfer-1", "chain": "solana", "type": "transfer", "amount": 1500000000, "expect": "authorized"},
 {"id": "sol-transfer-2", "chain": "solana", "type": "transfer", "amount": 1, "expect": "authorized"},
 {"id": "sol-message-legacy", "chain": "solana", "type": "message", "hex": m1.hex(), "expect": "authorized",
  "expect_digest": hashlib.sha256(m1).hexdigest(), "note": "legacy System Program transfer built by an independent Python encoder; digest = SHA-256 of the message"},
 {"id": "sol-message-two-ix", "chain": "solana", "type": "message", "hex": m2.hex(), "expect": "authorized",
  "expect_digest": hashlib.sha256(m2).hexdigest()},
 {"id": "sol-message-v0", "chain": "solana", "type": "message", "hex": v0.hex(), "expect": "authorized",
  "expect_digest": hashlib.sha256(v0).hexdigest(), "note": "versioned message: gated as opaque bytes"},
 {"id": "short-quorum", "chain": "solana", "type": "transfer", "amount": 5, "signers": 2, "expect": "rejected"},
 {"id": "tampered", "chain": "solana", "type": "message", "hex": transfer_msg(frm, to, 7, bh).hex(), "tamper": True, "expect": "rejected", "note": "fresh message, wrong message signed"},
 {"id": "replay-message", "chain": "solana", "type": "message", "replay_of": "sol-message-legacy", "expect": "rejected"},
]
w("solana-messages.jsonl", [
  "Solana: message bytes authorized off chain before the Ed25519 signer signs (application level).",
  "Synthetic 32-byte account keys (not necessarily valid Ed25519 points). Message hex built by an independent Python encoder.",
], s)
print("written")
