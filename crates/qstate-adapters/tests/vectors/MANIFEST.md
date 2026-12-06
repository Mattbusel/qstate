# Adapter test vectors: provenance

Every value the adapter tests compare against comes from an official specification or a published
reference implementation, fetched on 2026-12-06. Nothing here was produced by qstate.

| file / constant | source | pinned at | SHA-256 of the fetched file |
|---|---|---|---|
| `bip341-wallet-test-vectors.json` (vendored, unmodified) | https://raw.githubusercontent.com/bitcoin/bips/master/bip-0341/wallet-test-vectors.json | bitcoin/bips commit `e35a46ecf3031c21dc7f7fdb694986789a3a8144` (last change to the file, 2021-11-12) | `403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f` |
| BIP-143 "Native P2WPKH" example (constants in `src/bitcoin.rs` tests and `workloads/bitcoin-psbt-like.jsonl`) | https://raw.githubusercontent.com/bitcoin/bips/master/bip-0143.mediawiki, section "Native P2WPKH" | bitcoin/bips commit `24e96e870fffaa257b465ce1f0370c14aac588e8` (last change to the file, 2026-01-12) | `62bc71351563e68baeb12643c68355d217953ae9eb6a6e68b2b0323275b6beec` |
| EIP-712 "Mail" example (constants in `src/ethereum.rs` tests and `workloads/ethereum-eip712.jsonl`) | https://raw.githubusercontent.com/ethereum/EIPs/master/assets/eip-712/Example.js (EIP-712 status Final) | ethereum/EIPs commit `e1e9c0c01cb57a7ec04359f3a3ccf7d0b72486cd` (last change to the file, 2022-03-26) | `c6bdb395cdfd0cf8408328156960203d5b984f2fe0087ca74c74c99e266c0e3b` |
| EIP-712 encoding rules (arrays, atomic types) | https://raw.githubusercontent.com/ethereum/EIPs/master/EIPS/eip-712.md | fetched 2026-12-06 | `459086f5a0b2d6a0ac4e404faebf3660a49aa4b1712711521093380689f02304` |
| ERC-191 version bytes (`0x00`, `0x01`, `0x45`) | https://raw.githubusercontent.com/ethereum/ERCs/master/ERCS/erc-191.md (status Final) | ethereum/ERCs commit `8dd085d159cb123f545c272c0d871a5339550e79` (2023-10-25) | `245855b782987babb3dc9daaf17d5fed68eae50cef56a27c30c0a4d9c2ed19df` |
| `hashMessage` / `id` values (EIP-191 personal_sign, Keccak-256) | ethers v6.17.0 documentation, https://docs.ethers.org/v6/api/hashing/ (a reference implementation's docs, not a specification) | fetched 2026-12-06 | page not archived |
| compact-u16 vectors | `solana-short-vec` 3.3.0 crate source, `test_short_vec_encode_len` | crates.io 3.3.0 | n/a |
| Solana message layout, transfer instruction, limits | crates `solana-message` 6.0.0, `solana-system-interface` 3.3.0, `solana-packet` 4.5.0 (`PACKET_DATA_SIZE = 1280 - 40 - 8`), `solana-program-runtime` 4.4.2 (`MAX_COMPUTE_UNIT_LIMIT = 1_400_000`, `DEFAULT_INSTRUCTION_COMPUTE_UNIT_LIMIT = 200_000`) | crates.io versions listed | n/a |

To re-check: download the files above, compare the SHA-256 values, and run
`cargo test --release -p qstate-adapters`.

Status checks cited in the adapter docs (2026-12-06): BIP-360 "Pay-to-Merkle-Root (P2MR)", status Draft
(bitcoin/bips commit `5fd96e901f0e92c94ed22d6f8e38222384fede09`); EIP-8051 "Precompile for ML-DSA signature
verification", status Draft, created 2025-10-15; EIP-8355 "Precompiles for ML-DSA Verification", status Draft,
created 2026-07-30 (ethereum/EIPs master).
