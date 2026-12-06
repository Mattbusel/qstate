# NIST ACVP test vectors (vendored subset)

Source: NIST ACVP-Server, `gen-val/json-files/<set>/{prompt.json,expectedResults.json}`.

- Repository: https://github.com/usnistgov/ACVP-Server
- Pinned commit: `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (the `master` / `HEAD` commit returned by
  `git ls-remote https://github.com/usnistgov/ACVP-Server.git HEAD` on 2026-12-06)
- File URL pattern: `https://raw.githubusercontent.com/usnistgov/ACVP-Server/<commit>/gen-val/json-files/<set>/<file>`

`scripts/fetch-vectors.sh` / `scripts/fetch-vectors.ps1` download the full original files at this commit
and verify them against the SHA-256 values below. `scripts/make-vector-subset.py <full-dir> tests/vectors`
regenerates the vendored subset from them (byte-for-byte: gzip with mtime 0, compact JSON).

## Original files (SHA-256 of the bytes served at the pinned commit)

| set | file | bytes | SHA-256 |
|---|---|---:|---|
| ML-DSA-keyGen-FIPS204 | prompt.json | 10062 | `e452891e6849605ece0dedaf0d4cd216cda283abd950d7503921e7b46a3f7953` |
| ML-DSA-keyGen-FIPS204 | expectedResults.json | 873632 | `2de20e48f07d0e3895b84197917f564504670f17c368a36eae1eed4bc20dbf85` |
| ML-DSA-sigGen-FIPS204 | prompt.json | 5032196 | `ac916a58f4db15d30684686deaec4426b8d713932f0389ff2728e93abd7f62d6` |
| ML-DSA-sigGen-FIPS204 | expectedResults.json | 2511972 | `17bf0355c6e30c58bf2947d01c1018c0290cb675faf1801a480ab2887e435261` |
| ML-DSA-sigVer-FIPS204 | prompt.json | 3233913 | `c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb` |
| ML-DSA-sigVer-FIPS204 | expectedResults.json | 13956 | `09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013` |
| SLH-DSA-keyGen-FIPS205 | prompt.json | 32454 | `20a6614abc77fb6e9a6046727e07eddcd1d49bfad6d9b2cd6b8f01b5e05c2dc6` |
| SLH-DSA-keyGen-FIPS205 | expectedResults.json | 45192 | `d3f5ba0b5e729b1dfe7907ef8fd600b6318e98c2879baec73dbad8c1e55ad092` |
| SLH-DSA-sigGen-FIPS205 | prompt.json | 5570836 | `b261941fdb250fa3f8613a1109b344d40fc96907afc327b0517780b387d4ed8a` |
| SLH-DSA-sigGen-FIPS205 | expectedResults.json | 32595492 | `4e0954ddcb751fd081ac46dcf96333cffb628ac6d1fcf1302804cd685b5cdeaf` |
| SLH-DSA-sigVer-FIPS205 | prompt.json | 30579590 | `42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad` |
| SLH-DSA-sigVer-FIPS205 | expectedResults.json | 39216 | `f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe` |
| SLH-DSA-sigVer-FIPS205 | internalProjection.json | 30797642 | `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0` |

`internalProjection.json` of SLH-DSA sigVer is used only to read each case's failure `reason` for the subset
selection; it is not vendored. The full originals total about 80 MB, so only a subset is kept here.

## Selection rules (scripts/make-vector-subset.py)

1. Every set: test groups with `"preHash": "preHash"` (HashML-DSA, HashSLH-DSA) are dropped. Neither
   `ml-dsa` 0.1.2 nor `slh-dsa` 0.2.0 implements the pre-hash variants and qstate never pre-hashes, so these
   cases cannot be driven through the crates. Run against the full files, the test reports them as skipped.
2. ML-DSA keyGen, sigGen, sigVer and SLH-DSA keyGen: every remaining test case (all of ML-DSA-44/65/87 and
   all 12 SLH-DSA parameter sets; internal and external interfaces, deterministic and hedged, ML-DSA
   external-mu).
3. SLH-DSA sigGen: the first 2 test cases (file order) of each remaining test group (12 parameter sets x
   {external/pure, internal} x {deterministic, hedged} = 48 groups).
4. SLH-DSA sigVer: in each remaining test group (24), the first test case of every distinct failure
   `reason` in internalProjection.json: one valid signature plus one each of "modified signature - R",
   "modified signature - SIGFORS", "modified signature - SIGHT", "modified message", "invalid signature -
   too small" and "invalid signature - too large".

| set | cases kept / in original | groups kept |
|---|---:|---:|
| ML-DSA-keyGen-FIPS204 | 75 / 75 | 3 |
| ML-DSA-sigGen-FIPS204 | 270 / 360 | 18 |
| ML-DSA-sigVer-FIPS204 | 135 / 180 | 9 |
| SLH-DSA-keyGen-FIPS205 | 120 / 120 | 12 |
| SLH-DSA-sigGen-FIPS205 | 96 / 624 | 48 |
| SLH-DSA-sigVer-FIPS205 | 168 / 504 | 24 |

## Vendored files (SHA-256 of the files in this directory)

| file | bytes | SHA-256 |
|---|---:|---|
| ML-DSA-keyGen-FIPS204/prompt.json.gz | 3365 | `d99fbbdf8616c101f27e710318ebc98179ffe089ec82abf860cc179d8e3bde34` |
| ML-DSA-keyGen-FIPS204/expectedResults.json.gz | 487887 | `8f5742894fac5b1cca5608b1e7ab9dbfc6355659bdc539bebe818583b592a368` |
| ML-DSA-sigGen-FIPS204/prompt.json.gz | 1991184 | `3fd84307bd702085fc6baf28f3b597d063c60eef679fd0e4d5595535cb56e233` |
| ML-DSA-sigGen-FIPS204/expectedResults.json.gz | 1061375 | `e926dc6bf571a07d1a384911be5f154894a164419ea0e02d53614a332b9b0ad7` |
| ML-DSA-sigVer-FIPS204/prompt.json.gz | 1318386 | `502d7f3298fc29c239380fdfb76e794ce4c1aa7838f85fbd6386d43493c92647` |
| ML-DSA-sigVer-FIPS204/expectedResults.json.gz | 556 | `1fb55424e1a317c49406e21a9b9152398a4cc44b879f0c83382c6e80c183221a` |
| SLH-DSA-keyGen-FIPS205/prompt.json.gz | 11563 | `0fe2677f8497a9e1623ae95dcb54fbac61a2866f95efad023db7b2d552aa1d14` |
| SLH-DSA-keyGen-FIPS205/expectedResults.json.gz | 15243 | `cff8d28d115720a635887f106a32a5ef5831a7520d39a739770feb1b6047c8f1` |
| SLH-DSA-sigGen-FIPS205/prompt.json.gz | 431665 | `2c684cb4bb6a167912e0487a973577cf883608b4685107067bead1d653e7d936` |
| SLH-DSA-sigGen-FIPS205/expectedResults.json.gz | 2857193 | `8efe39459b530586b99d5c6038b9b7133a5e3b6821255b1562d57e171596e64f` |
| SLH-DSA-sigVer-FIPS205/prompt.json.gz | 5789507 | `d2d60ec0de64caffcbeab9355013eb51961333cc63bb4423fdee45ce2fb8b35f` |
| SLH-DSA-sigVer-FIPS205/expectedResults.json.gz | 716 | `ea4a8dafa968fa97b0f2ad5c3886b44392594f152d8b04c6f52d90331e53dd02` |

Total vendored: 13,968,640 bytes.

## How the vectors are run

`tests/acvp.rs` (root crate) and the `primitive-conformance` check of `qstate-eval` share
`tests/support/acvp_runner.rs`, which documents which `ml-dsa` / `slh-dsa` call each ACVP mode is driven
through and which of those calls qstate itself makes. Pass counts are whatever the run prints; nothing in
this file records results.

What these vectors do and do not establish: they check that the two RustCrypto crates produce and accept
the same keys and signatures as NIST's reference outputs for these cases. They are not a CMVP / FIPS 140
validation, they say nothing about side channels or memory hygiene, and neither crate has had an
independent audit (their READMEs say so).
