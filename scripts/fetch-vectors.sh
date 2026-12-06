#!/usr/bin/env sh
# Download the full NIST ACVP files that tests/vectors/ was cut from, at the pinned ACVP-Server
# commit, and verify every file against the SHA-256 recorded in tests/vectors/MANIFEST.md.
#
# Usage: scripts/fetch-vectors.sh [out-dir]          (default: acvp-full)
# Then:  QSTATE_ACVP_DIR=acvp-full cargo test --release --test acvp -- --nocapture
#        python scripts/make-vector-subset.py acvp-full tests/vectors   (regenerates the subset)
set -eu

COMMIT=c719d09ba78c58c8a2083f0967c23fafb2e088bc
OUT=${1:-acvp-full}
BASE="https://raw.githubusercontent.com/usnistgov/ACVP-Server/$COMMIT/gen-val/json-files"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

fail=0
while read -r set file want; do
  [ -z "$set" ] && continue
  mkdir -p "$OUT/$set"
  dest="$OUT/$set/$file"
  echo "fetching $set/$file"
  curl -fsSL --retry 3 -o "$dest" "$BASE/$set/$file"
  got=$(sha256 "$dest")
  if [ "$got" = "$want" ]; then
    echo "  ok  $got"
  else
    echo "  MISMATCH: expected $want, got $got" >&2
    fail=1
  fi
done <<'EOF'
ML-DSA-keyGen-FIPS204 prompt.json e452891e6849605ece0dedaf0d4cd216cda283abd950d7503921e7b46a3f7953
ML-DSA-keyGen-FIPS204 expectedResults.json 2de20e48f07d0e3895b84197917f564504670f17c368a36eae1eed4bc20dbf85
ML-DSA-sigGen-FIPS204 prompt.json ac916a58f4db15d30684686deaec4426b8d713932f0389ff2728e93abd7f62d6
ML-DSA-sigGen-FIPS204 expectedResults.json 17bf0355c6e30c58bf2947d01c1018c0290cb675faf1801a480ab2887e435261
ML-DSA-sigVer-FIPS204 prompt.json c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb
ML-DSA-sigVer-FIPS204 expectedResults.json 09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013
SLH-DSA-keyGen-FIPS205 prompt.json 20a6614abc77fb6e9a6046727e07eddcd1d49bfad6d9b2cd6b8f01b5e05c2dc6
SLH-DSA-keyGen-FIPS205 expectedResults.json d3f5ba0b5e729b1dfe7907ef8fd600b6318e98c2879baec73dbad8c1e55ad092
SLH-DSA-sigGen-FIPS205 prompt.json b261941fdb250fa3f8613a1109b344d40fc96907afc327b0517780b387d4ed8a
SLH-DSA-sigGen-FIPS205 expectedResults.json 4e0954ddcb751fd081ac46dcf96333cffb628ac6d1fcf1302804cd685b5cdeaf
SLH-DSA-sigVer-FIPS205 prompt.json 42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad
SLH-DSA-sigVer-FIPS205 expectedResults.json f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe
SLH-DSA-sigVer-FIPS205 internalProjection.json fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0
EOF

if [ "$fail" -ne 0 ]; then
  echo "SHA-256 mismatch: the files differ from the ones tests/vectors/MANIFEST.md was made from." >&2
  exit 1
fi
echo "All files verified. Run: QSTATE_ACVP_DIR=$OUT cargo test --release --test acvp -- --nocapture"
