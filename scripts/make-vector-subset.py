#!/usr/bin/env python3
"""Build the vendored NIST ACVP vector subset in tests/vectors/ from full ACVP-Server files.

Usage:
    python scripts/make-vector-subset.py <full-dir> <out-dir>

<full-dir> holds the original files as downloaded by scripts/fetch-vectors.(sh|ps1), one directory per
ACVP test set (e.g. ML-DSA-sigGen-FIPS204/prompt.json). <out-dir> is normally tests/vectors.

Selection rules (also written to tests/vectors/MANIFEST.md):
  * every file: drop test groups with "preHash": "preHash" (HashML-DSA / HashSLH-DSA). Neither
    ml-dsa 0.1.2 nor slh-dsa 0.2.0 implements the pre-hash variants and qstate never uses them.
  * ML-DSA keyGen, sigGen, sigVer and SLH-DSA keyGen: every remaining test case.
  * SLH-DSA sigGen: the first 2 test cases (file order) of every remaining group.
  * SLH-DSA sigVer: per remaining group, the first test case of each distinct "reason" listed in
    internalProjection.json (one valid signature plus one case of each failure kind).
Output files are compact JSON (same ACVP schema as the originals, so the same test code reads the
full files), gzip-compressed with mtime 0 so the bytes are reproducible.
"""
import gzip
import hashlib
import io
import json
import os
import sys

SETS = [
    "ML-DSA-keyGen-FIPS204",
    "ML-DSA-sigGen-FIPS204",
    "ML-DSA-sigVer-FIPS204",
    "SLH-DSA-keyGen-FIPS205",
    "SLH-DSA-sigGen-FIPS205",
    "SLH-DSA-sigVer-FIPS205",
]


def load(path):
    with open(path, "rb") as f:
        return json.loads(f.read())


def keep_ids(name, prompt, full_dir):
    """Return {tgId: [tcId, ...]} of the test cases to keep."""
    reasons = {}
    if name == "SLH-DSA-sigVer-FIPS205":
        ip = load(os.path.join(full_dir, name, "internalProjection.json"))
        for g in ip["testGroups"]:
            for t in g["tests"]:
                reasons[t["tcId"]] = t["reason"]
    out = {}
    for g in prompt["testGroups"]:
        if g.get("preHash") == "preHash":
            continue
        ids = [t["tcId"] for t in g["tests"]]
        if name == "SLH-DSA-sigGen-FIPS205":
            ids = ids[:2]
        elif name == "SLH-DSA-sigVer-FIPS205":
            seen, picked = set(), []
            for i in ids:
                r = reasons[i]
                if r not in seen:
                    seen.add(r)
                    picked.append(i)
            ids = picked
        out[g["tgId"]] = ids
    return out


def filtered(doc, keep):
    doc = dict(doc)
    groups = []
    for g in doc["testGroups"]:
        if g["tgId"] not in keep:
            continue
        wanted = set(keep[g["tgId"]])
        g = dict(g)
        g["tests"] = [t for t in g["tests"] if t["tcId"] in wanted]
        groups.append(g)
    doc["testGroups"] = groups
    return doc


def gz_bytes(obj):
    raw = json.dumps(obj, separators=(",", ":"), sort_keys=False).encode()
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0, compresslevel=9) as z:
        z.write(raw)
    return buf.getvalue()


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    full_dir, out_dir = sys.argv[1], sys.argv[2]
    summary = []
    for name in SETS:
        prompt = load(os.path.join(full_dir, name, "prompt.json"))
        expected = load(os.path.join(full_dir, name, "expectedResults.json"))
        keep = keep_ids(name, prompt, full_dir)
        os.makedirs(os.path.join(out_dir, name), exist_ok=True)
        total_full = sum(len(g["tests"]) for g in prompt["testGroups"])
        total_kept = sum(len(v) for v in keep.values())
        for fname, doc in (("prompt.json", prompt), ("expectedResults.json", expected)):
            data = gz_bytes(filtered(doc, keep))
            path = os.path.join(out_dir, name, fname + ".gz")
            with open(path, "wb") as f:
                f.write(data)
            summary.append((name, fname + ".gz", len(data), hashlib.sha256(data).hexdigest()))
        print(f"{name}: kept {total_kept} of {total_full} test cases in {len(keep)} groups")
    for name, fname, size, digest in summary:
        print(f"  {name}/{fname} {size} bytes sha256 {digest}")


if __name__ == "__main__":
    main()
