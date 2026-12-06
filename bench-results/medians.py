"""Print a markdown table of criterion medians; optionally snapshot criterion's JSON into the repo.

Usage: python bench-results/medians.py [--snapshot DEST] <dir> <group> [<group> ...]

<dir> is either criterion's output directory (<cargo target dir>/criterion, which the next
`cargo bench` of the same benchmark overwrites) or a snapshot made earlier with --snapshot (same
layout; the recorded one is bench-results/criterion-2026-12-05/). For every benchmark under each
group the script reads new/estimates.json, new/benchmark.json and new/sample.json. With
--snapshot DEST it also copies those three files to DEST/<same relative path>, so the table can be
regenerated later without the target directory.

Times are criterion's median point estimate with the 95% bootstrap interval of the median. The
console lines in the raw .txt logs print a different estimator (criterion's slope estimate for
linear sampling, its mean for flat sampling) with that estimator's interval, so the two do not
match digit for digit; both come from the same samples.
"""
import json, os, re, shutil, sys

args = sys.argv[1:]
snapshot = None
if len(args) >= 2 and args[0] == "--snapshot":
    snapshot, args = args[1], args[2:]
if len(args) < 2:
    sys.exit(__doc__)
root, groups = args[0], args[1:]
FILES = ("estimates.json", "benchmark.json", "sample.json")

def fmt(ns):
    if ns >= 1e9: return f"{ns/1e9:.3f} s"
    if ns >= 1e6: return f"{ns/1e6:.2f} ms"
    if ns >= 1e3: return f"{ns/1e3:.2f} µs"
    return f"{ns:.1f} ns"

def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)

print("| benchmark | median | 95% CI of median | samples |")
print("|---|---|---|---|")
for g in groups:
    rows = []
    gdir = os.path.join(root, g)
    if not os.path.isdir(gdir):
        sys.exit(f"no such group directory: {gdir}")
    for dirpath, dirnames, filenames in os.walk(gdir):
        if os.path.basename(dirpath) == "new" and all(f in filenames for f in FILES):
            est = load(os.path.join(dirpath, "estimates.json"))
            bench = load(os.path.join(dirpath, "benchmark.json"))
            sample = load(os.path.join(dirpath, "sample.json"))
            if snapshot:
                dest = os.path.join(snapshot, os.path.relpath(dirpath, root))
                os.makedirs(dest, exist_ok=True)
                for f in FILES:
                    shutil.copyfile(os.path.join(dirpath, f), os.path.join(dest, f))
            m = est["median"]
            ci = m["confidence_interval"]
            thr = bench.get("throughput")
            extra = ""
            if thr and "Elements" in thr:
                extra = f" ({thr['Elements'] / (m['point_estimate'] / 1e9):,.1f} elem/s)"
            if thr and "Bytes" in thr:
                extra = f" ({thr['Bytes'] / (m['point_estimate'] / 1e9) / 2**20:,.1f} MiB/s)"
            rows.append((bench["full_id"], fmt(m["point_estimate"]) + extra,
                         f"{fmt(ci['lower_bound'])} .. {fmt(ci['upper_bound'])}", len(sample["iters"])))
    natural = lambda r: [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", r[0])]
    for r in sorted(rows, key=natural):
        print(f"| `{r[0]}` | {r[1]} | {r[2]} | {r[3]} |")
