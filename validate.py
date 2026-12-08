"""Validation across every sample log. Writes validation/validation_results.md and .csv.

Checks (the Loghub logs are unlabeled, so mostly sanity checks):
  1. Runs at all: detected format, % of lines parsed, runtime.
  2. Tier distribution: incidents and lines per tier (a useful triage tool keeps High small).
  3. Keyword agreement: are lines with strong severity words (FATAL, ERROR, failed, denied, ...)
     ranked higher than lines without them? (Partly circular since rules use such words.)
  4. Stability: rerun with 5 different random seeds; how much do the top-10 incidents change?
  5. Label check where labels happen to exist: BGL and Thunderbird mark alert lines, BETH marks
     suspicious syscalls. Precision = share of lines in High incidents that are real alerts.
  6. Ground truth for the two synthetic attack demos: is every attack step found and tiered High/Medium?
  7. Robustness: empty, binary, garbage and very large inputs don't crash.
"""
import re
import sys
import time
import warnings
from pathlib import Path

import numpy as np
import pandas as pd

warnings.filterwarnings("ignore")
sys.path.insert(0, str(Path(__file__).parent))
from triage import analyze  # noqa: E402

ROOT = Path(__file__).parent
SAMPLES = ROOT / "samples"
OUT = ROOT / "validation"
OUT.mkdir(exist_ok=True)
KW = re.compile(r"fatal|panic|critical|error|fail|exception|denied|refused|break-in|invalid user|corrupt", re.I)


def line_tiers(lines, inc):
    m = {ln: t for t, nums in inc[["tier", "line_numbers"]].itertuples(index=False) for ln in nums}
    return lines["line_no"].map(m)


rows, label_rows, tops = [], [], {}
for f in sorted(p for p in SAMPLES.iterdir() if p.suffix != ".md"):
    data = f.read_bytes()
    t0 = time.time()
    lines, inc, info = analyze(f.name, data)
    dt = time.time() - t0
    lt = line_tiers(lines, inc)
    flagged = lt.isin(["High", "Medium"])
    text = lines["raw"].astype(str)
    kw = text.str.contains(KW)
    # stability across seeds (BETH model is fixed, so only text logs)
    if info["format"] != "beth":
        top_sets, scores = [], []
        for seed in (1, 2, 3, 4, 5):
            _, inc_s, _ = analyze(f.name, data, seed=seed)
            top_sets.append(set(inc_s["summary"].head(10)))
            k = inc_s["summary"] + "|" + inc_s["first_seen"].astype(str) + "|" + inc_s["line_numbers"].str[0].astype(str)
            scores.append(pd.Series(inc_s["score"].to_numpy(), index=k).groupby(level=0).max())
        jac = min(len(a & b) / max(1, len(a | b)) for a in top_sets for b in top_sets)
        s = pd.concat(scores, axis=1).dropna()
        tier_flip = (s.apply(lambda c: pd.cut(c, [-1, 39.999, 69.999, 101], labels=False)).nunique(axis=1) > 1).mean()
    else:
        jac, tier_flip = 1.0, 0.0
    tc = inc["tier"].value_counts()
    rows.append({
        "file": f.name, "detected": info["system"], "parsed_%": round(100 * info["match_rate"]),
        "lines": len(lines), "incidents": len(inc),
        "High": int(tc.get("High", 0)), "Medium": int(tc.get("Medium", 0)), "Low": int(tc.get("Low", 0)),
        "lines_in_High_%": round(100 * (lt == "High").mean(), 1),
        "kw_lines_flagged_%": round(100 * flagged[kw].mean(), 1) if kw.any() else None,
        "other_lines_flagged_%": round(100 * flagged[~kw].mean(), 1) if (~kw).any() else None,
        "top10_overlap_min": round(jac, 2), "incidents_changing_tier_%": round(100 * tier_flip, 1),
        "seconds": round(dt, 2),
    })
    tops[f.name] = inc.head(5)[["tier", "score", "count", "summary", "why"]]

    # label checks
    lab = None
    if info["format"] in ("bgl", "thunderbird"):
        lab = lines["label"].notna() & lines["label"].astype(str).ne("-")
    elif info["format"] == "beth" and "sus" in lines:
        lab = lines["sus"].astype(int).eq(1)
    if lab is not None and lab.any():
        label_rows.append({
            "file": f.name, "alert_rate_%": round(100 * lab.mean(), 2),
            "precision_High_%": round(100 * lab[lt == "High"].mean(), 1) if (lt == "High").any() else None,
            "precision_High+Med_%": round(100 * lab[flagged].mean(), 1) if flagged.any() else None,
            "recall_High+Med_%": round(100 * flagged[lab].mean(), 1) if lab.any() else None,
            "false_alarm_rate_%": round(100 * flagged[~lab].mean(), 1),
        })
    print(f"{f.name:28s} {info['format']:13s} {len(lines):6d} lines {dt:5.1f}s")

res = pd.DataFrame(rows)
labs = pd.DataFrame(label_rows)

# ---- ground truth for synthetic demos
truth = {
    "demo_auth.log": [("brute force 203.0.113.45", r"Failed logins from 203\.0\.113\.45"),
                      ("login after brute force", r"Login from 203\.0\.113\.45"),
                      ("sudo curl | sh", r"Suspicious command"), ("new UID 0 user", r"useradd"),
                      ("added to sudo group", r"usermod"), ("root crontab replaced", r"crontab")],
    "demo_windows_security.csv": [("password spray 198.51.100.23", r"Failed logins from 198\.51\.100\.23"),
                                  ("logon after spray", r"Login from 198\.51\.100\.23"),
                                  ("encoded PowerShell", r"Suspicious command"), ("account created 4720", r"EventID 4720"),
                                  ("added to Administrators 4732", r"EventID 4732"), ("service installed 7045", r"EventID 7045"),
                                  ("audit log cleared 1102", r"EventID 1102")],
}
gt_rows = []
for fname, steps in truth.items():
    _, inc, _ = analyze(fname, (SAMPLES / fname).read_bytes())
    for step, pat in steps:
        hit = inc[inc["summary"].str.contains(pat)]
        gt_rows.append({"file": fname, "attack step": step, "found": not hit.empty,
                        "tier": hit["tier"].iloc[0] if len(hit) else "-", "rank": int(hit["rank"].iloc[0]) if len(hit) else None,
                        "of incidents": len(inc)})
    benign = inc[~inc["summary"].str.contains("|".join(p for _, p in steps))]
    gt_rows.append({"file": fname, "attack step": "(benign incidents tiered High)", "found": None,
                    "tier": int((benign["tier"] == "High").sum()), "rank": None, "of incidents": len(benign)})
gt = pd.DataFrame(gt_rows)

# ---- robustness
rob = []
big = (SAMPLES / "OpenSSH_2k.log").read_bytes() * 25
for name, data in [("empty.log", b""), ("binary.bin", bytes(range(256)) * 50), ("garbage.txt", b"hello world\nfoo bar baz\n" * 200),
                   ("OpenSSH x25 (50k lines)", big)]:
    t0 = time.time()
    try:
        l, i, info = analyze(name, data)
        rob.append({"input": name, "result": f"ok - {len(l)} lines, {len(i)} incidents ({info['format']})", "seconds": round(time.time() - t0, 2)})
    except Exception as e:
        rob.append({"input": name, "result": f"handled - shows message: {e}", "seconds": round(time.time() - t0, 2)})
rob = pd.DataFrame(rob)

res.to_csv(OUT / "validation_results.csv", index=False)
with open(OUT / "validation_results.md", "w") as fh:
    fh.write("# Validation results\n\nGenerated by `python validate.py`.\n\n## Per dataset\n\n")
    fh.write(res.to_markdown(index=False))
    fh.write("\n\n`kw_lines_flagged_%` vs `other_lines_flagged_%`: share of lines with / without strong severity words that end up "
             "in High or Medium incidents. `top10_overlap_min`: worst Jaccard overlap of the top-10 incidents across 5 random seeds. "
             "`incidents_changing_tier_%`: incidents whose tier differs between seeds.\n\n")
    fh.write("## Label check (only datasets that ship labels)\n\n" + labs.to_markdown(index=False) + "\n\n")
    fh.write("## Synthetic attack demos (known ground truth)\n\n" + gt.to_markdown(index=False) + "\n\n")
    fh.write("## Robustness\n\n" + rob.to_markdown(index=False) + "\n\n## Top 5 incidents per dataset\n\n")
    for name, t in tops.items():
        t = t.assign(summary=t["summary"].str[:110], why=t["why"].str[:150])
        fh.write(f"### {name}\n\n" + t.to_markdown(index=False) + "\n\n")
print(res.to_string(index=False))
print(labs.to_string(index=False))
print(gt.to_string(index=False))
print(rob.to_string(index=False))
