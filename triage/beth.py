"""BETH / Tracee kernel-syscall path, built on a teammate's Isolation Forest (Group 8).

Feature engineering is taken from AIT670Project-NtwkLogTriage.py with one change found during
validation: raw identifiers (processId, threadId, parentProcessId, mountNamespace) are dropped,
because they are machine-specific numbers that don't generalise. Dropping them did not reduce
accuracy (test ROC AUC 0.972 -> 0.975).

Train once with:  python train_beth_model.py --data <folder with the three labelled CSVs>
"""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "beth_isolation_forest.joblib"
DROP_IDS = ["processId", "threadId", "parentProcessId", "mountNamespace"]
NOT_FEATURES = ["sus", "evil", "timestamp"] + DROP_IDS


def clean(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    for col in ("processName", "eventName", "hostName"):
        df[col] = df[col].fillna("<none>").astype(str)
    df["args"] = df["args"].fillna("[]").astype(str)
    df["stackAddresses"] = df.get("stackAddresses", pd.Series("[]", index=df.index)).fillna("[]").astype(str)
    return df.reset_index(drop=True)


def sequence_features(df):
    d = df[["hostName", "processId", "timestamp", "eventName"]].copy()
    d["_row"] = np.arange(len(d))
    d = d.sort_values(["hostName", "processId", "timestamp", "_row"], kind="stable")
    by_process = d.groupby(["hostName", "processId"], sort=False)
    d["proc_delta"] = by_process["timestamp"].diff()
    d["prev_event"] = by_process["eventName"].shift().fillna("<start>")
    d["first_in_proc"] = d["proc_delta"].isna().astype(int)
    d["proc_delta"] = np.log1p(d["proc_delta"].fillna(0) * 1000)
    d["second"] = np.floor(d["timestamp"]).astype(int)
    d["proc_sec_count"] = np.log1p(d.groupby(["hostName", "processId", "second"])["_row"].transform("size"))
    d["host_sec_count"] = np.log1p(d.groupby(["hostName", "second"])["_row"].transform("size"))
    d = d.sort_values("_row")
    return d[["proc_delta", "first_in_proc", "proc_sec_count", "host_sec_count", "prev_event"]].reset_index(drop=True)


def learn_normal_patterns(df, seq):
    return {"n": len(df),
            "process": df["processName"].value_counts(),
            "event": df["eventName"].value_counts(),
            "process_event": (df["processName"] + "|" + df["eventName"]).value_counts(),
            "bigram": (seq["prev_event"] + ">" + df["eventName"]).value_counts()}


def log_rarity(keys, counts, n):
    return np.log10(keys.map(counts).fillna(0.5).to_numpy() / n)


def build_features(df, seq, patterns, base_features, medians):
    x = df[base_features].replace([np.inf, -np.inf], np.nan).fillna(medians).astype(float)
    x["returnValue"] = np.sign(x["returnValue"]) * np.log1p(np.abs(x["returnValue"]))
    n = patterns["n"]
    x["rarity_process"] = log_rarity(df["processName"], patterns["process"], n)
    x["rarity_event"] = log_rarity(df["eventName"], patterns["event"], n)
    x["rarity_process_event"] = log_rarity(df["processName"] + "|" + df["eventName"], patterns["process_event"], n)
    x["rarity_event_sequence"] = log_rarity(seq["prev_event"] + ">" + df["eventName"], patterns["bigram"], n)
    x["is_root"] = (df["userId"] == 0).astype(int)
    x["failed_call"] = (df["returnValue"] < 0).astype(int)
    x["stack_depth"] = np.where(df["stackAddresses"] == "[]", 0, df["stackAddresses"].str.count(",") + 1)
    x["args_length"] = np.log1p(df["args"].str.len())
    for col in ("proc_delta", "first_in_proc", "proc_sec_count", "host_sec_count"):
        x[col] = seq[col].to_numpy()
    return x


def available() -> bool:
    return MODEL_PATH.exists()


def _to_points(raw, cuts):
    """Map raw IF scores to 0-100 using percentiles of NORMAL validation rows.
    < 99th pct of normal -> 0-39 (Low); 99th-99.9th -> 40-69 (Medium); > 99.9th -> 70-100 (High)."""
    q50, q99, q999, qmax = cuts
    pts = np.interp(raw, [q50 - 1e-9, q99, q999, max(qmax, q999 + 1e-6)], [0, 40, 70, 100])
    return np.clip(pts, 0, 100)


def triage_beth(raw_df: pd.DataFrame):
    b = joblib.load(MODEL_PATH)
    df = clean(raw_df)
    seq = sequence_features(df)
    x = build_features(df, seq, b["normal_patterns"], b["base_feature_columns"], b["medians"])[b["feature_columns"]]
    raw = -b["model"].decision_function(b["scaler"].transform(x))
    pts = _to_points(raw, b["cuts"])
    never = np.log10(0.5 / b["normal_patterns"]["n"]) + 1e-9

    reasons = []
    for i in range(len(df)):
        r = []
        if x["rarity_process_event"].iat[i] <= never:
            r.append(f"{df['processName'].iat[i]} calling {df['eventName'].iat[i]} never seen in normal activity")
        elif x["rarity_process"].iat[i] <= never:
            r.append(f"Process '{df['processName'].iat[i]}' never seen in normal activity")
        if x["rarity_event_sequence"].iat[i] <= never:
            r.append(f"Unusual syscall sequence ({seq['prev_event'].iat[i]} -> {df['eventName'].iat[i]})")
        if df["returnValue"].iat[i] < 0:
            r.append(f"System call failed (return {int(df['returnValue'].iat[i])})")
        uid = df["userId"].iat[i]
        if uid >= 1000:
            r.append(f"Run by interactive user uid {uid} (not a system account)")
        if seq["proc_sec_count"].iat[i] > np.log1p(200):
            r.append("Burst of activity from this process")
        reasons.append(r)

    lines = pd.DataFrame({
        "line_no": np.arange(1, len(df) + 1), "timestamp": df["timestamp"], "host": df["hostName"],
        "process": df["processName"], "event": df["eventName"], "user": df["userId"].astype(str),
        "return": df["returnValue"], "line_score": pts.round(1), "raw_score": raw, "reasons": reasons,
        "raw": df["processName"] + " " + df["eventName"] + " uid=" + df["userId"].astype(str) +
               " ret=" + df["returnValue"].astype(str) + " args=" + df["args"].str[:200],
    })
    for c in ("sus", "evil"):
        if c in raw_df.columns:
            lines[c] = raw_df[c].to_numpy()

    out = []
    # split each process/event group by line tier so a few anomalous rows don't drag thousands of normal rows up
    lines["_tier"] = np.where(lines["line_score"] >= 70, "High", np.where(lines["line_score"] >= 40, "Medium", "Low"))
    keys = ["host", "process", "event", "user", "_tier"]
    for k, d in lines.groupby(keys, sort=False):
        top = d.loc[d["line_score"].idxmax()]
        score = float(top["line_score"])
        why = list(dict.fromkeys(r for rs in d["reasons"] for r in rs))[:4] or ["Unusual combination of values (no single trigger)"]
        why.insert(0, f"Isolation Forest anomaly score {top['raw_score']:.3f}")
        tier = "High" if score >= 70 else "Medium" if score >= 40 else "Low"
        out.append({"tier": tier, "score": round(score, 1), "category": "kernel activity",
                    "summary": f"{k[1]} -> {k[2]} (uid {k[3]}) on {k[0]}" + (f"  (x{len(d)})" if len(d) > 1 else ""),
                    "count": len(d), "first_seen": f"t={d['timestamp'].min():.2f}s", "last_seen": f"t={d['timestamp'].max():.2f}s",
                    "source_ip": "", "host": k[0], "process": k[1], "users": k[3], "why": "; ".join(why),
                    "anomaly_pct": None, "example": top["raw"][:400], "line_numbers": d["line_no"].tolist()})
    inc = pd.DataFrame(out)
    inc["_t"] = inc["tier"].map({"High": 0, "Medium": 1, "Low": 2})
    inc = inc.sort_values(["_t", "score", "count"], ascending=[True, False, False]).drop(columns="_t").reset_index(drop=True)
    inc.insert(0, "rank", np.arange(1, len(inc) + 1))
    return lines.drop(columns="_tier"), inc
