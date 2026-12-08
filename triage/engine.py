"""Scoring, incident grouping and High / Medium / Low tiering for any parsed log.

Per line we combine three signals:
  1. Rules   - security / reliability triggers (rules.py), e.g. failed password, kernel panic.
  2. Level   - the severity the system itself wrote (ERROR, FATAL, WARN, HTTP 5xx ...).
  3. Anomaly - an Isolation Forest fitted on the uploaded file itself (unsupervised, so it works
               on any log type with no labels). Features: how rare the message template is, how
               bursty it is, whether it's the first time a source IP / process is seen, length
               and level. It finds what is *unusual*; rules say how *bad* it is.

Lines are then grouped into incidents (same source IP for security events, same message
template otherwise), escalated by volume and correlation (e.g. a successful login from an IP
that just failed 50 times), and tiered.
"""
from __future__ import annotations

import re

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from .rules import SECURITY_CATEGORIES, level_points, match_rules

HIGH_CUT, MEDIUM_CUT = 70, 40
TIER_ORDER = {"High": 0, "Medium": 1, "Low": 2}

_MASKS = [
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<UUID>"),
    (re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?![\d.])"), "<IP>"),
    (re.compile(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", re.I), "<MAC>"),
    (re.compile(r"\b0x[0-9a-f]+\b|\b[0-9a-f]{12,}\b", re.I), "<HEX>"),
    (re.compile(r"blk_-?\d+"), "<BLK>"),
    (re.compile(r"(?:/[\w.\-]+){2,}/?"), "<PATH>"),
    (re.compile(r"(?<=[=: ])[\w.\-]+@[\w.\-]+"), "<EMAIL>"),
    (re.compile(r"\b(?:user|for|from|by) (?!invalid\b)(?!illegal\b)[A-Za-z][\w.\-]{0,31}\b"), lambda m: m.group(0).split()[0] + " <USER>"),
    (re.compile(r"\b\d+(?:\.\d+)?\b"), "<NUM>"),
    (re.compile(r"\s+"), " "),
]


def template_of(msg: str) -> str:
    t = msg if isinstance(msg, str) else ""
    for rx, rep in _MASKS:
        t = rx.sub(rep, t)
    return t.strip()[:240]


def _anomaly_scores(df: pd.DataFrame, seed: int = 42) -> np.ndarray:
    """Isolation Forest on per-file structural features. Returns percentile (0..1, 1 = most unusual)."""
    n = len(df)
    if n < 20:
        return np.zeros(n)
    tcount = df.groupby("template")["template"].transform("size")
    feats = pd.DataFrame({
        "template_rarity": -np.log10(tcount / n),
        "proc_template_rarity": -np.log10(df.groupby(["process_k", "template"])["template"].transform("size") / n),
        "level_pts": df["level_pts"],
        "msg_len": np.log1p(df["message"].str.len().fillna(0)),
        "n_numbers": df["message"].str.count(r"\d+").fillna(0).clip(0, 50),
    })
    if df["timestamp"].notna().mean() > 0.5:
        minute = df["timestamp"].dt.floor("min").astype("int64")
        feats["burst"] = np.log1p(df.assign(_m=minute).groupby(["template", "_m"])["template"].transform("size"))
        gap = df["timestamp"].sort_values().diff().dt.total_seconds().reindex(df.index).fillna(0).clip(lower=0)
        feats["gap_after_quiet"] = np.log1p(gap)
    if df["src_ip"].notna().any():
        first = ~df["src_ip"].duplicated() & df["src_ip"].notna()
        feats["new_ip"] = first.astype(int)
        feats["ip_volume"] = np.log1p(df.groupby("src_ip")["src_ip"].transform("size").fillna(0))
    if df["process_k"].nunique() > 1:
        feats["process_rarity"] = -np.log10(df.groupby("process_k")["process_k"].transform("size") / n)
    x = feats.replace([np.inf, -np.inf], 0).fillna(0).to_numpy(float)
    x = (x - x.mean(0)) / np.where(x.std(0) == 0, 1, x.std(0))
    iso = IsolationForest(n_estimators=200, max_samples=min(256, n), random_state=seed, n_jobs=-1).fit(x)
    raw = -iso.decision_function(x)
    return pd.Series(raw).rank(pct=True).to_numpy()


def score_lines(df: pd.DataFrame, seed: int = 42) -> pd.DataFrame:
    df = df.copy().reset_index(drop=True)
    df["message"] = df["message"].fillna("").astype(str)
    df["template"] = df["message"].map(template_of)
    df["process_k"] = df["process"].fillna("-").astype(str).str.replace(r"\[\d+\]", "", regex=True)
    df["level_pts"] = df["level"].map(level_points)

    # Rules are evaluated once per distinct message+process (big speed-up on repetitive logs)
    key = df["process_k"] + " " + df["message"]
    cache = {}
    rule_pts, cats, reasons, rule_ids = [], [], [], []
    for k in key:
        if k not in cache:
            hits = match_rules(k)
            cache[k] = (hits[0].points if hits else 0, hits[0].category if hits else "",
                        [h.reason for h in hits[:3]], [h.rid for h in hits])
        p, c, r, ids = cache[k]
        rule_pts.append(p); cats.append(c); reasons.append(r); rule_ids.append(ids)
    df["rule_pts"], df["category"], df["rule_reasons"], df["rule_ids"] = rule_pts, cats, reasons, rule_ids

    df["anomaly"] = _anomaly_scores(df, seed)
    base = np.maximum(df["rule_pts"], df["level_pts"])
    # Anomaly can add up to 15 points: lifts unusual lines into review, but can't make a benign line High alone
    bonus = np.where(df["anomaly"] >= 0.95, 15 * (df["anomaly"] - 0.95) / 0.05, 0)
    # Full bonus only for rare message patterns; common patterns that are odd in timing/source get less
    tfrac = df.groupby("template")["template"].transform("size") / len(df)
    bonus = bonus * np.where(tfrac <= 0.01, 1.0, 0.4)
    df["line_score"] = np.clip(base + bonus, 0, 100).round(1)
    return df


def _fmt_ts(t):
    return "" if pd.isna(t) else pd.Timestamp(t).strftime("%Y-%m-%d %H:%M:%S")


def build_incidents(df: pd.DataFrame) -> pd.DataFrame:
    """Group scored lines into incidents and tier them."""
    sec = df["category"].isin(SECURITY_CATEGORIES) & df["src_ip"].notna()
    df = df.assign(group=np.where(sec, df["category"] + "|ip:" + df["src_ip"].astype(str),
                                  "tpl:" + df["process_k"] + "|" + df["template"]))
    fails = df[df["category"] == "auth_fail"]
    has_time = df["timestamp"].notna().mean() > 0.5
    WINDOW = pd.Timedelta(minutes=10)

    def max_in_window(ts: pd.Series) -> int:
        """Largest number of events inside any 10-minute window (falls back to the total)."""
        ts = ts.dropna().sort_values().to_numpy()
        if not has_time or len(ts) == 0:
            return len(ts)
        j, best = 0, 1
        for i in range(len(ts)):
            while ts[i] - ts[j] > WINDOW:
                j += 1
            best = max(best, i - j + 1)
        return best

    def fails_before(ip, when) -> int:
        f = fails[fails["src_ip"] == ip]
        if not has_time or pd.isna(when):
            return len(f)
        return int(((f["timestamp"] <= when) & (f["timestamp"] >= when - pd.Timedelta(minutes=30))).sum())

    out = []
    for g, d in df.groupby("group", sort=False):
        top = d.loc[d["line_score"].idxmax()]
        score = float(d["line_score"].max())
        reasons = list(dict.fromkeys(r for rs in d["rule_reasons"] for r in rs))[:4]
        if top["level_pts"] >= 40 and not reasons:
            reasons.append(f"Logged at {str(top['level']).upper()} level")
        n = len(d)
        cat = top["category"] or ("app_error" if top["level_pts"] >= 40 else "")
        ip = top["src_ip"] if g.split("|")[0] in SECURITY_CATEGORIES else None
        users = sorted({u for u in d["user"].dropna().astype(str) if u not in ("", "None", "nan", "-")})

        # ---- escalation by volume / correlation
        if cat == "auth_fail" and n >= 5:
            burst = max_in_window(d["timestamp"])
            where = f"from {ip}" if ip else (f"on {top['host']}" if isinstance(top["host"], str) else "")
            if burst >= 10:
                score = max(score + 25, 75 if burst >= 20 else 60)
                reasons.insert(0, f"{n} failed logins {where} (up to {burst} within 10 min) - brute force")
                if len(users) >= 3:
                    score += 10
                    reasons.insert(1, f"{len(users)} different usernames tried (password spraying / user enumeration)")
            elif burst >= 5:
                score += 15
                reasons.insert(0, f"{n} failed logins {where} ({burst} within 10 min) - repeated")
            else:
                score += 5
                reasons.insert(0, f"{n} failed logins {where}, spread out over time (likely typos)")
        if cat == "auth_success" and ip is not None and len(fails):
            ok = d[d["category"] == "auth_success"]
            worst = max((fails_before(ip, w) for w in ok["timestamp"]), default=0) if len(ok) else 0
            if worst >= 10:
                score = max(score, 90)
                reasons.insert(0, f"Successful login from {ip} right after {worst} failed attempts (30 min) - possible compromised account")
            elif worst >= 5:
                score = max(score, 55)
                reasons.insert(0, f"Successful login from {ip} shortly after {worst} failed attempts")
        if cat == "web_scan":
            paths = d["message"].str.split(" ").str[1].nunique()
            if paths >= 10:
                score += 25
                reasons.insert(0, f"{paths} distinct probe/4xx URLs from {ip} - automated scanning")
        if cat == "web_attack" and n >= 3:
            score += 10
            reasons.insert(0, f"{n} exploit-pattern requests from {ip}")
        if cat in ("system_failure", "availability", "app_error", "cluster_fail") and n >= 20 and score >= 40:
            score += 5
            reasons.append(f"Recurring: {n} occurrences")
        anomaly = float(d["anomaly"].max())
        if anomaly >= 0.95 and d["template"].iloc[0] and (df["template"] == top["template"]).sum() <= 3:
            reasons.append("Statistically unusual: rare message pattern for this log")
        elif anomaly >= 0.95:
            reasons.append("Statistically unusual: odd timing / volume / source")
        if not reasons:
            reasons = ["Routine activity"]
        score = min(score, 100.0)
        tier = "High" if score >= HIGH_CUT else "Medium" if score >= MEDIUM_CUT else "Low"
        out.append({
            "tier": tier, "score": round(score, 1), "category": (cat or "routine").replace("_", " "),
            "summary": _summary(top, cat, ip, n), "count": n,
            "first_seen": _fmt_ts(d["timestamp"].min()), "last_seen": _fmt_ts(d["timestamp"].max()),
            "source_ip": ip or "", "host": "" if pd.isna(top["host"]) else str(top["host"]),
            "process": top["process_k"], "users": ", ".join(users[:5]), "why": "; ".join(reasons),
            "anomaly_pct": round(anomaly * 100), "example": top["raw"][:400],
            "line_numbers": d["line_no"].tolist(),
        })
    inc = pd.DataFrame(out)
    if inc.empty:
        return inc
    inc["_t"] = inc["tier"].map(TIER_ORDER)
    inc = inc.sort_values(["_t", "score", "count"], ascending=[True, False, False]).drop(columns="_t").reset_index(drop=True)
    inc.insert(0, "rank", np.arange(1, len(inc) + 1))
    return inc


_CAT_TITLES = {
    "auth_fail": "Failed logins", "auth_attack": "Login attack", "auth_success": "Login", "privilege": "Privileged command",
    "account_change": "Account change", "tampering": "Log / audit tampering", "persistence": "Persistence",
    "execution": "Suspicious command", "network": "Network", "web_attack": "Web attack", "web_scan": "Web scanning",
    "system_failure": "System failure", "system_health": "Hardware health", "availability": "Service availability",
    "app_error": "Application error", "access": "Access denied",
}


def _summary(top, cat, ip, n):
    title = _CAT_TITLES.get(cat, "Event")
    src = f" from {ip}" if ip else (f" on {top['host']}" if isinstance(top["host"], str) and top["host"] else "")
    who = f" [{top['process_k']}]" if top["process_k"] not in ("-", "", None) else ""
    msg = top["message"][:140]
    return f"{title}{src}{who}: {msg}" + (f"  (x{n})" if n > 1 else "")


def triage(parsed: pd.DataFrame, seed: int = 42):
    lines = score_lines(parsed, seed)
    incidents = build_incidents(lines)
    return lines, incidents
