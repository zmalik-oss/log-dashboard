"""Log format detection and parsing.

Every input is turned into one DataFrame with a common schema:
    line_no, raw, timestamp, host, process, level, message, src_ip, user, label

Text logs are matched against a library of regexes for common systems. The format whose
regex matches the most of the first lines wins; anything unknown falls back to a generic
parser that still finds timestamps, levels and IPs. CSV / JSON-lines exports (for example
Windows Event Viewer exports) are mapped by column name.
"""
from __future__ import annotations

import io
import json
import re
from dataclasses import dataclass

import numpy as np
import pandas as pd

SCHEMA = ["line_no", "raw", "timestamp", "host", "process", "level", "message", "src_ip", "user", "label"]

IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
def first_ip(text):
    """First plausible IPv4 address (skips version strings such as 0.0.0.6 or 6.1.7601.2)."""
    if not isinstance(text, str):
        return None
    for m in IP_RE.finditer(text):
        parts = [int(x) for x in m.group(0).split(".")]
        pre = text[max(0, m.start() - 9):m.start()].lower()
        if parts[0] == 0 or max(parts) > 255 or "version" in pre or pre.endswith("v"):
            continue
        return m.group(0)
    return None


USER_RE = re.compile(r"(?:for (?:invalid user |illegal user )?|user[= ]|ruser=|logname=|USER=)([A-Za-z0-9_.\-$]{1,32})")
LEVEL_WORDS = r"EMERG|EMERGENCY|ALERT|CRIT|CRITICAL|FATAL|SEVERE|ERROR|ERR|FAILURE|WARN|WARNING|NOTICE|INFO|DEBUG|TRACE"
GENERIC_LEVEL_RE = re.compile(rf"(?<![A-Za-z])({LEVEL_WORDS})(?![A-Za-z])", re.I)
UPPER_LEVEL_RE = re.compile(rf"(?<![A-Za-z])({LEVEL_WORDS})(?![A-Za-z])")  # text logs: only shouted levels count
GENERIC_TS_RE = re.compile(
    r"(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?"
    r"|\w{3}\s+\d{1,2} \d\d:\d\d:\d\d"
    r"|\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d(?: [+-]\d{4})?)")


@dataclass
class Fmt:
    name: str
    system: str
    regex: re.Pattern
    ts_format: str | None = None   # strptime format for the 'ts' group; None = let pandas guess


def _r(p):
    return re.compile(p)


# Order matters only for ties; the best-matching format is chosen by match rate.
FORMATS = [
    Fmt("bgl", "BlueGene/L supercomputer (RAS)",
        _r(r"^(?P<label>\S+) (?P<epoch>\d{9,10}) \d{4}\.\d\d\.\d\d (?P<host>\S+) (?P<ts>\d{4}-\d\d-\d\d-\d\d\.\d\d\.\d\d\.\d+) \S+ "
           r"(?P<proc>RAS \S+|\S+ \S+) (?P<level>[A-Z]+) (?P<msg>.*)$"), "%Y-%m-%d-%H.%M.%S.%f"),
    Fmt("thunderbird", "Thunderbird supercomputer (syslog)",
        _r(r"^(?P<label>\S+) (?P<epoch>\d{9,10}) \d{4}\.\d\d\.\d\d (?P<host>\S+) (?P<ts>\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+ "
           r"(?P<proc>[^\[:\s]+(?:\([^)]*\))?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")),
    Fmt("syslog", "Linux / macOS syslog, auth.log, secure, OpenSSH",
        _r(r"^(?P<ts>\w{3}\s+\d{1,2} \d\d:\d\d:\d\d) (?P<host>\S+) (?P<proc>[^\[:]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"),
        "%b %d %H:%M:%S"),
    Fmt("syslog_iso", "Linux syslog / journald (ISO timestamps)",
        _r(r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?) (?P<host>\S+) "
           r"(?P<proc>[^\[:]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")),
    Fmt("hdfs", "Hadoop HDFS",
        _r(r"^(?P<ts>\d{6} \d{6}) (?P<pid>\d+) (?P<level>[A-Z]+) (?P<proc>[^:]+): (?P<msg>.*)$"), "%y%m%d %H%M%S"),
    Fmt("log4j", "Java log4j (Hadoop, YARN, MapReduce, Kafka)",
        _r(r"^(?P<ts>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d[,.]\d+) (?P<level>[A-Z]+)\s+\[(?P<thread>[^\]]*)\] (?P<proc>[^:]+): (?P<msg>.*)$")),
    Fmt("zookeeper", "Apache ZooKeeper",
        _r(r"^(?P<ts>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d[,.]\d+) - (?P<level>[A-Z]+)\s+\[(?P<proc>.*?)\] - (?P<msg>.*)$")),
    Fmt("spark", "Apache Spark",
        _r(r"^(?P<ts>\d\d/\d\d/\d\d \d\d:\d\d:\d\d) (?P<level>[A-Z]+) (?P<proc>[^:]+): (?P<msg>.*)$"), "%y/%m/%d %H:%M:%S"),
    Fmt("openstack", "OpenStack (nova, neutron, ...)",
        _r(r"^(?:\S+ )?(?P<ts>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+) (?P<pid>\d+) (?P<level>[A-Z]+) (?P<proc>\S+) (?P<msg>.*)$")),
    Fmt("python_logging", "Generic app log (timestamp level source: message)",
        _r(r"^(?P<ts>\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+\[?(?P<level>[A-Za-z]+)\]?\s+"
           r"(?P<proc>[^\s:]+):?\s+(?P<msg>.*)$")),
    Fmt("hpc", "HPC cluster events",
        _r(r"^(?P<logid>\d+) (?P<host>\S+) (?P<proc>\S+) (?P<state>\S+) (?P<epoch>\d{9,10}) (?P<flag>\d) (?P<msg>.*)$")),
    Fmt("windows_cbs", "Windows CBS / servicing log",
        _r(r"^(?P<ts>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d), (?P<level>\w+)\s+(?P<proc>\S+)?\s+(?P<msg>.*)$"), "%Y-%m-%d %H:%M:%S"),
    Fmt("android", "Android logcat",
        _r(r"^(?P<ts>\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\s+(?P<pid>\d+)\s+\d+ (?P<level>[VDIWEF]) (?P<proc>[^:]+?)\s*: (?P<msg>.*)$"),
        "%m-%d %H:%M:%S.%f"),
    Fmt("healthapp", "Mobile app (pipe-delimited)",
        _r(r"^(?P<ts>\d{8}-\d{1,2}:\d{1,2}:\d{1,2}:\d{1,3})\|(?P<proc>[^|]+)\|(?P<pid>\d+)\|(?P<msg>.*)$"), "%Y%m%d-%H:%M:%S:%f"),
    Fmt("proxifier", "Proxifier / proxy client",
        _r(r"^\[(?P<ts>\d\d\.\d\d \d\d:\d\d:\d\d)\] (?P<proc>\S+(?: \*64)?) - (?P<msg>.*)$"), "%m.%d %H:%M:%S"),
    Fmt("apache_error", "Apache / Nginx error log",
        _r(r"^\[(?P<ts>[^\]]+)\] \[(?:\w+:)?(?P<level>\w+)\](?: \[pid \d+(?::tid \d+)?\])?(?: \[client (?P<ip>[\d.:a-f]+)(?::\d+)?\])? ?(?P<msg>.*)$"),
        "%a %b %d %H:%M:%S %Y"),
    Fmt("web_access", "Apache / Nginx access log (common / combined)",
        _r(r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+|-)(?: (?P<path>\S+))?[^"]*" '
           r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'), "%d/%b/%Y:%H:%M:%S %z"),
]


def _naive(out: pd.Series) -> pd.Series:
    """Drop time zones (convert to UTC first) so every log can share one timeline."""
    try:
        if getattr(out.dt, "tz", None) is not None:
            return out.dt.tz_convert("UTC").dt.tz_localize(None)
    except (TypeError, AttributeError):
        pass
    return out


def _to_ts(series: pd.Series, fmt: Fmt | None) -> pd.Series:
    return _naive(_to_ts_raw(series, fmt))


def _to_ts_raw(series: pd.Series, fmt: Fmt | None) -> pd.Series:
    if fmt is not None and fmt.ts_format:
        out = pd.to_datetime(series, format=fmt.ts_format, errors="coerce")
        if out.notna().mean() > 0.5:
            if fmt.ts_format.startswith("%b") or fmt.ts_format.startswith("%m"):  # no year in the log
                # assume the current year; roll back a year for dates that would be in the future
                now = pd.Timestamp.now()
                out = out.apply(lambda t: t.replace(year=now.year) if pd.notna(t) else t)
                out = out.where(out <= now + pd.Timedelta(days=1), out - pd.DateOffset(years=1))
            return out
    with np.errstate(all="ignore"):
        try:
            out = pd.to_datetime(series, errors="coerce", format="mixed")
        except (TypeError, ValueError):
            out = pd.to_datetime(series, errors="coerce")
    try:
        out = out.dt.tz_localize(None)
    except (TypeError, AttributeError):
        pass
    return out


def detect_text_format(lines: list[str], sample: int = 300) -> tuple[Fmt | None, float]:
    probe = [l for l in lines[:sample * 3] if l.strip()][:sample]
    if not probe:
        return None, 0.0
    best, best_rate = None, 0.0
    for f in FORMATS:
        rate = sum(1 for l in probe if f.regex.match(l)) / len(probe)
        if rate > best_rate + 1e-9:
            best, best_rate = f, rate
    return (best, best_rate) if best_rate >= 0.6 else (None, best_rate)


def parse_text(lines: list[str]) -> tuple[pd.DataFrame, dict]:
    fmt, rate = detect_text_format(lines)
    rows = []
    for i, raw in enumerate(lines):
        raw = raw.rstrip("\r\n")
        if not raw.strip():
            continue
        m = fmt.regex.match(raw) if fmt else None
        g = m.groupdict() if m else {}
        msg = g.get("msg") or raw
        if fmt and fmt.name == "web_access" and m:
            msg = f'{g.get("method")} {g.get("path")} -> {g.get("status")}'
        if fmt and fmt.name == "hpc" and m:
            msg = f'{g.get("state")} {msg}'
        level = g.get("level")
        if not level:
            lm = UPPER_LEVEL_RE.search(raw[:200])
            level = lm.group(1) if lm else None
        ts = g.get("ts")
        if not ts and not g.get("epoch"):
            tm = GENERIC_TS_RE.search(raw[:80])
            ts = tm.group(1) if tm else None
        ipm = g.get("ip") or first_ip(msg)
        um = g.get("user") if g.get("user") not in (None, "-") else None
        if not um:
            u = USER_RE.search(msg)
            um = u.group(1) if u else None
        rows.append({"line_no": i + 1, "raw": raw, "ts_raw": ts, "epoch": g.get("epoch"),
                     "host": g.get("host"), "process": (g.get("proc") or "").strip() or None,
                     "level": level, "message": msg, "src_ip": ipm, "user": um,
                     "label": g.get("label"), "status": g.get("status")})
    df = pd.DataFrame(rows)
    if df.empty:
        return pd.DataFrame(columns=SCHEMA), {"format": "empty", "system": "-", "match_rate": 0}
    ts = _to_ts(df["ts_raw"], fmt) if df["ts_raw"].notna().any() else pd.Series(pd.NaT, index=df.index)
    if df["epoch"].notna().any():
        ts = ts.fillna(pd.to_datetime(pd.to_numeric(df["epoch"], errors="coerce"), unit="s"))
    df["timestamp"] = ts
    if fmt and fmt.name == "web_access":  # HTTP status is the severity signal for access logs
        st = pd.to_numeric(df["status"], errors="coerce")
        df["level"] = np.select([st >= 500, st >= 400], ["ERROR", "WARN"], "INFO")
    if fmt and fmt.name == "android":
        df["level"] = df["level"].map({"V": "TRACE", "D": "DEBUG", "I": "INFO", "W": "WARN", "E": "ERROR", "F": "FATAL"})
    info = {"format": fmt.name if fmt else "generic", "system": fmt.system if fmt else "Unrecognised text log (generic parser)",
            "match_rate": round(rate, 3)}
    return df.reindex(columns=SCHEMA + ["status"]), info


# ------------------------------------------------------------------ structured (CSV / JSON)
COLUMN_HINTS = {
    "message": ["message", "msg", "description", "details", "text", "log", "event", "content", "eventdata"],
    "level": ["level", "severity", "priority", "loglevel", "levelname", "keywords", "entrytype", "type"],
    "timestamp": ["timestamp", "time", "date and time", "datetime", "timecreated", "@timestamp", "date", "eventtime"],
    "host": ["host", "hostname", "computer", "machinename", "device", "computername"],
    "process": ["source", "process", "processname", "providername", "program", "app", "logger", "service", "task category"],
    "src_ip": ["ip", "ipaddress", "src_ip", "source_ip", "srcip", "client", "clientip", "sourceaddress"],
    "user": ["user", "username", "account", "targetusername", "subjectusername", "userid"],
    "event_id": ["event id", "eventid", "id", "event_id"],
}


def _pick(cols: list[str], hints: list[str]) -> str | None:
    norm = {c.lower().strip(): c for c in cols}
    for h in hints:
        if h in norm:
            return norm[h]
    for h in hints:
        for k, c in norm.items():
            if h in k:
                return c
    return None


def parse_table(t: pd.DataFrame, origin: str) -> tuple[pd.DataFrame, dict]:
    t = t.astype(object).where(t.notna(), "").astype(str)
    cols = list(t.columns)
    pick = {k: _pick(cols, v) for k, v in COLUMN_HINTS.items()}
    if pick["message"] is None:  # longest text column
        text = [c for c in cols if t[c].dtype == object]
        pick["message"] = max(cols, key=lambda c: t[c].str.len().mean())
    df = pd.DataFrame({"line_no": np.arange(1, len(t) + 1)})
    msg = t[pick["message"]].astype(str)
    if pick["event_id"] is not None and pick["event_id"] != pick["message"]:
        msg = "EventID " + t[pick["event_id"]].astype(str) + ": " + msg
    df["message"] = msg.values
    for k in ("level", "host", "process", "src_ip", "user"):
        df[k] = t[pick[k]].astype(str).values if pick[k] is not None else None
    df["timestamp"] = _to_ts(t[pick["timestamp"]].astype(str), None).values if pick["timestamp"] is not None else pd.NaT
    df["raw"] = [" | ".join(r) for r in t.itertuples(index=False, name=None)]
    df["label"] = None
    if df["src_ip"].isna().all():
        df["src_ip"] = df["message"].map(first_ip)
    if df["level"].isna().all():
        df["level"] = df["message"].str.extract(GENERIC_LEVEL_RE.pattern, flags=re.I, expand=False)
    return df.reindex(columns=SCHEMA), {"format": origin, "system": f"Structured export ({origin.upper()})",
                                        "match_rate": 1.0, "columns_used": {k: v for k, v in pick.items() if v}}


BETH_COLUMNS = {"timestamp", "processId", "threadId", "parentProcessId", "userId", "mountNamespace",
                "processName", "hostName", "eventId", "eventName", "argsNum", "returnValue", "args"}


def load_any(name: str, data: bytes):
    """Returns ('beth', DataFrame, info) for BETH syscall CSVs, else ('log', parsed DataFrame, info)."""
    text = data.decode("utf-8", errors="replace")
    head = text[:5000].lstrip()
    lower = name.lower()
    if lower.endswith(".csv") or (head.count(",") > 5 and "\n" in head and not head.startswith("[")):
        try:
            t = pd.read_csv(io.StringIO(text), low_memory=False)
            if BETH_COLUMNS.issubset(t.columns):
                return "beth", t, {"format": "beth", "system": "Kernel syscall telemetry (BETH / Tracee schema)", "match_rate": 1.0}
            if lower.endswith(".csv") and t.shape[1] >= 2:
                df, info = parse_table(t, "csv")
                return "log", df, info
        except Exception:
            pass
    if head.startswith("{") or lower.endswith((".json", ".jsonl", ".ndjson")) or head.startswith("[{"):
        try:
            if head.startswith("["):
                recs = json.loads(text)
            else:
                recs = [json.loads(l) for l in text.splitlines() if l.strip().startswith("{")]
            t = pd.json_normalize(recs)
            if len(t):
                df, info = parse_table(t, "json")
                return "log", df, info
        except Exception:
            pass
    df, info = parse_text(text.splitlines())
    return "log", df, info
