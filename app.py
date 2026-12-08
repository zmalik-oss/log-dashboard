"""Log Triage - upload any system log, get incidents ranked High / Medium / Low with reasons.

Run:  streamlit run app.py
"""
from pathlib import Path

import pandas as pd
import streamlit as st

from triage import analyze

st.set_page_config(page_title="Log Triage", page_icon="🛡️", layout="wide")
SAMPLES = Path(__file__).parent / "samples"
TIER_COLORS = {"High": "#d64545", "Medium": "#e8a33a", "Low": "#6b8fb5"}
TIER_ICONS = {"High": "🔴 High", "Medium": "🟠 Medium", "Low": "🔵 Low"}
DECISIONS = ["Unreviewed", "Confirmed threat", "Escalated", "False positive", "Benign / expected"]

st.markdown("""
<style>
.tile {border-radius:10px;padding:14px 18px;color:white;}
.tile .n {font-size:2.1rem;font-weight:700;line-height:1.1}
.tile .l {font-size:.9rem;opacity:.9}
</style>""", unsafe_allow_html=True)


@st.cache_data(show_spinner=False, max_entries=20)
def run(name: str, data: bytes):
    lines, inc, info = analyze(name, data)
    return lines, inc, info


# ------------------------------------------------------------------ sidebar: input
with st.sidebar:
    st.header("1. Load logs")
    uploads = st.file_uploader("Upload one or more log files", accept_multiple_files=True,
                               help="Plain-text logs (syslog, auth.log, Apache/Nginx, Windows CBS, Hadoop, HDFS, Spark, "
                                    "ZooKeeper, Android, OpenStack, BGL ...), CSV / JSON exports (e.g. Windows Event Viewer) "
                                    "or BETH syscall CSVs.")
    sample_files = sorted(p.name for p in SAMPLES.glob("*") if p.is_file() and p.suffix != ".md")
    picked = st.multiselect("...or try sample logs", sample_files,
                            default=[] if uploads else ["demo_auth.log"],
                            help="Loghub public datasets, BETH, Elastic Apache access logs, and two synthetic attack demos.")
    st.header("2. Filter")
    tiers = st.multiselect("Tier", ["High", "Medium", "Low"], default=["High", "Medium"])
    query = st.text_input("Search (IP, user, process, text)")
    st.caption("Tiers: High ≥ 70, Medium 40–69, Low < 40 (0–100 score). "
               "Scores combine security/reliability rules, the log's own severity level, and an Isolation Forest "
               "anomaly score. BETH syscall files use the team's BETH-trained model.")

inputs = [(u.name, u.getvalue()) for u in uploads or []] + [(n, (SAMPLES / n).read_bytes()) for n in picked]
st.title("🛡️ Log Triage")
st.caption("Upload logs from any standard system. Related lines are grouped into incidents and ranked by severity so the "
           "analyst sees the most important events first. The analyst makes the final decision on each incident.")
if not inputs:
    st.info("Upload a log file or pick a sample in the sidebar.")
    st.stop()

# ------------------------------------------------------------------ analyse
all_inc, all_lines, infos = [], {}, []
for name, data in inputs:
    with st.spinner(f"Analysing {name} ..."):
        try:
            lines, inc, info = run(name, data)
        except Exception as e:  # keep the other files going
            st.error(f"{name}: could not analyse ({e})")
            continue
    inc = inc.copy()
    inc.insert(1, "file", name)
    all_inc.append(inc)
    all_lines[name] = lines
    infos.append({"file": name, "detected as": info["system"], "lines": info["lines"],
                  "parsed %": round(100 * info["match_rate"]), "engine": info["engine"], "incidents": len(inc)})
if not all_inc:
    st.stop()
inc = pd.concat(all_inc, ignore_index=True)
inc["_t"] = inc["tier"].map({"High": 0, "Medium": 1, "Low": 2})
inc = inc.sort_values(["_t", "score", "count"], ascending=[True, False, False]).drop(columns="_t").reset_index(drop=True)
inc["rank"] = range(1, len(inc) + 1)
inc["id"] = inc["file"] + "#" + inc["summary"].str[:60] + "#" + inc["first_seen"].astype(str)

with st.expander("Detected formats", expanded=len(infos) > 1):
    st.dataframe(pd.DataFrame(infos), hide_index=True, use_container_width=True)

# ------------------------------------------------------------------ headline tiles
counts = inc["tier"].value_counts()
c = st.columns(4)
for col, t in zip(c[:3], ["High", "Medium", "Low"]):
    n_lines = int(inc.loc[inc["tier"] == t, "count"].sum())
    col.markdown(f'<div class="tile" style="background:{TIER_COLORS[t]}"><div class="n">{int(counts.get(t, 0))}</div>'
                 f'<div class="l">{t} incidents · {n_lines:,} lines</div></div>', unsafe_allow_html=True)
c[3].markdown(f'<div class="tile" style="background:#444"><div class="n">{int(inc["count"].sum()):,}</div>'
              f'<div class="l">log lines → {len(inc):,} incidents</div></div>', unsafe_allow_html=True)
st.write("")

# ------------------------------------------------------------------ analyst decisions (human in the loop)
if "decisions" not in st.session_state:
    st.session_state.decisions = {}
inc["decision"] = inc["id"].map(st.session_state.decisions).fillna("Unreviewed")

view = inc[inc["tier"].isin(tiers)] if tiers else inc
cats = sorted(view["category"].unique())
pick_cats = st.multiselect("Categories shown", cats, default=cats)
view = view[view["category"].isin(pick_cats)]
if query:
    q = query.lower()
    mask = view[["summary", "why", "source_ip", "users", "process", "host", "example"]].astype(str) \
        .apply(lambda s: s.str.lower().str.contains(q, regex=False)).any(axis=1)
    view = view[mask]

tab_inc, tab_detail, tab_charts = st.tabs([f"Incidents ({len(view):,})", "Incident detail", "Charts"])

with tab_inc:
    cols = ["rank", "tier", "score", "decision", "category", "summary", "why", "count", "source_ip", "users",
            "first_seen", "last_seen", "file"]
    edited = st.data_editor(
        view[cols].head(1000).assign(tier=lambda x: x["tier"].map(TIER_ICONS)), hide_index=True,
        use_container_width=True, height=min(600, 35 * (min(len(view), 1000) + 1) + 3), key="editor-" + str(abs(hash(tuple(view["id"].head(1000))))),
        disabled=[c for c in cols if c != "decision"],
        column_config={
            "rank": st.column_config.NumberColumn("#", width="small"),
            "tier": st.column_config.TextColumn("Tier", width="small"),
            "score": st.column_config.ProgressColumn("Score", min_value=0, max_value=100, format="%.0f", width="small"),
            "decision": st.column_config.SelectboxColumn("Analyst decision", options=DECISIONS, width="medium"),
            "summary": st.column_config.TextColumn("Incident", width="large"),
            "why": st.column_config.TextColumn("Why it was flagged", width="large"),
            "count": st.column_config.NumberColumn("Lines", width="small"),
            "source_ip": "Source IP", "users": "Users", "first_seen": "First seen", "last_seen": "Last seen",
        })
    ids = view["id"].head(1000).tolist()
    for i, d in enumerate(edited["decision"].tolist()):
        if d != "Unreviewed":
            st.session_state.decisions[ids[i]] = d
        elif ids[i] in st.session_state.decisions:
            del st.session_state.decisions[ids[i]]
    if len(view) > 1000:
        st.caption(f"Showing the top 1,000 of {len(view):,}. Use the filters or download the full list.")
    reviewed = sum(1 for v in st.session_state.decisions.values())
    st.caption(f"{reviewed} incident(s) reviewed by the analyst.")
    out = inc.copy()
    out["decision"] = out["id"].map(st.session_state.decisions).fillna("Unreviewed")
    st.download_button("⬇️ Download triage report (CSV)",
                       out.drop(columns=["id", "line_numbers"]).to_csv(index=False).encode(),
                       "triage_report.csv", "text/csv")

with tab_detail:
    if view.empty:
        st.info("No incidents match the filters.")
    else:
        opts = view.head(500)
        choice = st.selectbox("Incident", opts.index,
                              format_func=lambda i: f"#{opts.at[i, 'rank']} [{opts.at[i, 'tier']}] {opts.at[i, 'summary'][:110]}")
        r = view.loc[choice]
        a, b = st.columns([1, 2])
        a.markdown(f"### <span style='color:{TIER_COLORS[r['tier']]}'>{r['tier']}</span> · score {r['score']:.0f}",
                   unsafe_allow_html=True)
        a.markdown(f"**Category:** {r['category']}  \n**Lines:** {r['count']:,}  \n**First / last seen:** {r['first_seen']} → "
                   f"{r['last_seen']}  \n**Source IP:** {r['source_ip'] or '-'}  \n**Users:** {r['users'] or '-'}  \n"
                   f"**Process:** {r['process']}  \n**File:** {r['file']}")
        b.markdown("**Why it was flagged**")
        for reason in r["why"].split("; "):
            b.markdown(f"- {reason}")
        b.markdown("**Recommended next step:** " + {
            "High": "Investigate now: confirm the activity, contain the source (block IP / disable account) if malicious.",
            "Medium": "Review today: check whether this is expected for the system or user.",
            "Low": "No action needed unless it is part of a wider pattern."}[r["tier"]])
        lines = all_lines[r["file"]]
        sel = lines[lines["line_no"].isin(r["line_numbers"])]
        st.markdown(f"**Raw log lines** ({len(sel):,})")
        show = [c for c in ["line_no", "timestamp", "line_score", "raw"] if c in sel.columns]
        st.dataframe(sel[show].head(500), hide_index=True, use_container_width=True,
                     column_config={"raw": st.column_config.TextColumn("Line", width="large"),
                                    "line_score": st.column_config.NumberColumn("Line score (before grouping)", format="%.0f")})

with tab_charts:
    a, b = st.columns(2)
    by_cat = inc.groupby(["category", "tier"]).size().unstack(fill_value=0).reindex(columns=["High", "Medium", "Low"], fill_value=0)
    a.markdown("**Incidents by category and tier**")
    a.bar_chart(by_cat, color=[TIER_COLORS[t] for t in by_cat.columns], horizontal=True)
    rows = []
    timed = [n for n, l in all_lines.items() if "timestamp" in l and pd.api.types.is_datetime64_any_dtype(l["timestamp"])
             and l["timestamp"].notna().any()]
    chart_file = b.selectbox("File", timed, label_visibility="collapsed") if len(timed) > 1 else (timed[0] if timed else None)
    for name, lines in all_lines.items():
        if name != chart_file:
            continue
        if "timestamp" in lines and pd.api.types.is_datetime64_any_dtype(lines["timestamp"]) and lines["timestamp"].notna().any():
            # each line takes the tier of the incident it belongs to
            tier_of = {ln: t for t, nums in inc.loc[inc["file"] == name, ["tier", "line_numbers"]].itertuples(index=False)
                       for ln in nums}
            t = lines.dropna(subset=["timestamp"]).copy()
            t["tier"] = t["line_no"].map(tier_of)
            rows.append(t[["timestamp", "tier"]])
    b.markdown("**Lines belonging to High / Medium incidents over time**")
    if rows:
        t = pd.concat(rows)
        t = t[t["tier"].isin(["High", "Medium"])]
        if len(t):
            span = (t["timestamp"].max() - t["timestamp"].min()).total_seconds()
            freq = "1min" if span < 6 * 3600 else "1h" if span < 14 * 86400 else "1D"
            series = t.groupby([pd.Grouper(key="timestamp", freq=freq), "tier"], observed=False).size().unstack(fill_value=0)
            series = series.reindex(columns=["High", "Medium"], fill_value=0)
            b.area_chart(series, color=[TIER_COLORS["High"], TIER_COLORS["Medium"]])
        else:
            b.info("No High or Medium lines.")
    else:
        b.info("These logs have no usable timestamps.")
