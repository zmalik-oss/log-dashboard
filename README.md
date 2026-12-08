# Log Triage

Upload logs from almost any system and get a short, ranked list of incidents instead of thousands of lines. Each incident is rated High, Medium, or Low, with the reasons shown. The analyst makes the final decision and exports the results.

Group project for AIT 670 (Cloud Computing Security) at George Mason University. I was the project lead.

![672 log lines reduced to 21 incidents, with the attack ranked first](docs/1_demo_auth.png)

In this demo log, 672 lines become 21 incidents. The login that followed a 120-attempt brute force is ranked first.

## Run it

```bash
pip install -r requirements.txt
streamlit run app.py        # opens http://localhost:8501
```

Under "try sample logs", pick `demo_auth.log` (Linux) or `demo_windows_security.csv` (Windows Event Viewer export). Both are synthetic attacks.

## How it works

1. **Detect the format.** Syslog, OpenSSH, Apache/Nginx, Windows event exports, Hadoop, Spark, OpenStack, Android, and others are recognized automatically. Unknown files go through a generic parser.
2. **Score each line.** About 40 rules cover failed logins, new admin accounts, cleared logs, web attacks, crashes, and more. The log's own severity level also counts.
3. **Add anomaly detection.** An Isolation Forest is fitted on each file without labels. It can add at most 15 points, because unusual does not mean dangerous.
4. **Group lines into incidents.** Security events are grouped by source IP and everything else by message pattern. Patterns such as a successful login right after many failures raise the score.
5. **Rank.** High is 70 or more, Medium is 40 to 69, and Low is under 40.

Files in the [BETH](https://www.kaggle.com/datasets/katehighnam/beth-dataset) syscall format use a separate Isolation Forest that was trained on that dataset.

![Incident detail with reasons and next step](docs/3_detail.png)

## Results

Full output is in [validation/validation_results.md](validation/validation_results.md).

| Check | Result |
|---|---|
| Synthetic attacks (2 logs, 13 attack steps) | All 13 steps rated High or Medium, and no benign incident rated High |
| BETH sample (18,000 labeled events) | 95% precision, 100% recall for High + Medium |
| BlueGene/L sample (2,000 labeled lines) | 33% precision, 100% recall for High + Medium |
| 20 log files from different systems | All parsed, 97 to 100% of lines |

**What these do not show:** most public logs have no labels, so the other files only check that the tool runs and behaves sensibly. We wrote the synthetic attacks ourselves. On BlueGene/L the tool catches every alert, but two thirds of what it flags is noise.

### What we learned in the first phase

We started with a hand-written scoring rubric for BETH ([research/beth-rubric](research/beth-rubric)). Measured per group of related events, it reached an F1 of 0.50. Combining it with an Isolation Forest raised that to 0.62. Simple event-level baselines scored 0.96, but one attack process makes up 79% of that test data, so that number flatters them. [FINDINGS.md](research/beth-rubric/results/FINDINGS.md) explains what the rubric missed and why.

## Layout

```
app.py               Streamlit interface
triage/              format detection, rules, scoring, incident grouping, BETH model
models/              trained BETH model
tests/               run with: pytest tests
validate.py          full validation (needs bash fetch_samples.sh and a BETH sample)
research/beth-rubric first phase: rubric, benchmark, ML comparison, static dashboard
```

## Credits

Built by AIT 670 Group 8. I led the project. Teammates created the original BETH Isolation Forest model and the first-phase risk classification framework. Sample logs for validation come from [Loghub](https://github.com/logpai/loghub). Claude was used as a coding assistant.
