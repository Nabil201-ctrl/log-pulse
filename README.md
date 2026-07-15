# log-pulse

**Starter project — cybersecurity / threat detection**

Lightweight auth-log spike detector. Bash collects failed-login lines; Python parses them and flags noisy IPs (credential spray, bot brute force).

| | |
|---|---|
| **Repo name** | `log-pulse` |
| **One-liner** | Detect SSH brute-force / credential-spray spikes from auth logs |
| **Languages** | Python + Bash |
| **Keywords** | `cybersecurity`, `threat-detection`, `log-analysis`, `brute-force`, `ssh`, `siem-lite` |
| **Level** | Beginner-friendly (start here) |

---

## Why this exists

Real security work often starts with logs, not dashboards. This project shows you can:

- pull signal out of noisy syslog-style text
- write a small dual-language pipeline (shell gather → python decide)
- keep rules **explainable** (no black-box model for a starter)

---

## Logic (how it thinks)

1. **Collect** auth-ish lines (`Failed password`, `Invalid user`, `Accepted password`).
2. **Parse** each line into `{ip, user, kind, timestamp}`.
3. **Group** failures by source IP.
4. **Score** severity from fail count + how many usernames were tried.
5. **Alert** only when it crosses a threshold (default: 3 fails).

Idea behind severity: one wrong password might be a human. Six different usernames in a minute is almost never a human.

---

## Flowchart

```text
┌─────────────────┐
│  auth.log /     │
│  sample dump    │
└────────┬────────┘
         │
         v
┌─────────────────┐
│ collect_auth.sh │  (Bash) filter + tail
└────────┬────────┘
         │
         v
┌─────────────────┐
│ parser.py       │  regex → AuthEvent
└────────┬────────┘
         │
         v
┌─────────────────┐
│ detector.py     │  group by IP → severity
└────────┬────────┘
         │
         v
┌─────────────────┐
│ alerts (CLI/JSON)│
└─────────────────┘
```

---

## Project layout

```text
log-pulse/
├── scripts/collect_auth.sh   # gather step
├── src/
│   ├── parser.py             # log → events
│   ├── detector.py           # spike logic
│   └── main.py               # CLI
├── sample_data/auth_events.log
├── tests/test_detector.py
└── README.md
```

---

## Build & run (step by step)

### 1. Clone / enter

```bash
cd Documents/Github/log-pulse
```

### 2. (Optional) collect live logs

Needs read access to `/var/log/auth.log` or `/var/log/secure`. Otherwise sample data is fine.

```bash
chmod +x scripts/collect_auth.sh
./scripts/collect_auth.sh sample_data
```

### 3. Run the detector

```bash
python3 src/main.py
# or
python3 src/main.py -i sample_data/auth_events.log --json
```

### 4. Tests

```bash
python3 -m pytest tests/ -q
# or without pytest:
python3 -c "import tests.test_detector as t; t.test_parse_fail(); t.test_spike_flags_noisy_ip(); print('ok')"
```

---

## Sample output

```text
parsed 23 auth events from sample_data/auth_events.log

2 alert(s):

  [HIGH  ] 45.33.32.156
           fails=9  users=admin, ftp, guest, mysql, pi, root, user
           9 failed attempts across 7 username(s) — looks like credential spray or a noisy bot
```

---

## Skills this shows on a resume

- Log parsing & threat heuristics
- Bash + Python glue
- Severity scoring you can defend in an interview
- Clean CLI with human + JSON output

## What to say in interviews

> “I built a small pipeline that turns auth logs into explainable alerts. Shell does collection, Python does grouping and thresholds. I kept it rule-based so a SOC analyst can trust the reason field.”

## Next steps if you extend it

- Sliding time windows (not just whole-file counts)
- GeoIP on source IPs
- Write alerts to SQLite or a webhook
- Hook into `threat-radar` IOCs
