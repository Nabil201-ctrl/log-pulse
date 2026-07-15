#!/usr/bin/env python3
"""log-pulse entrypoint.

Bash grabs logs, Python decides if anything smells wrong.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# let people run this as `python src/main.py` from repo root
sys.path.insert(0, str(Path(__file__).resolve().parent))

from detector import detect_spikes
from parser import load_events


def main() -> int:
    ap = argparse.ArgumentParser(description="Find auth failure spikes in log files")
    ap.add_argument(
        "-i",
        "--input",
        default="sample_data/auth_events.log",
        help="path to auth log dump",
    )
    ap.add_argument(
        "--min-fails",
        type=int,
        default=3,
        help="how many fails before we even bother alerting",
    )
    ap.add_argument("--json", action="store_true", help="machine-friendly output")
    args = ap.parse_args()

    path = Path(args.input)
    if not path.exists():
        print(f"can't find {path} — run scripts/collect_auth.sh first?", file=sys.stderr)
        return 1

    events = load_events(path)
    alerts = detect_spikes(events, min_fails=args.min_fails)

    if args.json:
        payload = [
            {
                "ip": a.ip,
                "fail_count": a.fail_count,
                "users_tried": a.users_tried,
                "severity": a.severity,
                "reason": a.reason,
            }
            for a in alerts
        ]
        print(json.dumps({"events_parsed": len(events), "alerts": payload}, indent=2))
        return 0

    print(f"parsed {len(events)} auth events from {path}")
    if not alerts:
        print("all quiet — no spikes above threshold")
        return 0

    print(f"\n{len(alerts)} alert(s):\n")
    for a in alerts:
        print(f"  [{a.severity.upper():6}] {a.ip}")
        print(f"           fails={a.fail_count}  users={', '.join(a.users_tried)}")
        print(f"           {a.reason}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
