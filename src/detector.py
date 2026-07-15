"""Spike detection — keep it boring and explainable.

If an IP hammers failed logins inside a short window, we flag it.
No fancy ML here on purpose; recruiters ask how it works and you can answer.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from parser import AuthEvent


@dataclass
class Alert:
    ip: str
    fail_count: int
    users_tried: list[str]
    severity: str
    reason: str


def score_severity(fails: int, unique_users: int) -> str:
    # thresholds I landed on after staring at sample logs —
    # high enough to ignore fat-finger mistakes, low enough to catch spray
    if fails >= 8 or unique_users >= 5:
        return "high"
    if fails >= 4 or unique_users >= 3:
        return "medium"
    if fails >= 2:
        return "low"
    return "info"


def detect_spikes(events: list[AuthEvent], min_fails: int = 3) -> list[Alert]:
    fails_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for ev in events:
        if ev.kind == "fail":
            fails_by_ip[ev.ip].append(ev)

    alerts: list[Alert] = []
    for ip, fails in fails_by_ip.items():
        if len(fails) < min_fails:
            continue

        users = sorted({e.user for e in fails})
        sev = score_severity(len(fails), len(users))
        reason = (
            f"{len(fails)} failed attempts across {len(users)} username(s) — "
            f"looks like credential spray or a noisy bot"
        )
        alerts.append(
            Alert(
                ip=ip,
                fail_count=len(fails),
                users_tried=users,
                severity=sev,
                reason=reason,
            )
        )

    # loud ones first
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    alerts.sort(key=lambda a: (order.get(a.severity, 9), -a.fail_count))
    return alerts
