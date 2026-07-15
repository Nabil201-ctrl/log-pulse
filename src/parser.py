"""Turn messy auth lines into something we can count."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path


# sshd messages vary a bit; this covers the common shapes I've seen
FAIL_RE = re.compile(
    r"(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+\S+:\s+"
    r"(?:Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
    r"|Invalid user (?P<user2>\S+) from (?P<ip2>\S+))",
    re.IGNORECASE,
)

OK_RE = re.compile(
    r"(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+\S+:\s+Accepted password for (?P<user>\S+) from (?P<ip>\S+)",
    re.IGNORECASE,
)


@dataclass
class AuthEvent:
    raw_ts: str
    host: str
    user: str
    ip: str
    kind: str  # fail | ok


def parse_line(line: str) -> AuthEvent | None:
    line = line.strip()
    if not line:
        return None

    m = FAIL_RE.search(line)
    if m:
        user = m.group("user") or m.group("user2") or "unknown"
        ip = m.group("ip") or m.group("ip2") or "0.0.0.0"
        ts = f"{m.group('month')} {m.group('day')} {m.group('time')}"
        return AuthEvent(ts, m.group("host"), user, ip, "fail")

    m = OK_RE.search(line)
    if m:
        ts = f"{m.group('month')} {m.group('day')} {m.group('time')}"
        return AuthEvent(ts, m.group("host"), m.group("user"), m.group("ip"), "ok")

    return None


def load_events(path: str | Path) -> list[AuthEvent]:
    events: list[AuthEvent] = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        ev = parse_line(line)
        if ev:
            events.append(ev)
    return events
