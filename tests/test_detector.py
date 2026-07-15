import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from detector import detect_spikes
from parser import AuthEvent, parse_line


def test_parse_fail():
    line = (
        "Jul 14 08:01:12 web01 sshd[1201]: Failed password for invalid user admin "
        "from 203.0.113.44 port 51222 ssh2"
    )
    ev = parse_line(line)
    assert ev is not None
    assert ev.kind == "fail"
    assert ev.ip == "203.0.113.44"
    assert ev.user == "admin"


def test_spike_flags_noisy_ip():
    events = [
        AuthEvent("t", "h", f"u{i}", "1.2.3.4", "fail") for i in range(6)
    ]
    alerts = detect_spikes(events, min_fails=3)
    assert len(alerts) == 1
    assert alerts[0].severity in {"medium", "high"}
