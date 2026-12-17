"""Pull another CrowdSec hub's local bans into this hub's LAPI.

Reads GET <url>/v1/decisions with a read-only bouncer key, keeps only
decisions the remote hub made itself (origin crowdsec or cscli), and
imports each into the local LAPI with `cscli decisions import`. The
import origin is cscli-import and the reason carries a sync/ tag, so
the other hub never re-exports them. State file: value -> expiry, so a
decision is re-imported only when the remote extends it.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

LOCAL_ORIGINS = frozenset({"crowdsec", "cscli"})
TAG = "sync/"
_UNITS = {"h": 3600.0, "m": 60.0, "s": 1.0, "ms": 0.001}
_TERM = re.compile(r"(\d+(?:\.\d+)?)(ms|h|m|s)")
SLACK = 5.0  # seconds; ignore expiry jitter between polls


def parse_duration(text: str) -> float:
    """Go duration ("3h59m58.5s") to seconds; raises ValueError."""
    if not text or _TERM.sub("", text) != "":
        raise ValueError(f"bad duration {text!r}")
    return sum(float(n) * _UNITS[u] for n, u in _TERM.findall(text))


def fetch(url: str, key: str) -> list[dict[str, str]]:
    req = urllib.request.Request(
        url.rstrip("/") + "/v1/decisions", headers={"X-Api-Key": key}
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.load(resp)
    return data or []  # LAPI answers null when empty


def load_state(path: Path) -> dict[str, float]:
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return {}


def sync(
    name: str, url: str, key: str, state_path: Path, now: float | None = None
) -> int:
    now = time.time() if now is None else now
    prior = load_state(state_path)
    current: dict[str, float] = {}
    rows: dict[str, list[dict[str, str]]] = {}
    for d in fetch(url, key):
        if d.get("origin") not in LOCAL_ORIGINS:
            continue
        if d["scenario"].startswith(TAG):
            continue
        if d["duration"].startswith("-"):  # already expired
            continue
        ttl = parse_duration(d["duration"])
        k = f"{d['scope'].lower()}\t{d['type']}\t{d['value']}"
        current[k] = now + ttl
        if k in prior and current[k] <= prior[k] + SLACK:
            continue
        reason = f"{TAG}{name}: {d['scenario']}"
        rows.setdefault(reason, []).append(
            {
                "duration": d["duration"],
                "reason": reason,
                "scope": d["scope"].lower(),
                "type": d["type"],
                "value": d["value"],
            }
        )
    for batch in rows.values():
        # JSON on stdin, no temp file: the system cscli wrapper re-execs
        # as the crowdsec user via sudo, which cannot open a file in a
        # root-only dir. check=True: a failed import fails the unit,
        # state stays.
        subprocess.run(
            ["cscli", "decisions", "import", "-i", "-", "--format", "json"],
            input=json.dumps(batch),
            text=True,
            check=True,
            timeout=60,
        )
    state_path.write_text(json.dumps(current))
    print(f"{name}: {sum(map(len, rows.values()))} imported, {len(current)} tracked")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True)
    ap.add_argument("--url", required=True)
    ap.add_argument("--key-file", required=True, type=Path)
    ap.add_argument("--state", required=True, type=Path)
    a = ap.parse_args(argv)
    key = a.key_file.read_text().strip()
    return sync(a.name, a.url, key, a.state)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
