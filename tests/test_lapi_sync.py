"""Hermetic tests for lapi_sync.py: fake LAPI over loopback, fake cscli."""

from __future__ import annotations

import json
import stat
import subprocess
import sys
import threading
import urllib.error
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

import lapi_sync as ls


def decision(
    value: str,
    origin: str = "crowdsec",
    duration: str = "3h59m58.5s",
    scope: str = "Ip",
    scenario: str = "crowdsecurity/ssh-bf",
) -> dict[str, str]:
    return {
        "origin": origin,
        "scope": scope,
        "value": value,
        "type": "ban",
        "duration": duration,
        "scenario": scenario,
    }


@pytest.fixture
def lapi(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> Iterator[tuple[dict[str, Any], str, Path, Path]]:
    body: dict[str, Any] = {"data": None, "status": 200, "keys": []}

    class H(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body["keys"].append(self.headers.get("X-Api-Key"))
            assert self.path == "/v1/decisions"
            self.send_response(body["status"])
            self.end_headers()
            self.wfile.write(json.dumps(body["data"]).encode())

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    # Fake cscli: append each imported file's JSON to a log.
    log = tmp_path / "imports.jsonl"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    cscli = bindir / "cscli"
    cscli.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "if sys.argv[1:] != ['decisions', 'import', '-i', '-', '--format', 'json']:\n    sys.exit(2)\n"
        f"if os.path.exists({str(tmp_path / 'fail')!r}):\n    sys.exit(1)\n"
        f"open({str(log)!r}, 'a').write(sys.stdin.read() + '\\n')\n"
    )
    cscli.chmod(cscli.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    yield body, f"http://127.0.0.1:{srv.server_port}", log, tmp_path
    srv.shutdown()


def imported(log: Path) -> list[dict[str, str]]:
    if not log.exists():
        return []
    return [
        r for line in log.read_text().splitlines() if line for r in json.loads(line)
    ]


def test_imports_local_origins_only(lapi) -> None:
    body, url, log, tmp = lapi
    body["data"] = [
        decision("1.2.3.4"),
        decision("5.6.7.8", origin="cscli", scenario="manual"),
        decision("9.9.9.9", origin="CAPI"),
        decision("8.8.8.8", origin="lists"),
        decision("7.7.7.7", origin="cscli-import"),
        decision("2001:db8::/64", scope="Range"),
    ]
    assert ls.sync("s3c48", url, "k1", tmp / "st.json") == 0
    got = imported(log)
    assert {r["value"] for r in got} == {"1.2.3.4", "5.6.7.8", "2001:db8::/64"}
    r = next(r for r in got if r["value"] == "1.2.3.4")
    assert r == {
        "duration": "3h59m58.5s",
        "reason": "sync/s3c48: crowdsecurity/ssh-bf",
        "scope": "ip",
        "type": "ban",
        "value": "1.2.3.4",
    }
    assert next(r for r in got if "/" in r["value"])["scope"] == "range"
    assert body["keys"] == ["k1"]


def test_skips_tagged_and_expired(lapi) -> None:
    body, url, log, tmp = lapi
    body["data"] = [
        decision("1.1.1.1", scenario="sync/other: x"),
        decision("2.2.2.2", duration="-5s"),
    ]
    ls.sync("h", url, "k", tmp / "st.json")
    assert imported(log) == []


def test_reimport_only_when_extended(lapi) -> None:
    body, url, log, tmp = lapi
    st = tmp / "st.json"
    body["data"] = [decision("1.2.3.4", duration="1h")]
    ls.sync("h", url, "k", st, now=1000.0)
    body["data"] = [decision("1.2.3.4", duration="59m30s")]  # same expiry, 30s later
    ls.sync("h", url, "k", st, now=1030.0)
    assert len(imported(log)) == 1
    body["data"] = [decision("1.2.3.4", duration="2h")]  # extended
    ls.sync("h", url, "k", st, now=1060.0)
    assert len(imported(log)) == 2
    body["data"] = []  # decision gone: dropped from state
    ls.sync("h", url, "k", st, now=1090.0)
    assert json.loads(st.read_text()) == {}


def test_failed_import_keeps_state(lapi) -> None:
    body, url, _log, tmp = lapi
    body["data"] = [decision("1.2.3.4")]
    (tmp / "fail").write_text("")
    with pytest.raises(subprocess.CalledProcessError):
        ls.sync("h", url, "k", tmp / "st.json")
    assert not (tmp / "st.json").exists()


def test_http_error_fails(lapi) -> None:
    body, url, _log, tmp = lapi
    body["status"] = 403
    with pytest.raises(urllib.error.HTTPError):
        ls.sync("h", url, "k", tmp / "st.json")


def test_exempt_decisions_not_imported(lapi) -> None:
    body, url, log, tmp = lapi
    body["data"] = [
        decision("203.0.113.7"),  # allowlisted host
        decision("10.1.2.0/24", scope="Range"),  # inside allowlisted /16
        decision("198.51.100.0/24", scope="Range"),  # wider than exempt host
        decision("2001:db8:9::99"),  # neverBan v6 host
        decision("2001:db8:9:1::/64", scope="Range"),  # inside exempt /48
        decision("203.0.113.8"),  # not exempt
        decision("2001:db8:7::1"),  # v6 not exempt
        decision("AS64500", scope="As"),  # non-ip scope passes
    ]
    exempt = [
        "203.0.113.7/32",
        "10.1.0.0/16",
        "198.51.100.9/32",
        "2001:db8:9::99/128",
        "2001:db8:9::/48",
    ]
    ls.sync("h", url, "k", tmp / "st.json", exempt_cidrs=exempt)
    assert {r["value"] for r in imported(log)} == {
        "198.51.100.0/24",
        "203.0.113.8",
        "2001:db8:7::1",
        "AS64500",
    }


def test_main_exempt(lapi) -> None:
    body, url, log, tmp = lapi
    body["data"] = [decision("203.0.113.7"), decision("203.0.113.8")]
    key = tmp / "key"
    key.write_text("k\n")
    argv = [
        "--name",
        "h",
        "--url",
        url,
        "--key-file",
        str(key),
        "--state",
        str(tmp / "s"),
    ]
    assert ls.main([*argv, "--exempt", "203.0.113.7/32"]) == 0
    assert {r["value"] for r in imported(log)} == {"203.0.113.8"}


def test_parse_duration() -> None:
    assert ls.parse_duration("1h2m3.5s") == 3723.5
    assert ls.parse_duration("250ms") == 0.25
    with pytest.raises(ValueError):
        ls.parse_duration("soon")
    with pytest.raises(ValueError):
        ls.parse_duration("")


def test_main(lapi) -> None:
    body, url, _log, tmp = lapi
    body["data"] = [decision("1.2.3.4")]
    key = tmp / "key"
    key.write_text("secret\n")
    rc = ls.main(
        ["--name", "h", "--url", url, "--key-file", str(key), "--state", str(tmp / "s")]
    )
    assert rc == 0 and body["keys"] == ["secret"]
