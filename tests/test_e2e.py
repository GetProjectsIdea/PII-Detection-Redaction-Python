"""End-to-end checks on the bundled synthetic demo files."""
import json
import subprocess
import sys

import pytest

from piiscan.cli import main
from piiscan.scanner import scan_paths


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    d = tmp_path_factory.mktemp("demo")
    main(["demo", "--dir", str(d)])
    return d


EXPECTED = {"PHONE": 9, "EMAIL": 8, "DOB": 7, "PERSON_NAME": 7, "IBAN": 4, "CARD": 3, "IP_ADDRESS": 2, "US_SSN": 2,
            "ADDRESS": 1, "PASSPORT_MRZ": 1, "UK_NINO": 1, "UK_POSTCODE": 1}


def test_demo_counts_by_type(demo):
    assert scan_paths([demo]).counts_by_type() == EXPECTED


def test_demo_known_non_pii_not_flagged(demo):
    res = scan_paths([demo])
    log = [f for f in res.findings if f.path == "app.log"]
    lines = {f.line for f in log}
    assert 2 not in lines   # build id, order id and version string
    assert 9 not in lines   # loopback IP and hex trace id
    assert 10 not in lines  # pii:ignore
    assert not [f for f in res.findings if f.path == "settings.py" and f.line == 6]  # APP_VERSION


def test_demo_card_and_iban_locations(demo):
    res = scan_paths([demo])
    got = {(f.path, f.type, f.line) for f in res.findings}
    assert ("app.log", "CARD", 3) in got and ("app.log", "IBAN", 6) in got and ("app.log", "PASSPORT_MRZ", 8) in got
    assert ("customers.csv", "CARD", 3) in got and ("customers.csv", "IBAN", 4) in got


@pytest.mark.parametrize("strategy", ["mask", "partial", "hash"])
def test_every_strategy_leaves_nothing(demo, tmp_path, strategy, monkeypatch):
    monkeypatch.setenv("PIISCAN_KEY", "e2e-secret-key-1234567890")
    out = tmp_path / strategy
    assert main(["redact", str(demo), "-o", str(out), "-s", strategy]) == 0
    assert scan_paths([out]).findings == []
    raw = "".join(p.read_text() for p in out.iterdir())
    for secret in ("asha.verma@example.com", "4111 1111 1111 1111", "GB82 WEST", "AB123456C", "L898902C3", "Maria Schmidt"):
        assert secret not in raw


def test_redacted_json_still_parses(demo, tmp_path):
    main(["redact", str(demo), "-o", str(tmp_path / "o")])
    json.loads((tmp_path / "o" / "profile.json").read_text())
    for line in (tmp_path / "o" / "events.jsonl").read_text().splitlines():
        json.loads(line)


def test_module_entry_point(demo):
    r = subprocess.run([sys.executable, "-m", "piiscan", "scan", str(demo), "--fail-on", "high", "--color", "never"],
                       capture_output=True, text=True)
    assert r.returncode == 1 and "PASSPORT_MRZ" in r.stdout
