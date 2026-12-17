import json

import pytest

from piiscan import __version__
from piiscan.cli import main


@pytest.fixture
def demo(tmp_path):
    d = tmp_path / "demo"
    assert main(["demo", "--dir", str(d)]) == 0
    return d


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_types_lists_all(capsys):
    assert main(["types"]) == 0
    out = capsys.readouterr().out
    for t in ("EMAIL", "CARD", "IBAN", "UK_NINO", "US_SSN", "PASSPORT_MRZ", "DOB", "PHONE", "IP_ADDRESS", "PERSON_NAME"):
        assert t in out


def test_demo_writes_files(demo):
    assert sorted(p.name for p in demo.iterdir()) == ["README.txt", "app.log", "customers.csv", "events.jsonl",
                                                       "profile.json", "settings.py"]


def test_scan_demo_fails_by_default(demo, capsys):
    assert main(["scan", str(demo), "--color", "never"]) == 1
    out = capsys.readouterr().out
    assert "findings in 6 file(s)" in out
    assert "asha.verma@example.com" not in out


def test_scan_fail_on_thresholds(tmp_path):
    f = tmp_path / "ip.log"
    f.write_text("client 203.0.113.42\n")
    assert main(["scan", str(f), "--color", "never"]) == 0          # low < medium (default)
    assert main(["scan", str(f), "--fail-on", "low", "--color", "never"]) == 1
    assert main(["scan", str(f), "--fail-on", "none", "--color", "never"]) == 0


def test_scan_clean_exit_zero(tmp_path, capsys):
    (tmp_path / "ok.txt").write_text("nothing personal here\n")
    assert main(["scan", str(tmp_path), "--fail-on", "low"]) == 0
    assert "No personal data found" in capsys.readouterr().out


def test_scan_missing_path_exit_two(tmp_path):
    assert main(["scan", str(tmp_path / "missing")]) == 2


def test_scan_json_output_file(demo, tmp_path, capsys):
    out = tmp_path / "r" / "report.json"
    assert main(["scan", str(demo), "-f", "json", "-o", str(out), "--fail-on", "none"]) == 0
    doc = json.loads(out.read_text())
    assert doc["summary"]["by_severity"]["high"] >= 10
    assert "Wrote json report" in capsys.readouterr().out


def test_scan_sarif_stdout(demo, capsys):
    main(["scan", str(demo), "-f", "sarif", "--fail-on", "none"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["version"] == "2.1.0" and doc["runs"][0]["results"]


def test_scan_types_filter(demo, capsys):
    main(["scan", str(demo), "--types", "card,iban", "-f", "json", "--fail-on", "none"])
    doc = json.loads(capsys.readouterr().out)
    assert set(doc["summary"]["by_type"]) == {"CARD", "IBAN"}


def test_scan_bad_type(demo):
    with pytest.raises(SystemExit) as e:
        main(["scan", str(demo), "--types", "nope"])
    assert e.value.code == 2


def test_scan_allow_and_exclude(demo, capsys):
    main(["scan", str(demo), "--types", "email", "--allow", r".*@example\.(com|net)", "--exclude", "*.csv",
          "-f", "json", "--fail-on", "none"])
    doc = json.loads(capsys.readouterr().out)
    assert {f["path"] for f in doc["findings"]} == {"profile.json"}


def test_scan_bad_allow_regex(demo):
    with pytest.raises(SystemExit):
        main(["scan", str(demo), "--allow", "("])


def test_redact_mask_then_rescan_clean(demo, tmp_path, capsys):
    out = tmp_path / "clean"
    assert main(["redact", str(demo), "-o", str(out)]) == 0
    assert "Redacted 46 value(s) in 6 file(s)" in capsys.readouterr().out
    assert main(["scan", str(out), "--fail-on", "low", "--color", "never"]) == 0


def test_redact_hash_requires_key(demo, tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("PIISCAN_KEY", raising=False)
    assert main(["redact", str(demo), "-o", str(tmp_path / "h"), "-s", "hash"]) == 2
    assert "PIISCAN_KEY" in capsys.readouterr().err
    monkeypatch.setenv("PIISCAN_KEY", "short")
    assert main(["redact", str(demo), "-o", str(tmp_path / "h"), "-s", "hash"]) == 2


def test_redact_hash_consistent_tokens(demo, tmp_path, monkeypatch):
    monkeypatch.setenv("MY_KEY", "a-very-long-test-secret-value")
    assert main(["redact", str(demo / "customers.csv"), "-o", str(tmp_path / "a.csv"), "-s", "hash", "--key-env", "MY_KEY"]) == 0
    assert main(["redact", str(demo / "app.log"), "-o", str(tmp_path / "a.log"), "-s", "hash", "--key-env", "MY_KEY"]) == 0
    csv_text, log_text = (tmp_path / "a.csv").read_text(), (tmp_path / "a.log").read_text()
    token = next(t for t in csv_text.split(",") if t.startswith("[EMAIL:"))
    assert token in log_text  # the same email gets the same pseudonym in both files


def test_redact_partial(demo, tmp_path):
    assert main(["redact", str(demo / "app.log"), "-o", str(tmp_path / "p.log"), "-s", "partial"]) == 0
    text = (tmp_path / "p.log").read_text()
    assert "**** **** **** 1111" in text and "a***@example.com" in text


def test_redact_in_place_refused(demo, capsys):
    assert main(["redact", str(demo / "app.log"), "-o", str(demo / "app.log")]) == 2
    assert "never redacts in place" in capsys.readouterr().err


def test_redact_missing_input(tmp_path):
    assert main(["redact", str(tmp_path / "nope"), "-o", str(tmp_path / "o")]) == 2


def test_redact_reports_skipped(tmp_path, capsys):
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "x.png").write_bytes(b"\x89PNG")
    main(["redact", str(tmp_path / "in"), "-o", str(tmp_path / "out")])
    assert "Skipped 1" in capsys.readouterr().out


def test_color_always(tmp_path, capsys):
    (tmp_path / "a.log").write_text("a@example.com\n")
    main(["scan", str(tmp_path), "--color", "always"])
    assert "\x1b[" in capsys.readouterr().out


def test_no_color_env(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    (tmp_path / "a.log").write_text("a@example.com\n")
    main(["scan", str(tmp_path)])
    assert "\x1b[" not in capsys.readouterr().out
