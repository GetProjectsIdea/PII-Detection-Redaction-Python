import json
from pathlib import Path

import jsonschema

from piiscan.model import ScanResult
from piiscan.report import json_report, sarif_report, text_report
from piiscan.scanner import scan_paths, scan_text

SCHEMA = json.loads((Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text())
RAW = ["asha@example.com", "4111 1111 1111 1111", "+44 7700 900123", "AB123456C", "Asha Verma"]
TEXT = 'user=asha@example.com card=4111 1111 1111 1111 phone=+44 7700 900123 nino=AB123456C name="Asha Verma"'


def _res():
    return ScanResult(findings=scan_text(TEXT, path="app.log"), files_scanned=1)


def test_reports_never_contain_raw_values():
    res = _res()
    for report in (text_report(res), text_report(res, color=True), json_report(res), sarif_report(res)):
        for raw in RAW:
            assert raw not in report


def test_text_report_summary():
    out = text_report(_res())
    assert "5 findings in 1 file(s): 2 high, 3 medium, 0 low" in out
    assert "app.log:1:" in out and "**** **** **** 1111" in out


def test_text_report_clean_and_errors():
    out = text_report(ScanResult(files_scanned=3, files_skipped=1, errors=["x: no such file"]))
    assert "No personal data found in 3 file(s)." in out
    assert "Skipped 1" in out and "error: x: no such file" in out


def test_text_report_color_codes():
    assert "\x1b[1;31m" in text_report(_res(), color=True)
    assert "\x1b[" not in text_report(_res(), color=False)


def test_json_report_structure():
    doc = json.loads(json_report(_res()))
    assert doc["tool"] == "piiscan" and doc["files_scanned"] == 1
    assert doc["summary"]["by_severity"] == {"high": 2, "medium": 3, "low": 0}
    assert {f["type"] for f in doc["findings"]} == {"EMAIL", "CARD", "PHONE", "UK_NINO", "PERSON_NAME"}
    assert all("preview" in f and "value" not in f for f in doc["findings"])


def test_sarif_valid_against_schema():
    doc = json.loads(sarif_report(_res()))
    jsonschema.validate(doc, SCHEMA)
    run = doc["runs"][0]
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {"EMAIL", "CARD", "PHONE", "UK_NINO", "PERSON_NAME"}
    assert len(run["results"]) == 5
    assert {r["level"] for r in run["results"]} == {"error", "warning"}


def test_sarif_empty_valid():
    jsonschema.validate(json.loads(sarif_report(ScanResult())), SCHEMA)


def test_sarif_fingerprints_unique_and_value_free():
    run = json.loads(sarif_report(_res()))["runs"][0]
    fps = [r["partialFingerprints"]["piiscan/v1"] for r in run["results"]]
    assert len(set(fps)) == len(fps)


def test_sarif_for_folder(tmp_path):
    (tmp_path / "a.csv").write_text("email,dob\na@example.com,1990-01-02\n")
    doc = json.loads(sarif_report(scan_paths([tmp_path])))
    jsonschema.validate(doc, SCHEMA)
    locs = [r["locations"][0]["physicalLocation"] for r in doc["runs"][0]["results"]]
    assert {loc["artifactLocation"]["uri"] for loc in locs} == {"a.csv"}
    assert all(loc["region"]["startLine"] == 2 for loc in locs)
