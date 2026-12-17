import json

import pytest

from piiscan.scanner import (Options, iter_files, kind_of, looks_binary, redact_csv, redact_json, redact_jsonl,
                             redact_path, scan_csv, scan_json, scan_jsonl, scan_paths, scan_text)

CSV = ("customer_id,full_name,email,phone,date_of_birth,notes\n"
       "1001,Asha Verma,asha@example.com,+44 7700 900123,1994-07-19,card 4111 1111 1111 1111\n"
       "1002,Rohan Mehta,rohan@example.net,7700900456,03/11/1988,none\n")


@pytest.mark.parametrize("name,kind", [("a.csv", "csv"), ("A.TSV", "csv"), ("x.json", "json"), ("x.jsonl", "jsonl"),
                                       ("x.ndjson", "jsonl"), ("app.log", "text"), ("main.py", "text"), ("README", "text")])
def test_kind_of(name, kind):
    assert kind_of(name) == kind


def test_scan_csv_uses_column_names():
    found = scan_csv(CSV, path="c.csv")
    got = [(f.type, f.line, f.location) for f in found]
    assert ("PERSON_NAME", 2, "row 2, column 'full_name'") in got
    assert ("DOB", 2, "row 2, column 'date_of_birth'") in got
    assert ("PHONE", 3, "row 3, column 'phone'") in got  # bare digits accepted thanks to the column name
    assert ("CARD", 2, "row 2, column 'notes'") in got
    assert len(found) == 9


def test_csv_header_is_not_reported():
    assert all(f.line >= 2 for f in scan_csv(CSV))


def test_redact_csv_preserves_structure():
    out, found = redact_csv(CSV, Options())
    rows = out.splitlines()
    assert rows[0] == CSV.splitlines()[0]
    assert rows[1].startswith("1001,[REDACTED:PERSON_NAME],[REDACTED:EMAIL],")
    assert len(rows) == 3 and len(found) == 9
    assert "asha@example.com" not in out


def test_redact_csv_semicolon_dialect():
    text = "name;email\nAsha Verma;asha@example.com\n"
    out, _ = redact_csv(text, Options())
    assert out == "name;email\n[REDACTED:PERSON_NAME];[REDACTED:EMAIL]\n"


def test_redact_tsv():
    out, _ = redact_csv("email\tcity\nasha@example.com\tLeeds\n", Options(), ".tsv")
    assert out == "email\tcity\n[REDACTED:EMAIL]\tLeeds\n"


def test_csv_quoted_cells_with_commas():
    text = 'id,address\n1,"12 Example Street, Leeds LS1 4AP"\n'
    out, found = redact_csv(text, Options())
    assert [f.type for f in found] == ["ADDRESS"]
    assert out == "id,address\n1,[REDACTED:ADDRESS]\n"


def test_empty_csv():
    assert scan_csv("") == []
    assert redact_csv("", Options()) == ("", [])


JSON = json.dumps({"id": "u-1", "name": "Maria Schmidt", "contact": {"email": "maria@example.org", "mobile": "+44 113 496 0123"},
                   "dob": "1992-08-14", "tags": ["call +44 7700 900999"], "phone": 447700900123, "age": 33}, indent=2)


def test_scan_json_paths_and_lines():
    found = {f.location: f for f in scan_json(JSON, path="p.json")}
    assert set(found) == {"$.name", "$.contact.email", "$.contact.mobile", "$.dob", "$.tags[0]", "$.phone"}
    assert found["$.contact.email"].line == 5
    assert all(f.path == "p.json" for f in found.values())


def test_redact_json_keeps_types_and_layout():
    out, found = redact_json(JSON, Options())
    data = json.loads(out)
    assert data["name"] == "[REDACTED:PERSON_NAME]" and data["age"] == 33 and data["id"] == "u-1"
    assert data["tags"] == ["call [REDACTED:PHONE]"]
    assert data["phone"] == "[REDACTED:PHONE]"
    assert "\n" in out
    assert len(found) == 6


def test_redact_compact_json_stays_compact():
    out, _ = redact_json('{"email": "a@example.com"}', Options())
    assert out == '{"email": "[REDACTED:EMAIL]"}'


def test_json_quoted_keys_path():
    found = scan_json('{"e-mail address": "a@example.com"}')
    assert found[0].location == '$["e-mail address"]'


def test_invalid_json_falls_back_to_text():
    found = scan_json("{not json a@example.com")
    assert [f.type for f in found] == ["EMAIL"]
    out, _ = redact_json("{not json a@example.com", Options())
    assert out == "{not json [REDACTED:EMAIL]"


JSONL = ('{"user": {"email": "li@example.com", "clientIp": "198.51.100.7"}}\n'
         'plain text line with +44 7700 900123\n\n'
         '{"event": "heartbeat"}\n')


def test_scan_jsonl_line_numbers():
    found = scan_jsonl(JSONL, path="e.jsonl")
    assert [(f.type, f.line) for f in found] == [("EMAIL", 1), ("IP_ADDRESS", 1), ("PHONE", 2)]


def test_redact_jsonl():
    out, found = redact_jsonl(JSONL, Options())
    lines = out.split("\n")
    assert json.loads(lines[0])["user"]["clientIp"] == "[REDACTED:IP_ADDRESS]"
    assert lines[1] == "plain text line with [REDACTED:PHONE]"
    assert lines[2] == "" and out.endswith("\n") and len(found) == 3


def test_scan_text_sets_path():
    assert scan_text("a@example.com", path="x.txt")[0].path == "x.txt"


def test_looks_binary():
    assert looks_binary(b"abc\x00def")
    assert not looks_binary(b"plain text")


def _tree(tmp_path):
    (tmp_path / "logs").mkdir(parents=True)
    (tmp_path / "logs" / "app.log").write_text("login a@example.com\n")
    (tmp_path / "data.csv").write_text("email\nb@example.com\n")
    (tmp_path / "clean.py").write_text("print('hello')\n")
    (tmp_path / "image.png").write_bytes(b"\x89PNG\x00a@example.com")
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01 a@example.com")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("email = c@example.com\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("// d@example.com\n")
    return tmp_path


def test_iter_files_skips_vcs_and_vendor(tmp_path):
    rels = [rel for _, rel in iter_files(_tree(tmp_path))]
    assert rels == ["blob.bin", "clean.py", "data.csv", "image.png", "logs/app.log"]


def test_iter_files_exclude(tmp_path):
    rels = [rel for _, rel in iter_files(_tree(tmp_path), ["*.csv", "logs"])]
    assert "data.csv" not in rels and "logs/app.log" not in rels


def test_scan_paths_folder(tmp_path):
    res = scan_paths([_tree(tmp_path)])
    assert sorted(f.path for f in res.findings) == ["data.csv", "logs/app.log"]
    assert res.files_scanned == 3 and res.files_skipped == 2


def test_scan_paths_single_file_and_missing(tmp_path):
    f = tmp_path / "one.log"
    f.write_text("x a@example.com")
    res = scan_paths([f, tmp_path / "missing"])
    assert len(res.findings) == 1 and res.findings[0].path == str(f)
    assert res.errors and "missing" in res.errors[0]


def test_max_bytes(tmp_path):
    f = tmp_path / "big.log"
    f.write_text("a@example.com " * 100)
    res = scan_paths([f], Options(max_bytes=100))
    assert res.files_skipped == 1 and not res.findings


def test_redact_path_folder(tmp_path):
    src = _tree(tmp_path / "in")
    res = redact_path(src, tmp_path / "out")
    assert (tmp_path / "out" / "logs" / "app.log").read_text() == "login [REDACTED:EMAIL]\n"
    assert (tmp_path / "out" / "data.csv").read_text() == "email\n[REDACTED:EMAIL]\n"
    assert (tmp_path / "out" / "clean.py").exists()
    assert not (tmp_path / "out" / "image.png").exists()
    assert (src / "logs" / "app.log").read_text() == "login a@example.com\n"  # source untouched
    assert len(res.findings) == 2


def test_redact_path_single_file(tmp_path):
    f = tmp_path / "a.log"
    f.write_text("a@example.com\n")
    redact_path(f, tmp_path / "out" / "a.log")
    assert (tmp_path / "out" / "a.log").read_text() == "[REDACTED:EMAIL]\n"


def test_redact_path_refuses_in_place(tmp_path):
    f = tmp_path / "a.log"
    f.write_text("a@example.com")
    with pytest.raises(ValueError):
        redact_path(f, f)
    with pytest.raises(ValueError):
        redact_path(tmp_path, tmp_path / "inside")


def test_redact_path_missing(tmp_path):
    with pytest.raises(FileNotFoundError):
        redact_path(tmp_path / "nope", tmp_path / "out")
