import re

import pytest

from piiscan.detectors import TYPES, detect, field_hint, resolve_overlaps
from piiscan.model import Finding


def types(text, **kw):
    return [f.type for f in detect(text, **kw)]


def values(text, **kw):
    return [(f.type, f.value) for f in detect(text, **kw)]


@pytest.mark.parametrize("text,expected", [
    ("contact asha.verma@example.com now", ("EMAIL", "asha.verma@example.com")),
    ("card=4111 1111 1111 1111;", ("CARD", "4111 1111 1111 1111")),
    ("card 4111-1111-1111-1111.", ("CARD", "4111-1111-1111-1111")),
    ("iban=GB82 WEST 1234 5698 7654 32", ("IBAN", "GB82 WEST 1234 5698 7654 32")),
    ("IBAN DE89370400440532013000 done", ("IBAN", "DE89370400440532013000")),
    ("NI number AB 12 34 56 C on file", ("UK_NINO", "AB 12 34 56 C")),
    ("ssn: 123-45-6789", ("US_SSN", "123-45-6789")),
    ("mrz L898902C36UTO7408122F1204159ZE184226B<<<<<10", ("PASSPORT_MRZ", "L898902C36UTO7408122F1204159ZE184226B<<<<<10")),
    ("call +44 7700 900123 today", ("PHONE", "+44 7700 900123")),
    ("office 020 7946 0321.", ("PHONE", "020 7946 0321")),
    ("us (202) 555-0143", ("PHONE", "(202) 555-0143")),
    ("us 202-555-0143", ("PHONE", "202-555-0143")),
    ("client 203.0.113.42 connected", ("IP_ADDRESS", "203.0.113.42")),
    ("ship to EC1A 1BB", ("UK_POSTCODE", "EC1A 1BB")),
    ("dob 1994-07-19", ("DOB", "1994-07-19")),
    ("Date of birth: 19/07/1994", ("DOB", "19/07/1994")),
    ("born on 07.19.1994", ("DOB", "07.19.1994")),
])
def test_detect_each_type(text, expected):
    assert values(text) == [expected]


@pytest.mark.parametrize("text", [
    "order 1234567890123456 shipped",          # fails Luhn
    "build 20261217093000 ok",                 # timestamp-like digits
    "released on 2026-12-17",                  # a date without a birth keyword
    "version 10.4.2.1 deployed",               # version string, not an IP
    "localhost 127.0.0.1",                     # loopback is not personal
    "commit 4f2a9c0e7b1d4e6a8c3b",             # hex id
    "uuid 123e4567-e89b-12d3-a456-426614174000",
    "QQ 12 34 56 A is the HMRC example",       # invalid NINO prefix
    "GB82WEST12345698765433",                  # bad IBAN checksum
    "number 123 45 6789 here",                 # 9 digits but no SSN keyword
    "id ORD07700900123",                       # digits glued to letters
    "price 4111.11 GBP",
    "email me at user@localhost",
    "",
])
def test_negatives(text):
    assert detect(text) == []


def test_bare_ssn_needs_keyword():
    assert types("SSN 123456789") == ["US_SSN"]
    assert types("ref 123456789") == []


def test_dob_context_after_value():
    assert types("1994-07-19 (date of birth)") == ["DOB"]


def test_invalid_dob_dates_ignored():
    assert types("dob 1994-02-30") == []
    assert types("dob 2999-01-01") == []


def test_card_wins_over_phone():
    found = detect("pay 4111 1111 1111 1111")
    assert [f.type for f in found] == ["CARD"]


def test_iban_trimmed_to_country_length():
    found = detect("iban GB82 WEST 1234 5698 7654 32 FOR rent")
    assert [(f.type, f.value) for f in found] == [("IBAN", "GB82 WEST 1234 5698 7654 32")]


def test_iban_glued_to_text_rejected():
    assert types("GB82WEST12345698765432X") == []


def test_multiple_findings_in_order():
    text = "a@example.com then +44 7700 900123 then 203.0.113.9"
    assert types(text) == ["EMAIL", "PHONE", "IP_ADDRESS"]


def test_line_and_column():
    f = detect("first line\nsecond a@example.com")[0]
    assert (f.line, f.column) == (2, 8)
    assert f.start == 18 and f.end == 31


def test_types_filter():
    text = "a@example.com +44 7700 900123"
    assert types(text, types=["PHONE"]) == ["PHONE"]


def test_unknown_type_raises():
    with pytest.raises(ValueError):
        detect("x", types=["NOPE"])


def test_allowlist():
    text = "from noreply@example.org to asha@example.com"
    assert values(text, allow=[re.compile(r"noreply@.*")]) == [("EMAIL", "asha@example.com")]


def test_ignore_marker_skips_line_only():
    text = "a@example.com # pii:ignore\nb@example.com"
    assert values(text) == [("EMAIL", "b@example.com")]


def test_ignore_marker_can_be_disabled():
    assert len(detect("a@example.com # pii:ignore", ignore_marker="")) == 1


@pytest.mark.parametrize("name,expected", [
    ("Date_of_Birth", "DOB"), ("dob", "DOB"), ("birthDate", "DOB"), ("full_name", "PERSON_NAME"), ("Surname", "PERSON_NAME"),
    ("phone", "PHONE"), ("mobile_number", "PHONE"), ("SSN", "US_SSN"), ("ni_number", "UK_NINO"), ("clientIp", "IP_ADDRESS"),
    ("street_address", "ADDRESS"), ("filename", None), ("username", None), ("id", None), ("notes", None),
])
def test_field_hint(name, expected):
    assert field_hint(name) == expected


def test_hint_detects_whole_value():
    assert values("1994-07-19", hint="DOB") == [("DOB", "1994-07-19")]
    assert values("  Asha Verma ", hint="PERSON_NAME") == [("PERSON_NAME", "Asha Verma")]
    assert values("7700900123", hint="PHONE") == [("PHONE", "7700900123")]


def test_hint_not_applied_when_value_does_not_fit():
    assert detect("unknown", hint="DOB") == []
    assert detect("12345", hint="PERSON_NAME") == []


def test_hint_type_filtered_out():
    assert detect("Asha Verma", hint="PERSON_NAME", types=["EMAIL"]) == []


def test_address_field_wins_over_inner_postcode():
    found = detect("12 Example Street, Leeds LS1 4AP", hint="ADDRESS")
    assert [f.type for f in found] == ["ADDRESS"]


def test_key_value_in_logs():
    assert values('name="Asha Verma" ok') == [("PERSON_NAME", "Asha Verma")]
    assert values("dob=1994-07-19") == [("DOB", "1994-07-19")]
    assert values("'full_name': 'Li Wei'") == [("PERSON_NAME", "Li Wei")]
    assert values('"phone": "7700900123"') == [("PHONE", "7700900123")]


def test_key_value_ignores_unrelated_keys():
    assert detect("filename=report.pdf user=admin") == []


def test_placeholders_never_redetected():
    text = "[REDACTED:EMAIL] [PHONE:012345678901] name=[REDACTED:PERSON_NAME] [CARD:4111111111111111]"
    assert [f.type for f in detect(text)] == ["CARD"]  # 16 digits is not a 12-hex pseudonym token


def test_finding_repr_hides_value():
    f = detect("a@example.com")[0]
    assert "a@example.com" not in repr(f)


def test_resolve_overlaps_priority_and_length():
    a = Finding("PHONE", 0, 10, "x" * 10)
    b = Finding("CARD", 2, 18, "x" * 16)
    c = Finding("EMAIL", 20, 30, "x" * 10)
    assert [f.type for f in resolve_overlaps([a, b, c])] == ["CARD", "EMAIL"]


def test_types_table_consistent():
    for name, t in TYPES.items():
        assert t.name == name and t.severity in ("low", "medium", "high")


@pytest.mark.parametrize("text", [
    '__version__ = "0.5.1.2"',
    "see rfc7231#section-7.1.1.1",
    "chars = b'-./0123456789:;<>'",
    '"lineage": "3f1c2a9e-0000-4000-8000-lab000000001"',
    "name = node.name",
    "address: str = ''",
    'name = "config"',
    'address = "localhost"',
])
def test_code_false_positives(text):
    assert detect(text) == []


def test_quoted_address_in_text():
    assert values('address="12 Example Street, Leeds"') == [("ADDRESS", "12 Example Street, Leeds")]
