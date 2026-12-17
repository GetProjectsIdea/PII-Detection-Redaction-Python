import pytest

from piiscan import redact as R
from piiscan.detectors import detect
from piiscan.scanner import Options, redact_text

KEY = b"unit-test-secret-key-0123456789"
SAMPLE = ("user=asha.verma@example.com card=4111 1111 1111 1111 phone=+44 7700 900123 "
          "iban=GB82 WEST 1234 5698 7654 32 nino=AB123456C ssn 123-45-6789 ip=203.0.113.42 dob 1994-07-19 "
          "postcode EC1A 1BB mrz L898902C36UTO7408122F1204159ZE184226B<<<<<10 name=\"Asha Verma\"")


@pytest.mark.parametrize("t,value,expected", [
    ("EMAIL", "asha.verma@example.com", "a***@example.com"),
    ("CARD", "4111 1111 1111 1111", "**** **** **** 1111"),
    ("PHONE", "+44 7700 900123", "+** **** ***123"),
    ("IBAN", "GB82 WEST 1234 5698 7654 32", "GB** **** **** **** **54 32"),
    ("US_SSN", "123-45-6789", "***-**-6789"),
    ("UK_NINO", "AB123456C", "AB******C"),
    ("DOB", "1994-07-19", "1994-**-**"),
    ("DOB", "19/07/1994", "**/**/1994"),
    ("IP_ADDRESS", "203.0.113.42", "203.0.113.*"),
    ("UK_POSTCODE", "EC1A 1BB", "EC1A ***"),
    ("UK_POSTCODE", "EC1A1BB", "EC1A***"),
    ("PASSPORT_MRZ", "L898902C36UTO", "[REDACTED:PASSPORT_MRZ]"),
    ("PERSON_NAME", "Asha Verma", "[REDACTED:PERSON_NAME]"),
])
def test_partial_mask(t, value, expected):
    assert R.partial_mask(t, value) == expected


def test_mask_strategy_removes_everything():
    out, found = redact_text(SAMPLE, Options(strategy="mask"))
    assert len(found) == 11
    for f in found:
        assert f.value not in out
    assert "[REDACTED:EMAIL]" in out and "[REDACTED:PERSON_NAME]" in out


@pytest.mark.parametrize("strategy", ["mask", "partial", "hash"])
def test_redaction_is_idempotent(strategy):
    opts = Options(strategy=strategy, key=KEY)
    once, _ = redact_text(SAMPLE, opts)
    twice, found = redact_text(once, opts)
    assert twice == once
    assert found == []


@pytest.mark.parametrize("strategy", ["mask", "partial", "hash"])
def test_redacted_text_scans_clean(strategy):
    out, _ = redact_text(SAMPLE, Options(strategy=strategy, key=KEY))
    assert detect(out) == []


def test_hash_is_stable_and_normalised():
    a = R.pseudonym("PHONE", "+44 7700 900123", KEY)
    b = R.pseudonym("PHONE", "+447700900123", KEY)
    c = R.pseudonym("EMAIL", "Asha@Example.com", KEY)
    d = R.pseudonym("EMAIL", "asha@example.com", KEY)
    assert a == b and c == d
    assert a.startswith("[PHONE:") and len(a) == len("[PHONE:]") + 12


def test_hash_depends_on_key_and_type():
    assert R.pseudonym("EMAIL", "a@example.com", KEY) != R.pseudonym("EMAIL", "a@example.com", b"another-secret-key-xyz")
    assert R.pseudonym("PHONE", "0123456789", KEY) != R.pseudonym("US_SSN", "0123456789", KEY)


def test_hash_without_key_fails():
    with pytest.raises(ValueError, match="secret key"):
        redact_text("a@example.com", Options(strategy="hash"))


def test_unknown_strategy():
    with pytest.raises(ValueError, match="unknown strategy"):
        redact_text("a@example.com", Options(strategy="rot13"))


def test_apply_rejects_overlaps():
    f = detect("a@example.com")[0]
    with pytest.raises(ValueError):
        R.apply("a@example.com", [f, f])


def test_apply_keeps_surrounding_text():
    text = "before a@example.com after"
    assert R.apply(text, detect(text)) == "before [REDACTED:EMAIL] after"


def test_partial_keeps_names_fully_masked():
    out, _ = redact_text('name="Asha Verma"', Options(strategy="partial"))
    assert out == 'name="[REDACTED:PERSON_NAME]"'


def test_no_findings_returns_input():
    assert redact_text("nothing to see", Options())[0] == "nothing to see"


@pytest.mark.parametrize("t,a,b", [("IBAN", "GB82 WEST 1234", "gb82west1234"), ("CARD", "4111-1111", "4111 1111"),
                                   ("PERSON_NAME", "Asha  Verma", "asha verma")])
def test_normalise(t, a, b):
    assert R.normalise(t, a) == R.normalise(t, b)
