"""Regex + validator detectors for common personal data (PII).

Every detector has three parts:

1. a regular expression that finds *candidates*,
2. a validator (checksum or format rule) that throws away look-alikes, and
3. optional context words that must appear nearby for ambiguous types such as
   dates of birth or unformatted social security numbers.

Overlapping candidates are resolved by priority, so a card number is never also
reported as a phone number.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from . import validators as v
from .model import Finding, PIIType

TYPES: dict[str, PIIType] = {t.name: t for t in [
    PIIType("PASSPORT_MRZ", "Passport MRZ line", "high", 100, "Machine readable zone line of a passport (ICAO 9303 TD3) with valid check digits"),
    PIIType("IBAN", "IBAN", "high", 90, "International bank account number with a valid mod-97 checksum"),
    PIIType("CARD", "Payment card number", "high", 85, "13-19 digit card number with an issuer prefix and a valid Luhn checksum"),
    PIIType("UK_NINO", "UK National Insurance number", "high", 80, "UK NINO that follows HMRC prefix and suffix rules"),
    PIIType("US_SSN", "US Social Security number", "high", 75, "US SSN in AAA-GG-SSSS form, or 9 digits next to an SSN keyword"),
    PIIType("EMAIL", "Email address", "medium", 70, "Email address"),
    PIIType("DOB", "Date of birth", "medium", 60, "A real calendar date next to a birth keyword or in a DOB column"),
    PIIType("PHONE", "Phone number", "medium", 50, "International (+CC), UK national or US style phone number"),
    PIIType("IP_ADDRESS", "IP address", "low", 40, "Public or private IPv4 address (an online identifier)"),
    PIIType("UK_POSTCODE", "UK postcode", "low", 30, "UK postcode in the Royal Mail format"),
    PIIType("PERSON_NAME", "Person name (field)", "medium", 20, "Value of a CSV column or JSON key named like a person's name"),
    PIIType("ADDRESS", "Street address (field)", "medium", 20, "Value of a CSV column or JSON key named like a postal address"),
]}

FIELD_ONLY = {"PERSON_NAME", "ADDRESS"}

DOB_CONTEXT = re.compile(
    r"(?i)(\bdob\b|d\.o\.b|date[ _-]?of[ _-]?birth|birth[ _-]?date|birthday|\bborn\b|geburtsdatum|date de naissance|fecha de nacimiento)")
SSN_CONTEXT = re.compile(r"(?i)(\bssn\b|social[ _-]?security|\bsocsec\b)")
KEY_VALUE = re.compile(
    r"""(?<![\w-])["']?(?P<key>[A-Za-z_][\w-]{1,40})["']?\s*[:=]\s*(?:"(?P<dq>[^"\n]{1,300})"|'(?P<sq>[^'\n]{1,300})'|(?P<bare>[^\s,;"'{}\[\]]{1,100}))""")
PLACEHOLDER = re.compile(r"\[(?:REDACTED:[A-Z_]+|[A-Z_]+:[0-9a-f]{12})\]")
VERSION_CONTEXT = re.compile(r"(?i)(version\w*|\bver|\bv)\W{0,4}$")


@dataclass(frozen=True)
class Rule:
    type: str
    pattern: re.Pattern
    validate: Callable[[re.Match, str], tuple[int, int] | None]
    reason: str


def _span(m: re.Match) -> tuple[int, int]:
    return m.span()


def _simple(check: Callable[[str], bool]):
    def inner(m: re.Match, text: str):
        return _span(m) if check(m.group(0)) else None
    return inner


def _near(rx: re.Pattern, text: str, start: int, end: int, before: int = 40, after: int = 20) -> bool:
    return bool(rx.search(text[max(0, start - before):start])) or bool(rx.search(text[end:end + after]))


def _iban(m: re.Match, text: str):
    raw = m.group(0)
    want = v.IBAN_LENGTHS.get(raw[:2].upper())
    if not want:
        return None
    # The regex may swallow a trailing word; trim to the country's exact length.
    count, end = 0, 0
    for i, ch in enumerate(raw):
        if ch.isalnum():
            count += 1
            if count == want:
                end = i + 1
                break
    if not end or not v.iban_ok(raw[:end]):
        return None
    nxt = text[m.start() + end:m.start() + end + 1]
    if nxt.isalnum():
        return None
    return m.start(), m.start() + end


def _ip(m: re.Match, text: str):
    if not v.ipv4_ok(m.group(0)):
        return None
    if VERSION_CONTEXT.search(text[max(0, m.start() - 24):m.start()]):
        return None
    return _span(m)


def _ssn_bare(m: re.Match, text: str):
    if not v.ssn_ok(m.group(0)):
        return None
    return _span(m) if _near(SSN_CONTEXT, text, m.start(), m.end()) else None


def _dob_ymd(m: re.Match, text: str):
    y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if not v.date_ok(y, mo, d):
        return None
    return _span(m) if _near(DOB_CONTEXT, text, m.start(), m.end()) else None


def _dob_dmy(m: re.Match, text: str):
    a, b, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if not (v.date_ok(y, b, a) or v.date_ok(y, a, b)):  # accept DD/MM/YYYY or MM/DD/YYYY
        return None
    return _span(m) if _near(DOB_CONTEXT, text, m.start(), m.end()) else None


def _phone(m: re.Match, text: str):
    s = m.group(0)
    if not v.phone_ok(s):
        return None
    # A bare run of digits glued to letters (e.g. an order id like ORD07700900123) is not a phone.
    if m.start() > 0 and text[m.start() - 1].isalpha():
        return None
    return _span(m)


RULES: list[Rule] = [
    Rule("PASSPORT_MRZ", re.compile(
        r"(?<![A-Z0-9<])[A-Z0-9<]{9}\d[A-Z<]{3}\d{7}[MFX<]\d{7}[A-Z0-9<]{14}[0-9<]\d(?![A-Z0-9<])"),
        _simple(v.mrz_td3_ok), "MRZ check digits valid"),
    Rule("IBAN", re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]){10,30}"), _iban, "mod-97 checksum valid"),
    Rule("CARD", re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d])"), _simple(v.card_ok), "issuer prefix and Luhn checksum valid"),
    Rule("UK_NINO", re.compile(r"(?<![A-Za-z0-9])[A-Z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-D](?![A-Za-z0-9])"), _simple(v.nino_ok),
         "HMRC prefix and suffix rules pass"),
    Rule("US_SSN", re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])"), _simple(v.ssn_ok), "SSN area/group/serial valid"),
    Rule("US_SSN", re.compile(r"(?<![\d-])\d{3} ?\d{2} ?\d{4}(?![\d-])"), _ssn_bare, "9 digits next to an SSN keyword"),
    Rule("EMAIL", re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}(?![A-Za-z0-9-])"),
         _simple(v.email_ok), "email syntax valid"),
    Rule("DOB", re.compile(r"(?<!\d)(\d{4})-(\d{1,2})-(\d{1,2})(?!\d)"), _dob_ymd, "date next to a birth keyword"),
    Rule("DOB", re.compile(r"(?<!\d)(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})(?!\d)"), _dob_dmy, "date next to a birth keyword"),
    Rule("PHONE", re.compile(r"(?<![\w+])\+\d{1,3}(?:[ .-]?\(\d{1,4}\))?(?:[ .-]?\d{2,5}){2,5}(?!\d)"), _phone, "international phone format"),
    Rule("PHONE", re.compile(r"(?<![\w+-])0\d{2,4}[ -]?\d{3,4}[ -]?\d{3,4}(?![\d-])"), _phone, "UK national phone format"),
    Rule("PHONE", re.compile(r"(?<![\w+-])(?:\(\d{3}\) ?|\d{3}[.-])\d{3}[.-]\d{4}(?![\d-])"), _phone, "US phone format"),
    Rule("IP_ADDRESS", re.compile(r"(?<![\w.-])(?:\d{1,3}\.){3}\d{1,3}(?![\w.-])"), _ip, "valid IPv4 address"),
    Rule("UK_POSTCODE", re.compile(r"(?<![A-Za-z0-9])[A-Z]{1,2}\d[A-Z\d]? ?\d[A-Z]{2}(?![A-Za-z0-9])"), _simple(v.uk_postcode_ok),
         "Royal Mail postcode format"),
]

# Loose whole-value checks used when a CSV column or JSON key tells us what the value is.
_HINT_DATE = [re.compile(r"(\d{4})-(\d{1,2})-(\d{1,2})"), re.compile(r"(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})")]


def _hint_dob(value: str) -> bool:
    s = value.strip()
    m = _HINT_DATE[0].fullmatch(s)
    if m:
        return v.date_ok(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    m = _HINT_DATE[1].fullmatch(s)
    if m:
        a, b, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
        return v.date_ok(y, b, a) or v.date_ok(y, a, b)
    return False


HINT_CHECKS: dict[str, Callable[[str], bool]] = {
    "DOB": _hint_dob,
    "PHONE": lambda s: bool(re.fullmatch(r"\+?[\d ().-]{10,20}", s.strip())) and v.phone_ok(s),
    "US_SSN": lambda s: bool(re.fullmatch(r"\d{3}-?\d{2}-?\d{4}", s.strip())) and v.ssn_ok(s),
    "UK_NINO": lambda s: v.nino_ok(s),
    "IP_ADDRESS": lambda s: v.ipv4_ok(s.strip()),
    "PERSON_NAME": lambda s: bool(re.search(r"[^\W\d_]", s)) and len(s.strip()) <= 120,
    "ADDRESS": lambda s: bool(re.search(r"[^\W\d_]", s)) and len(s.strip()) <= 300,
}

# Stricter shapes for names and addresses found as key=value pairs inside free text and code,
# where ``name = node.name`` or ``address: str`` must not be reported.
KV_FIELD_CHECKS: dict[str, Callable[[str], bool]] = {
    "PERSON_NAME": lambda s: bool(re.fullmatch(r"[A-Z][a-z'’.-]+(?: [A-Z][a-z'’.-]+){1,3}", s.strip())),
    "ADDRESS": lambda s: bool(re.search(r"\d", s) and re.search(r"[A-Za-z]{3,}", s) and re.search(r"[ ,]", s.strip())),
}

_FIELD_NAMES = {
    "PERSON_NAME": {"name", "fullname", "firstname", "lastname", "surname", "givenname", "familyname", "forename",
                    "customername", "patientname", "studentname", "employeename", "contactname", "middlename"},
    "ADDRESS": {"address", "streetaddress", "street", "addressline1", "addressline2", "homeaddress", "postaladdress",
                "billingaddress", "shippingaddress"},
    "DOB": {"dob", "dateofbirth", "birthdate", "birthday", "geburtsdatum", "datedenaissance"},
    "PHONE": {"phone", "phonenumber", "mobile", "mobilenumber", "tel", "telephone", "cell", "contactnumber", "msisdn"},
    "US_SSN": {"ssn", "socialsecuritynumber", "socialsecurity"},
    "UK_NINO": {"nino", "ninumber", "nationalinsurancenumber", "nationalinsurance"},
    "IP_ADDRESS": {"ip", "ipaddress", "clientip", "remoteaddr", "remoteip", "sourceip", "srcip", "xforwardedfor"},
}


def field_hint(name: str) -> str | None:
    """Map a CSV header or JSON key (``Date_of_Birth``, ``clientIp``...) to a PII type."""
    norm = re.sub(r"[^a-z0-9]", "", name.lower())
    for t, names in _FIELD_NAMES.items():
        if norm in names:
            return t
    return None


def _line_col(text: str, pos: int) -> tuple[int, int]:
    line = text.count("\n", 0, pos) + 1
    col = pos - (text.rfind("\n", 0, pos) + 1) + 1
    return line, col


def resolve_overlaps(cands: Iterable[Finding]) -> list[Finding]:
    """Keep the highest-priority, then longest, candidate where spans overlap."""
    chosen: list[Finding] = []
    for f in sorted(cands, key=lambda f: (-TYPES[f.type].priority, -(f.end - f.start), f.start)):
        if all(f.end <= c.start or f.start >= c.end for c in chosen):
            chosen.append(f)
    return sorted(chosen, key=lambda f: (f.start, f.end))


def detect(text: str, types: Iterable[str] | None = None, hint: str | None = None,
           allow: Iterable[re.Pattern] = (), ignore_marker: str = "pii:ignore") -> list[Finding]:
    """Find personal data in *text*.

    ``types`` limits the detectors. ``hint`` is a PII type implied by the field the
    text came from (CSV column or JSON key); if the whole value fits it, the whole
    value is reported even without context words. Values matching any ``allow``
    pattern, and lines containing ``ignore_marker``, are skipped.
    """
    wanted = set(types) if types else set(TYPES)
    unknown = wanted - set(TYPES)
    if unknown:
        raise ValueError(f"unknown PII type(s): {', '.join(sorted(unknown))}")
    allow = list(allow)
    cands: list[Finding] = []
    pinned: list[Finding] = []  # whole-field matches win over anything inside them
    if hint and hint in wanted and text.strip() and HINT_CHECKS.get(hint, lambda s: False)(text):
        lead = len(text) - len(text.lstrip())
        end = len(text.rstrip())
        pinned.append(Finding(hint, lead, end, text[lead:end], TYPES[hint].severity, "medium", "field name suggests " + TYPES[hint].label))
    elif hint is None:
        for m in KEY_VALUE.finditer(text):
            t = field_hint(m.group("key"))
            val = next(g for g in (m.group("dq"), m.group("sq"), m.group("bare")) if g is not None)
            quoted = m.group("bare") is None
            if t in FIELD_ONLY and not (quoted and KV_FIELD_CHECKS[t](val)):
                continue  # free text: only quoted, name- or address-shaped values count
            if t and t in wanted and val.strip() and HINT_CHECKS.get(t, lambda s: False)(val):
                gi = "dq" if m.group("dq") is not None else "sq" if m.group("sq") is not None else "bare"
                s, e = m.span(gi)
                f = Finding(t, s, e, text[s:e], TYPES[t].severity, "medium", f"value of key '{m.group('key')}'")
                (pinned if t in FIELD_ONLY else cands).append(f)
    for rule in RULES:
        if rule.type not in wanted:
            continue
        for m in rule.pattern.finditer(text):
            span = rule.validate(m, text)
            if span is None:
                continue
            s, e = span
            cands.append(Finding(rule.type, s, e, text[s:e], TYPES[rule.type].severity, "high", rule.reason))
    held = [m.span() for m in PLACEHOLDER.finditer(text)]
    if held:  # never re-detect inside tokens this tool wrote (keeps redaction idempotent)
        cands = [c for c in cands if all(c.end <= s or c.start >= e for s, e in held)]
        pinned = [p for p in pinned if all(p.end <= s or p.start >= e for s, e in held)]
    cands = [c for c in cands if all(c.end <= p.start or c.start >= p.end for p in pinned)]
    out = []
    for f in resolve_overlaps(cands + pinned):
        if any(rx.fullmatch(f.value) for rx in allow):
            continue
        ls = text.rfind("\n", 0, f.start) + 1
        le = text.find("\n", f.end)
        if ignore_marker and ignore_marker in text[ls:le if le != -1 else len(text)]:
            continue
        f.line, f.column = _line_col(text, f.start)
        out.append(f)
    return out
