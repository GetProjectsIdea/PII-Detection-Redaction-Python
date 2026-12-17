"""Checksum and format validators that turn regex candidates into real findings.

A regex only says "this looks like a card number". A validator says "this
could actually be one". Validators keep false positives (order IDs, build
numbers, timestamps) out of your report.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import re

__all__ = [
    "digits", "luhn_ok", "card_ok", "iban_ok", "nino_ok", "ssn_ok", "mrz_check_digit",
    "mrz_td3_ok", "date_ok", "ipv4_ok", "phone_ok", "email_ok", "uk_postcode_ok", "IBAN_LENGTHS",
]


def digits(s: str) -> str:
    """Return only the ASCII digits of *s*."""
    return "".join(ch for ch in s if "0" <= ch <= "9")


# ---------------------------------------------------------------- payment cards
def luhn_ok(number: str) -> bool:
    """Luhn (mod 10) checksum used by payment card numbers (ISO/IEC 7812)."""
    d = digits(number)
    if not d:
        return False
    total = 0
    for i, ch in enumerate(reversed(d)):
        n = ord(ch) - 48
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


_CARD_PREFIX = re.compile(r"^(4|5[1-5]|2[2-7]|3[47]|6(?:011|5|4[4-9])|35|3(?:0[0-5]|[68]))")


def card_ok(number: str) -> bool:
    """13-19 digits, a known issuer prefix, the Luhn check, and not all one digit."""
    d = digits(number)
    if not 13 <= len(d) <= 19:
        return False
    if len(set(d)) == 1:
        return False
    if not _CARD_PREFIX.match(d):
        return False
    return luhn_ok(d)


# ---------------------------------------------------------------- IBAN (ISO 13616)
IBAN_LENGTHS = {
    "AD": 24, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18,
    "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GI": 23, "GR": 27, "HR": 21, "HU": 28,
    "IE": 22, "IS": 26, "IT": 27, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31,
    "NL": 18, "NO": 15, "PL": 28, "PT": 25, "RO": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27,
}


def iban_ok(value: str) -> bool:
    """Country length table plus the ISO 7064 mod-97 check (remainder must be 1)."""
    s = re.sub(r"[\s-]", "", value).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", s):
        return False
    if IBAN_LENGTHS.get(s[:2]) != len(s):
        return False
    rearranged = s[4:] + s[:4]
    num = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(num) % 97 == 1


# ---------------------------------------------------------------- UK National Insurance number
_NINO_BAD_PREFIX = {"BG", "GB", "KN", "NK", "NT", "TN", "ZZ"}


def nino_ok(value: str) -> bool:
    """HMRC format rules: 2 letters, 6 digits, suffix A-D, with the published prefix exclusions."""
    s = re.sub(r"\s", "", value).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{6}[A-D]", s):
        return False
    a, b = s[0], s[1]
    if a in "DFIQUV" or b in "DFIQUV" or b == "O":
        return False
    return s[:2] not in _NINO_BAD_PREFIX


# ---------------------------------------------------------------- US Social Security number
def ssn_ok(value: str) -> bool:
    """Reject the area/group/serial combinations that are never issued."""
    d = digits(value)
    if len(d) != 9:
        return False
    area, group, serial = d[:3], d[3:5], d[5:]
    if area in ("000", "666") or area[0] == "9":
        return False
    return group != "00" and serial != "0000"


# ---------------------------------------------------------------- passport MRZ (ICAO 9303, TD3)
def _mrz_val(ch: str) -> int:
    if ch.isdigit():
        return int(ch)
    if ch == "<":
        return 0
    return ord(ch) - 55  # A=10 ... Z=35


def mrz_check_digit(field: str) -> int:
    """Weighted 7-3-1 checksum used in machine readable zones."""
    weights = (7, 3, 1)
    return sum(_mrz_val(ch) * weights[i % 3] for i, ch in enumerate(field)) % 10


def mrz_td3_ok(line2: str) -> bool:
    """Validate the second line of a passport MRZ (44 characters, four check digits)."""
    s = line2.strip()
    if not re.fullmatch(r"[A-Z0-9<]{44}", s):
        return False

    def ok(field: str, cd: str) -> bool:
        return cd.isdigit() and mrz_check_digit(field) == int(cd)

    if not ok(s[0:9], s[9]) or not ok(s[13:19], s[19]) or not ok(s[21:27], s[27]):
        return False
    composite = s[0:10] + s[13:20] + s[21:43]
    return ok(composite, s[43])


# ---------------------------------------------------------------- dates of birth
def date_ok(year: int, month: int, day: int, today: _dt.date | None = None) -> bool:
    """A real calendar date between 1900 and today."""
    today = today or _dt.date.today()
    try:
        d = _dt.date(year, month, day)
    except ValueError:
        return False
    return _dt.date(1900, 1, 1) <= d <= today


# ---------------------------------------------------------------- network identifiers
def ipv4_ok(value: str) -> bool:
    """A syntactically valid IPv4 address that could identify a device.

    Loopback, unspecified, link-local, broadcast and multicast addresses are
    skipped because they never point at a person.
    """
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast
                or ip == ipaddress.IPv4Address("255.255.255.255"))


def phone_ok(value: str) -> bool:
    """Between 10 and 15 digits (E.164 maximum) and not a run of one digit."""
    d = digits(value)
    if not 10 <= len(d) <= 15:
        return False
    if d in "0123456789012345" or d in "9876543210987654":  # keyboard runs, not phone numbers
        return False
    return len(set(d)) > 2


def email_ok(value: str) -> bool:
    local, _, domain = value.rpartition("@")
    if not local or len(local) > 64 or len(value) > 254:
        return False
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    labels = domain.split(".")
    if len(labels) < 2 or not re.fullmatch(r"[A-Za-z]{2,24}", labels[-1]):
        return False
    return all(lbl and not lbl.startswith("-") and not lbl.endswith("-") for lbl in labels)


def uk_postcode_ok(value: str) -> bool:
    s = re.sub(r"\s", "", value).upper()
    return bool(re.fullmatch(r"(GIR0AA|[A-PR-UWYZ][A-HK-Y]?\d[A-Z\d]?\d[ABD-HJLNP-UW-Z]{2})", s))
