"""Redaction strategies: mask, partial and keyed hash (pseudonymisation).

* ``mask``    -> ``[REDACTED:EMAIL]``. Safest, nothing of the value is left.
* ``partial`` -> ``a***@example.com``, ``**** **** **** 1111``. Keeps just enough
  for support staff to recognise a record.
* ``hash``    -> ``[EMAIL:5e1c0f9a2b7d]``. The same input always gives the same
  token, so you can still count and join records. It uses HMAC-SHA256 with a
  secret key, because a plain hash of a phone number can be reversed by simply
  hashing every possible phone number.

Every strategy is idempotent: redacting already-redacted text changes nothing.
"""
from __future__ import annotations

import hashlib
import hmac
import re

from .model import Finding

STRATEGIES = ("mask", "partial", "hash")
FULL_MASK_TYPES = {"PASSPORT_MRZ", "PERSON_NAME", "ADDRESS"}


def _mask_digits(s: str, keep_last: int) -> str:
    total = sum(ch.isdigit() for ch in s)
    seen, out = 0, []
    for ch in s:
        if ch.isdigit():
            seen += 1
            out.append(ch if seen > total - keep_last else "*")
        else:
            out.append(ch)
    return "".join(out)


def _mask_alnum(s: str, keep_first: int, keep_last: int) -> str:
    total = sum(ch.isalnum() for ch in s)
    seen, out = 0, []
    for ch in s:
        if ch.isalnum():
            seen += 1
            out.append(ch if seen <= keep_first or seen > total - keep_last else "*")
        else:
            out.append(ch)
    return "".join(out)


def partial_mask(pii_type: str, value: str) -> str:
    """Return a masked preview that keeps a small, safe part of the value."""
    if pii_type == "EMAIL":
        local, _, domain = value.rpartition("@")
        return (local[:1] or "*") + "***@" + domain
    if pii_type in ("CARD", "PHONE"):
        return _mask_digits(value, 4 if pii_type == "CARD" else 3)
    if pii_type == "IBAN":
        return _mask_alnum(value, 2, 4)
    if pii_type == "US_SSN":
        return _mask_digits(value, 4)
    if pii_type == "UK_NINO":
        return re.sub(r"\d", "*", value)
    if pii_type == "DOB":
        m = re.search(r"\d{4}", value)
        return re.sub(r"\d", "*", value[:m.start()]) + m.group(0) + re.sub(r"\d", "*", value[m.end():]) if m else "**"
    if pii_type == "IP_ADDRESS":
        return value.rsplit(".", 1)[0] + ".*"
    if pii_type == "UK_POSTCODE":
        s = value.strip()
        return s.split(" ")[0] + " ***" if " " in s else s[:-3] + "***"
    return f"[REDACTED:{pii_type}]"


def normalise(pii_type: str, value: str) -> str:
    """Canonical form so ``+44 7700 900123`` and ``+447700900123`` hash the same."""  # pii:ignore (Ofcom drama range)
    if pii_type == "EMAIL":
        return value.strip().lower()
    if pii_type in ("CARD", "PHONE", "US_SSN"):
        return "".join(ch for ch in value if ch.isdigit())
    if pii_type in ("IBAN", "UK_NINO", "UK_POSTCODE"):
        return re.sub(r"[\s-]", "", value).upper()
    return " ".join(value.split()).lower()


def pseudonym(pii_type: str, value: str, key: bytes) -> str:
    """Keyed, stable token: 12 hex characters of HMAC-SHA256 (the detector skips this exact shape)."""
    digest = hmac.new(key, f"{pii_type}\x00{normalise(pii_type, value)}".encode(), hashlib.sha256).hexdigest()
    return f"[{pii_type}:{digest[:12]}]"


def replacement(f: Finding, strategy: str = "mask", key: bytes | None = None) -> str:
    if strategy == "mask":
        return f"[REDACTED:{f.type}]"
    if strategy == "partial":
        return f"[REDACTED:{f.type}]" if f.type in FULL_MASK_TYPES else partial_mask(f.type, f.value)
    if strategy == "hash":
        if not key:
            raise ValueError("the hash strategy needs a secret key (set PIISCAN_KEY)")
        return pseudonym(f.type, f.value, key)
    raise ValueError(f"unknown strategy {strategy!r}; choose from {', '.join(STRATEGIES)}")


def apply(text: str, findings: list[Finding], strategy: str = "mask", key: bytes | None = None) -> str:
    """Replace every finding in *text* (findings must not overlap)."""
    out, pos = [], 0
    for f in sorted(findings, key=lambda f: f.start):
        if f.start < pos:
            raise ValueError("overlapping findings")
        out.append(text[pos:f.start])
        out.append(replacement(f, strategy, key))
        pos = f.end
    out.append(text[pos:])
    return "".join(out)
