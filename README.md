# PII Detection and Redaction in Python

[![CI](https://github.com/GetProjectsIdea/PII-Detection-Redaction-Python/actions/workflows/ci.yml/badge.svg)](https://github.com/GetProjectsIdea/PII-Detection-Redaction-Python/actions/workflows/ci.yml)
![Python 3.10-3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**piiscan** finds personal data (PII) in log files, CSV/TSV exports, JSON and JSON Lines, and whole code
repositories, then writes **redacted copies** you can safely share, commit or send to a vendor.

Full step-by-step tutorial: **https://getprojects.org/pii-detection-python/**

![piiscan scanning synthetic log and JSON files](docs/screenshots/cli-terminal.webp)

## What it detects

| Type | Severity | How it is validated |
|---|---|---|
| `PASSPORT_MRZ` | high | ICAO 9303 TD3 line with all four 7-3-1 check digits |
| `IBAN` | high | Country length table + ISO 7064 mod-97 |
| `CARD` | high | 13-19 digits, issuer prefix, Luhn checksum |
| `UK_NINO` | high | HMRC prefix/suffix rules (no D, F, I, Q, U, V; no BG, GB, KN, NK, NT, TN, ZZ) |
| `US_SSN` | high | `AAA-GG-SSSS` with never-issued ranges rejected; bare 9 digits only next to an SSN keyword |
| `EMAIL` | medium | Syntax rules for local part and domain labels |
| `DOB` | medium | A real calendar date next to "dob", "date of birth", "born"... or in a DOB column |
| `PHONE` | medium | International `+CC`, UK national and US formats, 10-15 digits |
| `PERSON_NAME`, `ADDRESS` | medium | Values of CSV columns / JSON keys such as `full_name`, `surname`, `address`, or quoted `name="..."` in logs |
| `IP_ADDRESS` | low | Valid IPv4; loopback, link-local, multicast and version strings skipped |
| `UK_POSTCODE` | low | Royal Mail format |

Overlapping matches are resolved by priority, so a card number is never also reported as a phone number.

## Install

```bash
git clone https://github.com/GetProjectsIdea/PII-Detection-Redaction-Python.git
cd PII-Detection-Redaction-Python
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

No third-party runtime dependencies: the scanner uses only the Python standard library (3.10+).

## Usage

```bash
piiscan demo --dir piiscan-demo            # synthetic sample files (all data is fake)
piiscan scan piiscan-demo                  # report; exit 1 on medium or high findings
piiscan scan . -f sarif -o pii.sarif       # SARIF 2.1.0 for GitHub code scanning
piiscan scan logs/ --types email,phone --fail-on low
piiscan redact piiscan-demo -o clean                     # [REDACTED:EMAIL]
piiscan redact data.csv -o data.clean.csv -s partial     # a***@example.com, **** 1111
PIISCAN_KEY="long random secret" piiscan redact events.jsonl -o events.clean.jsonl -s hash   # [EMAIL:5e1c0f9a2b7d]
piiscan types
```

* Reports **never** print the raw value, only a masked preview.
* `redact` never edits files in place: it writes a copy (file or whole folder tree).
* `--allow REGEX` skips values such as your own support address; a line containing `pii:ignore` is skipped.
* `--exclude GLOB` skips files; `.git`, `node_modules`, virtualenvs and caches are skipped by default, as are binary and oversized files.

### Redaction strategies

| Strategy | Example | Use it when |
|---|---|---|
| `mask` (default) | `[REDACTED:EMAIL]` | You do not need the value at all |
| `partial` | `a***@example.com`, `**** **** **** 1111` | Support staff must recognise a record |
| `hash` | `[EMAIL:5e1c0f9a2b7d]` | You still need to count or join records (pseudonymisation) |

`hash` uses HMAC-SHA256 with a secret key from `$PIISCAN_KEY` (at least 16 characters). A plain unkeyed hash
of a phone number or date of birth can be reversed by hashing every possible value, which is why a key is required.
Keep the key separate from the redacted data. Pseudonymised data is still personal data under GDPR.

![Redacting a CSV with the partial strategy and JSON Lines with keyed hashes](docs/screenshots/redact-before-after.webp)

### Python API

```python
from piiscan import Options, detect, redact_text

for f in detect("call +44 7700 900123 or mail asha@example.com"):  # pii:ignore (synthetic example)
    print(f.type, f.line, f.column, f.preview)

clean, findings = redact_text(open("app.log").read(), Options(strategy="partial"))
```

### Pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/GetProjectsIdea/PII-Detection-Redaction-Python
    rev: v1.0.0
    hooks:
      - id: piiscan
```

## Tests

```bash
python -m pytest -q      # 278 tests, offline, under a second
ruff check src tests
```

CI runs the tests on Python 3.10, 3.11, 3.12 and 3.13, scans this repository for personal data, and checks
that every redaction strategy leaves the demo files clean.

![pytest results](docs/screenshots/pytest-passed.webp)

## How it works

![Architecture](docs/screenshots/architecture.webp)

1. **Candidates**: one regular expression per type finds things that *look* like PII.
2. **Validators**: checksums and format rules (Luhn, mod-97, MRZ check digits, HMRC NINO rules, SSN ranges, real dates) drop look-alikes.
3. **Context**: dates and bare 9-digit numbers count only next to keywords; CSV headers and JSON keys add hints for names, addresses and dates.
4. **Overlap resolution**: highest priority, then longest match wins.
5. **Output**: text, JSON or SARIF reports with masked previews, or redacted copies that keep the CSV/JSON structure.

## Limits

* Regex and validators cannot find free-text names in sentences ("I spoke to Asha yesterday"). For that, add a
  named-entity model (for example spaCy or Microsoft Presidio) as a second stage.
* Formats outside the list above (for example other national ID numbers) need a new rule; see `detectors.py`.
* No scanner is complete. Use it as one control next to data minimisation, access control and log retention limits.

## Safe use

All sample data is synthetic: `example.com/.org/.net` emails, Ofcom drama-range UK numbers, US 555-01xx numbers,
documentation IP ranges, public test card numbers and the public ICAO specimen passport line. Only scan data you
are allowed to process, and keep reports, keys and redacted outputs under the same access controls as the source.

## License

MIT © Pardeep Patel. See [LICENSE](LICENSE).
