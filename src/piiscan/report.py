"""Text, JSON and SARIF reports. Reports never contain raw personal data, only masked previews."""
from __future__ import annotations

import hashlib
import json

from . import __version__
from .detectors import TYPES
from .model import ScanResult

COLORS = {"high": "1;31", "medium": "33", "low": "36"}


def _c(s: str, code: str, color: bool) -> str:
    return f"\x1b[{code}m{s}\x1b[0m" if color else s


def text_report(res: ScanResult, color: bool = False) -> str:
    lines = []
    for f in sorted(res.findings, key=lambda f: (f.path, f.line, f.column)):
        sev = _c(f"{f.severity.upper():<6}", COLORS[f.severity], color)
        where = f"{f.path}:{f.line}:{f.column}" if f.path else f"line {f.line}:{f.column}"
        extra = f"  ({f.location})" if f.location else ""
        lines.append(f"{sev} {f.type:<13} {where:<34} {f.preview}{_c(extra, '2', color)}")
    sev = res.counts_by_severity()
    lines.append("")
    if res.findings:
        by_type = ", ".join(f"{k} {v}" for k, v in res.counts_by_type().items())
        lines.append(_c(f"{len(res.findings)} findings in {res.files_scanned} file(s): "
                        f"{sev['high']} high, {sev['medium']} medium, {sev['low']} low", "1", color))
        lines.append(f"By type: {by_type}")
    else:
        lines.append(_c(f"No personal data found in {res.files_scanned} file(s).", "1;32", color))
    if res.files_skipped:
        lines.append(f"Skipped {res.files_skipped} binary or oversized file(s).")
    for e in res.errors:
        lines.append(f"error: {e}")
    return "\n".join(lines)


def json_report(res: ScanResult) -> str:
    return json.dumps({"tool": "piiscan", "version": __version__, "files_scanned": res.files_scanned,
                       "files_skipped": res.files_skipped, "summary": {"by_severity": res.counts_by_severity(),
                                                                         "by_type": res.counts_by_type()},
                       "findings": [f.to_dict() for f in res.findings], "errors": res.errors}, indent=2)


LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def sarif_report(res: ScanResult) -> str:
    used = sorted({f.type for f in res.findings})
    rules = [{"id": t, "name": TYPES[t].label.title().replace(" ", "").replace("(", "").replace(")", ""),
              "shortDescription": {"text": TYPES[t].label},
              "fullDescription": {"text": TYPES[t].description},
              "defaultConfiguration": {"level": LEVEL[TYPES[t].severity]},
              "properties": {"tags": ["privacy", "pii"]}} for t in used]
    results = []
    for f in res.findings:
        # The fingerprint uses location and type only, never the value itself.
        fp = hashlib.sha256(f"{f.path}|{f.type}|{f.line}|{f.column}".encode()).hexdigest()[:32]
        results.append({"ruleId": f.type, "level": LEVEL[f.severity],
                        "message": {"text": f"{TYPES[f.type].label} found: {f.preview}" + (f" ({f.location})" if f.location else "")},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path or "stdin"},
                                                            "region": {"startLine": max(1, f.line), "startColumn": max(1, f.column)}}}],
                        "partialFingerprints": {"piiscan/v1": fp}})
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "piiscan", "version": __version__,
                            "informationUri": "https://github.com/GetProjectsIdea/PII-Detection-Redaction-Python", "rules": rules}},
        "results": results}]}
    return json.dumps(doc, indent=2)


FORMATS = {"json": json_report, "sarif": sarif_report}
