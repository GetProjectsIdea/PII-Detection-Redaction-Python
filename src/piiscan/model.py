"""Data classes shared by the detectors, scanners, redactors and reports."""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class PIIType:
    name: str
    label: str
    severity: str
    priority: int
    description: str


@dataclass
class Finding:
    """One piece of personal data found in a text.

    ``value`` holds the raw match so it can be redacted. It is never written to
    a report: reports only use :attr:`preview`, which is already masked.
    """

    type: str
    start: int
    end: int
    value: str = field(repr=False)
    severity: str = "medium"
    confidence: str = "high"
    reason: str = ""
    path: str = ""
    line: int = 1
    column: int = 1
    location: str = ""  # e.g. CSV "row 3, column 'email'" or JSON "$.users[0].email"

    @property
    def preview(self) -> str:
        from .redact import partial_mask
        return partial_mask(self.type, self.value)

    def to_dict(self) -> dict:
        return {"type": self.type, "severity": self.severity, "confidence": self.confidence,
                "path": self.path, "line": self.line, "column": self.column,
                "location": self.location, "preview": self.preview, "reason": self.reason}


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    errors: list[str] = field(default_factory=list)

    def counts_by_type(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.type] = out.get(f.type, 0) + 1
        return dict(sorted(out.items(), key=lambda kv: (-kv[1], kv[0])))

    def counts_by_severity(self) -> dict[str, int]:
        out = {"high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            out[f.severity] += 1
        return out

    def max_severity(self) -> int:
        return max((SEVERITY_RANK[f.severity] for f in self.findings), default=0)
