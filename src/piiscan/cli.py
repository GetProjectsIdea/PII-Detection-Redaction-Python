"""Command line interface: piiscan scan | redact | types | demo."""
from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
from importlib import resources
from pathlib import Path

from . import __version__
from .detectors import TYPES
from .model import SEVERITY_RANK
from .redact import STRATEGIES
from .report import FORMATS, text_report
from .scanner import Options, redact_path, scan_paths

FAIL_ON = ("low", "medium", "high", "none")


def _types(s: str | None) -> list[str] | None:
    if not s:
        return None
    out = [t.strip().upper() for t in s.split(",") if t.strip()]
    bad = [t for t in out if t not in TYPES]
    if bad:
        raise argparse.ArgumentTypeError(f"unknown type(s): {', '.join(bad)} (see 'piiscan types')")
    return out


def _allow(values: list[str]) -> list[re.Pattern]:
    try:
        return [re.compile(v) for v in values]
    except re.error as e:
        raise SystemExit(f"piiscan: bad --allow regex: {e}") from None


def _use_color(choice: str, stream) -> bool:
    if choice == "always":
        return True
    if choice == "never" or os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="piiscan", description="Find and redact personal data (PII) in logs, CSV, JSON and repos.")
    ap.add_argument("--version", action="version", version=f"piiscan {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--types", type=_types, help="comma separated PII types to look for (default: all)")
        p.add_argument("--allow", action="append", default=[], metavar="REGEX", help="ignore values that fully match REGEX (repeatable)")
        p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip files matching GLOB (repeatable)")
        p.add_argument("--max-bytes", type=int, default=5_000_000, help="skip files larger than this (default 5 MB)")

    s = sub.add_parser("scan", help="report personal data without changing anything")
    s.add_argument("paths", nargs="+")
    s.add_argument("-f", "--format", choices=["text", *FORMATS], default="text")
    s.add_argument("-o", "--output", help="write the report to a file")
    s.add_argument("--fail-on", choices=FAIL_ON, default="medium", help="exit 1 if a finding is at least this severe (default medium)")
    s.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    common(s)

    r = sub.add_parser("redact", help="write redacted copies of a file or folder")
    r.add_argument("input")
    r.add_argument("-o", "--output", required=True, help="output file or folder (must differ from the input)")
    r.add_argument("-s", "--strategy", choices=STRATEGIES, default="mask")
    r.add_argument("--key-env", default="PIISCAN_KEY", help="environment variable holding the secret key for --strategy hash")
    common(r)

    sub.add_parser("types", help="list the PII types piiscan can detect")
    d = sub.add_parser("demo", help="write synthetic demo files that contain fake personal data")
    d.add_argument("--dir", default="piiscan-demo")
    return ap


def cmd_scan(a) -> int:
    opts = Options(types=a.types, allow=_allow(a.allow), exclude=a.exclude, max_bytes=a.max_bytes)
    res = scan_paths(a.paths, opts)
    out = sys.stdout
    if a.format == "text":
        report = text_report(res, color=_use_color(a.color, out) and not a.output)
    else:
        report = FORMATS[a.format](res)
    if a.output:
        Path(a.output).parent.mkdir(parents=True, exist_ok=True)
        Path(a.output).write_text(report + "\n", encoding="utf-8")
        print(f"Wrote {a.format} report with {len(res.findings)} finding(s) to {a.output}")
    else:
        print(report)
    if res.errors and not res.files_scanned:
        return 2
    if a.fail_on != "none" and res.max_severity() >= SEVERITY_RANK[a.fail_on]:
        return 1
    return 0


def cmd_redact(a) -> int:
    key = None
    if a.strategy == "hash":
        raw = os.environ.get(a.key_env, "")
        if len(raw) < 16:
            print(f"piiscan: --strategy hash needs a secret of at least 16 characters in ${a.key_env}", file=sys.stderr)
            return 2
        key = raw.encode()
    opts = Options(types=a.types, allow=_allow(a.allow), exclude=a.exclude, max_bytes=a.max_bytes, strategy=a.strategy, key=key)
    try:
        res = redact_path(a.input, a.output, opts)
    except (FileNotFoundError, ValueError) as e:
        print(f"piiscan: {e}", file=sys.stderr)
        return 2
    by = ", ".join(f"{k} {v}" for k, v in res.counts_by_type().items()) or "nothing to redact"
    print(f"Redacted {len(res.findings)} value(s) in {res.files_scanned} file(s) -> {a.output} [{a.strategy}] ({by})")
    if res.files_skipped:
        print(f"Skipped {res.files_skipped} binary or oversized file(s); they were not copied.")
    return 0


def cmd_types() -> int:
    for t in TYPES.values():
        print(f"{t.name:<13} {t.severity:<7} {t.description}")
    return 0


def cmd_demo(a) -> int:
    dst = Path(a.dir)
    dst.mkdir(parents=True, exist_ok=True)
    src = resources.files("piiscan") / "demo"
    n = 0
    for item in sorted(src.iterdir(), key=lambda x: x.name):
        if item.is_file():
            with resources.as_file(item) as fp:
                shutil.copy(fp, dst / item.name)
            n += 1
    print(f"Wrote {n} synthetic demo files to {dst}/ (all personal data in them is fake)")
    return 0


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    if a.cmd == "scan":
        return cmd_scan(a)
    if a.cmd == "redact":
        return cmd_redact(a)
    if a.cmd == "types":
        return cmd_types()
    return cmd_demo(a)
