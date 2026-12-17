"""Scan and redact plain text, log files, CSV/TSV, JSON and JSON Lines, and whole folders."""
from __future__ import annotations

import csv
import fnmatch
import io
import json
import os
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from . import redact as R
from .detectors import detect, field_hint
from .model import Finding, ScanResult

DEFAULT_EXCLUDE_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache",
                        ".pytest_cache", ".ruff_cache", ".tox", "dist", "build", ".idea", ".vscode"}
BINARY_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz",
                   ".7z", ".whl", ".so", ".dll", ".exe", ".pyc", ".class", ".jar", ".mp3", ".mp4", ".woff", ".woff2",
                   ".ttf", ".sqlite", ".db", ".parquet"}


@dataclass
class Options:
    types: list[str] | None = None
    allow: list[re.Pattern] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    max_bytes: int = 5_000_000
    strategy: str = "mask"
    key: bytes | None = None


def kind_of(path: str | Path) -> str:
    suf = Path(path).suffix.lower()
    if suf in (".csv", ".tsv"):
        return "csv"
    if suf == ".json":
        return "json"
    if suf in (".jsonl", ".ndjson"):
        return "jsonl"
    return "text"


def looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


# ------------------------------------------------------------------ text
def scan_text(text: str, opts: Options | None = None, path: str = "") -> list[Finding]:
    opts = opts or Options()
    found = detect(text, opts.types, allow=opts.allow)
    for f in found:
        f.path = path
    return found


def redact_text(text: str, opts: Options | None = None) -> tuple[str, list[Finding]]:
    opts = opts or Options()
    found = detect(text, opts.types, allow=opts.allow)
    return R.apply(text, found, opts.strategy, opts.key), found


# ------------------------------------------------------------------ CSV
def _dialect(sample: str, suffix: str) -> type[csv.Dialect] | csv.Dialect:
    if suffix == ".tsv":
        return csv.excel_tab
    try:
        return csv.Sniffer().sniff(sample, delimiters=",;|\t")
    except csv.Error:
        return csv.excel


def _csv_walk(text: str, suffix: str, opts: Options, path: str):
    dialect = _dialect(text[:4096], suffix)
    rows = list(csv.reader(io.StringIO(text, newline=""), dialect))
    header = rows[0] if rows else []
    hints = [field_hint(h) for h in header]
    return dialect, rows, header, hints


def scan_csv(text: str, opts: Options | None = None, path: str = "", suffix: str = ".csv") -> list[Finding]:
    opts = opts or Options()
    _, rows, header, hints = _csv_walk(text, suffix, opts, path)
    out = []
    for r, row in enumerate(rows[1:], start=2):
        for c, cell in enumerate(row):
            hint = hints[c] if c < len(hints) else None
            for f in detect(cell, opts.types, hint=hint, allow=opts.allow):
                col = header[c] if c < len(header) else str(c + 1)
                f.path, f.line, f.column, f.location = path, r, c + 1, f"row {r}, column '{col}'"
                out.append(f)
    return out


def redact_csv(text: str, opts: Options | None = None, suffix: str = ".csv") -> tuple[str, list[Finding]]:
    opts = opts or Options()
    dialect, rows, header, hints = _csv_walk(text, suffix, opts, "")
    buf = io.StringIO(newline="")
    w = csv.writer(buf, dialect, lineterminator="\n")
    found: list[Finding] = []
    if rows:
        w.writerow(header)
    for row in rows[1:]:
        new = []
        for c, cell in enumerate(row):
            fs = detect(cell, opts.types, hint=hints[c] if c < len(hints) else None, allow=opts.allow)
            found += fs
            new.append(R.apply(cell, fs, opts.strategy, opts.key))
        w.writerow(new)
    return buf.getvalue(), found


# ------------------------------------------------------------------ JSON
def _walk_json(node, path: str, key: str | None, opts: Options, out: list[Finding], strategy: str | None):
    """Detect (and optionally redact) every string value. Returns the possibly redacted node."""
    if isinstance(node, dict):
        return {k: _walk_json(v, f"{path}.{k}" if re.fullmatch(r"[A-Za-z_]\w*", str(k)) else f"{path}[{json.dumps(k)}]",
                              str(k), opts, out, strategy) for k, v in node.items()}
    if isinstance(node, list):
        return [_walk_json(v, f"{path}[{i}]", key, opts, out, strategy) for i, v in enumerate(node)]
    if isinstance(node, (int, float)) and not isinstance(node, bool) and key and field_hint(key):
        s = str(node)
        fs = detect(s, opts.types, hint=field_hint(key), allow=opts.allow)
        for f in fs:
            f.location = path
        out += fs
        return R.apply(s, fs, strategy, opts.key) if (fs and strategy) else node
    if isinstance(node, str):
        fs = detect(node, opts.types, hint=field_hint(key) if key else None, allow=opts.allow)
        for f in fs:
            f.location = path
        out += fs
        return R.apply(node, fs, strategy, opts.key) if (fs and strategy) else node
    return node


def _locate(raw: str, findings: list[Finding], path: str, line_offset: int = 0) -> None:
    cursor = 0
    for f in findings:
        needle = json.dumps(f.value, ensure_ascii=False)[1:-1]
        i = raw.find(needle, cursor)
        if i == -1:
            i = raw.find(needle)
        if i != -1:
            cursor = i
            f.line = raw.count("\n", 0, i) + 1 + line_offset
            f.column = i - (raw.rfind("\n", 0, i) + 1) + 1
        else:
            f.line, f.column = 1 + line_offset, 1
        f.path = path


def scan_json(text: str, opts: Options | None = None, path: str = "") -> list[Finding]:
    opts = opts or Options()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return scan_text(text, opts, path)
    out: list[Finding] = []
    _walk_json(data, "$", None, opts, out, None)
    _locate(text, out, path)
    return out


def _dump_like(original: str, data) -> str:
    indent = 2 if "\n" in original.strip() else None
    s = json.dumps(data, ensure_ascii=False, indent=indent)
    return s + ("\n" if original.endswith("\n") else "")


def redact_json(text: str, opts: Options | None = None) -> tuple[str, list[Finding]]:
    opts = opts or Options()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return redact_text(text, opts)
    out: list[Finding] = []
    new = _walk_json(data, "$", None, opts, out, opts.strategy)
    return _dump_like(text, new), out


def scan_jsonl(text: str, opts: Options | None = None, path: str = "") -> list[Finding]:
    opts = opts or Options()
    out: list[Finding] = []
    for n, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            fs = detect(line, opts.types, allow=opts.allow)
            for f in fs:
                f.line, f.column, f.path = n, f.start + 1, path
            out += fs
            continue
        fs: list[Finding] = []
        _walk_json(data, "$", None, opts, fs, None)
        _locate(line, fs, path, n - 1)
        out += fs
    return out


def redact_jsonl(text: str, opts: Options | None = None) -> tuple[str, list[Finding]]:
    opts = opts or Options()
    lines, found = [], []
    for line in text.splitlines():
        if not line.strip():
            lines.append(line)
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            new, fs = redact_text(line, opts)
            lines.append(new)
            found += fs
            continue
        fs: list[Finding] = []
        lines.append(json.dumps(_walk_json(data, "$", None, opts, fs, opts.strategy), ensure_ascii=False))
        found += fs
    return "\n".join(lines) + ("\n" if text.endswith("\n") else ""), found


# ------------------------------------------------------------------ files and folders
def scan_content(text: str, path: str, opts: Options) -> list[Finding]:
    k = kind_of(path)
    if k == "csv":
        return scan_csv(text, opts, path, Path(path).suffix.lower())
    if k == "json":
        return scan_json(text, opts, path)
    if k == "jsonl":
        return scan_jsonl(text, opts, path)
    return scan_text(text, opts, path)


def redact_content(text: str, path: str, opts: Options) -> tuple[str, list[Finding]]:
    k = kind_of(path)
    if k == "csv":
        return redact_csv(text, opts, Path(path).suffix.lower())
    if k == "json":
        return redact_json(text, opts)
    if k == "jsonl":
        return redact_jsonl(text, opts)
    return redact_text(text, opts)


def _excluded(rel: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(Path(rel).name, p) for p in patterns)


def iter_files(root: Path, exclude: Iterable[str] = ()) -> Iterator[tuple[Path, str]]:
    """Yield (path, relative posix path) for files under *root*, sorted and filtered."""
    exclude = list(exclude)
    if root.is_file():
        yield root, root.name
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in DEFAULT_EXCLUDE_DIRS
                             and not _excluded(Path(dirpath, d).relative_to(root).as_posix(), exclude))
        for name in sorted(filenames):
            p = Path(dirpath, name)
            rel = p.relative_to(root).as_posix()
            if not _excluded(rel, exclude):
                yield p, rel


def read_text_file(p: Path, max_bytes: int) -> str | None:
    if p.suffix.lower() in BINARY_SUFFIXES or p.is_symlink():
        return None
    try:
        if p.stat().st_size > max_bytes:
            return None
        data = p.read_bytes()
    except OSError:
        return None
    if looks_binary(data):
        return None
    return data.decode("utf-8", errors="replace")


def scan_paths(paths: Iterable[str | Path], opts: Options | None = None) -> ScanResult:
    opts = opts or Options()
    res = ScanResult()
    for raw in paths:
        root = Path(raw)
        if not root.exists():
            res.errors.append(f"{raw}: no such file or directory")
            continue
        for p, rel in iter_files(root, opts.exclude):
            text = read_text_file(p, opts.max_bytes)
            if text is None:
                res.files_skipped += 1
                continue
            res.files_scanned += 1
            shown = rel if root.is_dir() else str(raw)
            res.findings += scan_content(text, shown, opts)
    return res


def redact_path(src: str | Path, dst: str | Path, opts: Options | None = None) -> ScanResult:
    """Write redacted copies of *src* (a file or folder) to *dst*. The source is never modified."""
    opts = opts or Options()
    src, dst = Path(src), Path(dst)
    if not src.exists():
        raise FileNotFoundError(src)
    if src.resolve() == dst.resolve():
        raise ValueError("output must differ from input; piiscan never redacts in place")
    if src.is_dir() and dst.resolve().is_relative_to(src.resolve()):
        raise ValueError("output folder must not be inside the input folder")
    res = ScanResult()
    for p, rel in iter_files(src, opts.exclude):
        target = dst if src.is_file() else dst / rel
        text = read_text_file(p, opts.max_bytes)
        if text is None:
            res.files_skipped += 1
            continue
        new, fs = redact_content(text, rel, opts)
        for f in fs:
            f.path = rel
        res.findings += fs
        res.files_scanned += 1
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(new, encoding="utf-8")
    return res
