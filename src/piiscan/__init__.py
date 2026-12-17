"""piiscan: find and redact personal data (PII) in logs, CSV, JSON and code repositories."""
__version__ = "1.0.0"

from .detectors import TYPES, detect  # noqa: E402
from .scanner import Options, redact_path, redact_text, scan_paths, scan_text  # noqa: E402

__all__ = ["TYPES", "detect", "Options", "scan_text", "redact_text", "scan_paths", "redact_path", "__version__"]
