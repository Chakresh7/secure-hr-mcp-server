"""Session-wide secret-leak scans (Phase 9).

* Logs: every record that reaches the root logger during the whole test session
  is formatted (message, extras, traceback) and scanned.
* Audit rows: every row written during the session is scanned when the
  database fixtures tear down (tests/support/app_fixtures.py).

A hit fails the session. Hits are reported by pattern name and location only,
never with the secret itself.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from tests.support.accounts import DEFAULT_PASSWORD

PATTERNS: dict[str, re.Pattern[str]] = {
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "refresh_or_code": re.compile(r"\bhr[tc]_[A-Za-z0-9_-]{20,}"),
    "bearer": re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{20,}"),
    "test_password": re.compile(re.escape(DEFAULT_PASSWORD)),
    "pem_private_key": re.compile(r"-----BEGIN (EC )?PRIVATE KEY-----"),
}


def scan(text: str) -> list[str]:
    return [name for name, pattern in PATTERNS.items() if pattern.search(text)]


class LeakCollector(logging.Handler):
    """Root handler recording WHICH records leaked (not their content)."""

    def __init__(self) -> None:
        super().__init__(level=logging.NOTSET)
        self.hits: list[str] = []
        self.setFormatter(logging.Formatter("%(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            parts = [self.format(record)]
            parts.extend(
                json.dumps(value, default=str)
                for key, value in record.__dict__.items()
                if key not in _STANDARD
            )
        except Exception:  # never break logging in tests
            return
        if found := scan(" ".join(parts)):
            self.hits.append(f"{record.name}:{record.lineno} {record.levelname} -> {found}")


_STANDARD = frozenset(
    logging.LogRecord("", 0, "", 0, "", None, None).__dict__.keys()
    | {"message", "asctime", "taskName"}
)


def scan_rows(rows: list[dict[str, Any]]) -> list[str]:
    hits = []
    for row in rows:
        if found := scan(json.dumps(row, default=str)):
            hits.append(f"audit_logs id={row.get('id')} action={row.get('action')} -> {found}")
    return hits
