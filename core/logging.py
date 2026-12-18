"""Logging hygiene (Phase 9): redaction, quiet expected refusals, optional JSON.

* Redaction runs when a record is made, so it covers EVERY handler (ours,
  uvicorn's, FastMCP's rich handler) and every logger, before formatting:
  JWTs, Bearer credentials, refresh tokens (hrt_), authorization codes (hrc_) and
  ``password=...``-style pairs are replaced; uvicorn access lines lose their query
  strings (OAuth redirects carry codes and state there).
* Expected refusals (records below WARNING from FastMCP, which we raise at INFO
  for coded domain errors) lose their traceback: a denied request is an audit
  event, not a stack trace (Phase 8 finding F8-3).
* ``extra`` fields are kept but redacted by key name.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable
from typing import Any

from core.config import Settings

REDACTED = "[REDACTED]"
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_OPAQUE = re.compile(r"\b(hrt|hrc)_[A-Za-z0-9_-]{8,}")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_PAIR = re.compile(
    r"(?i)([\"']?(?:password|passwd|secret|token|refresh_token|access_token|code_verifier|"
    r"client_secret|authorization|cookie|set-cookie|api_key)[\"']?\s*[:=]\s*)"
    r"([\"']?)[^\s\"'&,;}]+"
)
_SENSITIVE_KEY = re.compile(
    r"(?i)password|passwd|secret|token|authorization|cookie|refresh|api_key|code_verifier"
)
_STANDARD_ATTRS = frozenset(
    logging.LogRecord("", 0, "", 0, "", None, None).__dict__.keys()
    | {"message", "asctime", "taskName"}
)


def redact(text: str) -> str:
    text = _JWT.sub(REDACTED, text)
    text = _OPAQUE.sub(REDACTED, text)
    text = _BEARER.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    return _PAIR.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)


def _redact_value(key: str, value: Any) -> Any:
    if _SENSITIVE_KEY.search(key):
        return REDACTED
    if isinstance(value, str):
        return redact(value)
    return value


def _strip_query(path: Any) -> Any:
    return path.split("?", 1)[0] if isinstance(path, str) else path


def _sanitize(record: logging.LogRecord) -> logging.LogRecord:
    if record.name == "uvicorn.access" and isinstance(record.args, tuple) and len(record.args) >= 3:
        # uvicorn's AccessFormatter unpacks these args, so they must stay a tuple:
        # (client_addr, method, full_path, http_version, status_code). Only the path
        # can carry secrets (OAuth query strings); it loses its query string.
        args = list(record.args)
        args[2] = _strip_query(args[2])
        record.args = tuple(args)
        return record
    try:
        message = record.getMessage()
    except Exception:  # malformed format args: keep the template only
        message = str(record.msg)
    record.msg, record.args = redact(message), None
    for key, value in list(record.__dict__.items()):
        if key not in _STANDARD_ATTRS:
            record.__dict__[key] = _redact_value(key, value)
    if record.levelno < logging.WARNING and record.name.startswith("fastmcp"):
        record.exc_info, record.exc_text = None, None
    return record


_installed: dict[str, Callable[..., logging.LogRecord]] = {}


def install_redaction() -> None:
    """Sanitize every record once it is complete (idempotent, once per process).

    Hooks ``Logger.makeRecord`` rather than the LogRecord factory: the factory runs
    before ``extra`` fields are attached, so it could not redact them.
    """
    if "make_record" in _installed:
        return
    original = logging.Logger.makeRecord

    def make_record(self: logging.Logger, *args: Any, **kwargs: Any) -> logging.LogRecord:
        return _sanitize(original(self, *args, **kwargs))

    _installed["make_record"] = original
    logging.Logger.makeRecord = make_record  # type: ignore[method-assign]


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in _STANDARD_ATTRS:
                entry[key] = value
        if record.exc_info:
            entry["exc"] = redact(self.formatException(record.exc_info))
        return json.dumps(entry, default=str)


def configure_logging(settings: Settings) -> None:
    """Install redaction and give the ``hr`` loggers a level and an output.

    Idempotent. A root handler is added only if none exists (a deployment's own
    logging configuration, uvicorn's or pytest's, always wins).
    """
    install_redaction()
    logging.getLogger("hr").setLevel(settings.log_level)
    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            JsonFormatter()
            if settings.log_json
            else logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        )
        root.addHandler(handler)
