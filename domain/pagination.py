"""Opaque keyset-pagination cursors.

A cursor is only a position. It never grants access: every page query applies the
caller's tenant (and, from Phase 7, record scope) filters around the cursor
predicate, so a crafted cursor can only skip rows, never reveal other tenants'.
"""

from __future__ import annotations

import base64
import binascii
import json

from domain.errors import InvalidArgument

MAX_CURSOR_LENGTH = 512


def encode_cursor(values: list[str]) -> str:
    raw = json.dumps(values, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(cursor: str | None, *, size: int) -> list[str] | None:
    if cursor is None or cursor == "":
        return None
    if len(cursor) > MAX_CURSOR_LENGTH:
        raise InvalidArgument("Invalid cursor.")
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        raw = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
        values = json.loads(raw)
    except (binascii.Error, UnicodeError, ValueError) as exc:
        raise InvalidArgument("Invalid cursor.") from exc
    if (
        not isinstance(values, list)
        or len(values) != size
        or not all(isinstance(v, str) and v for v in values)
    ):
        raise InvalidArgument("Invalid cursor.")
    return values
