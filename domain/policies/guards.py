"""Coarse permission guard used by services (deny by default).

Phase 4 routes this through the central PolicyEngine. Callers keep the same API.
"""

from __future__ import annotations

from domain.errors import Forbidden
from domain.policies.permissions import Permission
from domain.principal import Principal


def ensure_permissions(principal: Principal, *required: Permission) -> None:
    if not required:
        raise ValueError("ensure_permissions requires at least one permission")
    missing = sorted(p.value for p in required if p not in principal.permissions)
    if missing:
        raise Forbidden(reason="missing_permission:" + ",".join(missing))
