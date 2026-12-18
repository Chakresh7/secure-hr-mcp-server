"""Record-level rules for user accounts."""

from __future__ import annotations

from domain.errors import Forbidden
from domain.policies.engine import Grant, Scope, TargetRef
from domain.policies.permissions import Permission
from domain.principal import Principal


def read_user_permissions(principal: Principal, target: TargetRef | None) -> Grant:
    """Anyone may read their own effective permissions; others need rbac:read.

    Same-organization filtering is enforced by the service query (ORG scope).
    """
    if target is None or target.id is None:
        raise ValueError("read_user_permissions requires a target user id")
    if target.id == principal.user_id:
        return Grant(Scope.SELF, "self")
    if principal.has(Permission.RBAC_READ):
        return Grant(Scope.ORG, "rbac_read")
    raise Forbidden(reason=f"missing_permission:{Permission.RBAC_READ.value}")
