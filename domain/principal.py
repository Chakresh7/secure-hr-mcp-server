"""The authenticated principal: built only by PrincipalLoader from a verified token
plus database state. Never constructed from client- or LLM-supplied input.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from domain.policies.permissions import Permission


@dataclass(frozen=True, slots=True)
class Principal:
    user_id: uuid.UUID
    org_id: uuid.UUID
    employee_id: uuid.UUID | None
    roles: frozenset[str]
    #: Effective permissions: DB permissions, intersected with token scopes for
    #: MCP tokens (ADR-04).
    permissions: frozenset[Permission]
    client_id: str | None = None
    token_scopes: frozenset[str] | None = None
    request_id: str | None = None

    def has(self, permission: Permission) -> bool:
        return permission in self.permissions
