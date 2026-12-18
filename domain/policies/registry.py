"""Builds the process-wide policy engine with every rule registered."""

from __future__ import annotations

from domain.policies.engine import Action, PolicyEngine
from domain.policies.rules import users


def build_policy_engine() -> PolicyEngine:
    engine = PolicyEngine()
    engine.register(Action.READ_USER_PERMISSIONS, users.read_user_permissions)
    engine.assert_complete()
    return engine


#: The single engine used by FastAPI and (from Phase 5) FastMCP.
POLICY = build_policy_engine()
