"""Mock guard (risk R-02): security tests must exercise the REAL authorization."""

from __future__ import annotations

import types
from unittest.mock import Mock

from domain.policies.engine import PolicyEngine
from domain.policies.registry import POLICY
from domain.repositories import employees, hr_records, rbac, scoping, tokens

_REPOSITORY_MODULES: tuple[types.ModuleType, ...] = (employees, hr_records, rbac, scoping, tokens)
_ENGINE_METHODS = ("authorize", "authorize_action", "record")


def assert_real_authorization() -> None:
    assert type(POLICY) is PolicyEngine, "POLICY was replaced"
    for name in _ENGINE_METHODS:
        assert name not in vars(POLICY), f"POLICY.{name} was patched on the instance"
        assert not isinstance(getattr(PolicyEngine, name), Mock), f"PolicyEngine.{name} mocked"
    for module in _REPOSITORY_MODULES:
        for attr, value in vars(module).items():
            assert not isinstance(value, Mock), f"{module.__name__}.{attr} is mocked"
