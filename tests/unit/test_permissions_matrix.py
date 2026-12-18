from __future__ import annotations

import pytest

from domain.policies.permissions import ROLE_MATRIX, Permission, RoleName

P = Permission


def test_every_role_is_defined() -> None:
    assert set(ROLE_MATRIX) == set(RoleName)


def test_employee_role_is_self_service_only() -> None:
    assert ROLE_MATRIX[RoleName.EMPLOYEE] == {
        P.EMPLOYEE_READ,
        P.ATTENDANCE_READ,
        P.LEAVE_READ,
        P.LEAVE_CREATE,
    }


def test_hr_cannot_delete_audit_or_manage_access() -> None:
    hr = ROLE_MATRIX[RoleName.HR]
    for forbidden in (
        P.EMPLOYEE_DELETE,
        P.AUDIT_READ,
        P.RBAC_READ,
        P.USER_MANAGE,
        P.ROLE_MANAGE,
        P.DEPARTMENT_MANAGE,
    ):
        assert forbidden not in hr


def test_admin_holds_every_permission_explicitly() -> None:
    assert ROLE_MATRIX[RoleName.ADMIN] == frozenset(Permission)


def test_every_permission_is_granted_somewhere() -> None:
    granted = frozenset().union(*ROLE_MATRIX.values())
    assert granted == frozenset(Permission)


def test_matrix_is_immutable() -> None:
    with pytest.raises(TypeError):
        ROLE_MATRIX[RoleName.EMPLOYEE] = frozenset()  # type: ignore[index]
