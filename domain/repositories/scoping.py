"""apply_scope: the ONLY place where record-scope filters are added (risk R-02).

Every repository function that touches a tenant table takes a keyword-only
``scope`` (no default, so mypy enforces it) and builds its statement through
``apply_scope``:

* ORG  -> ``model.org_id = principal.org_id``
* SELF -> ORG filter AND the model's ownership predicate (the principal's own
  user / employee). A model without an ownership predicate cannot be read at
  SELF scope (programming error, raised loudly).

The filter is part of the SQL (no fetch-then-check), and PostgreSQL RLS (L5)
independently enforces the tenant part.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol, Self

from sqlalchemy import ColumnElement, false

from database.models import AttendanceRecord, Employee, LeaveRequest, User
from domain.policies.engine import Scope
from domain.principal import Principal


class Filterable(Protocol):
    def where(self, *whereclause: Any) -> Self: ...


def _own_employee(column: Any) -> Callable[[Principal], ColumnElement[bool]]:
    def predicate(principal: Principal) -> ColumnElement[bool]:
        if principal.employee_id is None:
            return false()  # no linked employee record: owns nothing
        result: ColumnElement[bool] = column == principal.employee_id
        return result

    return predicate


_OWNERSHIP: dict[type[Any], Callable[[Principal], ColumnElement[bool]]] = {
    Employee: lambda p: Employee.user_id == p.user_id,
    AttendanceRecord: _own_employee(AttendanceRecord.employee_id),
    LeaveRequest: _own_employee(LeaveRequest.employee_id),
    User: lambda p: User.id == p.user_id,
}


def apply_scope[S: Filterable](stmt: S, model: type[Any], principal: Principal, scope: Scope) -> S:
    stmt = stmt.where(model.org_id == principal.org_id)
    if scope is Scope.ORG:
        return stmt
    if scope is Scope.SELF:
        owner = _OWNERSHIP.get(model)
        if owner is None:
            raise ValueError(f"{model.__name__} has no SELF scope")
        return stmt.where(owner(principal))
    raise ValueError(f"unsupported scope: {scope!r}")


def require_org(scope: Scope) -> None:
    """For operations that only exist at ORG scope (writes on others' records)."""
    if scope is not Scope.ORG:
        raise ValueError("this operation requires ORG scope")
