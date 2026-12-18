"""Shared, constrained parameter types for MCP tools.

Tool arguments come from an LLM and are untrusted: every parameter is typed and
bounded, and unknown arguments are rejected (strict_input_validation).
"""

from __future__ import annotations

import uuid
from typing import Annotated, Literal

from pydantic import Field

EmployeeId = Annotated[uuid.UUID, Field(description="Employee record ID (UUID).")]
DepartmentId = Annotated[uuid.UUID, Field(description="Department ID (UUID).")]
LeaveRequestId = Annotated[uuid.UUID, Field(description="Leave request ID (UUID).")]
PageSize = Annotated[int, Field(ge=1, le=100, description="Page size, 1-100.")]
Cursor = Annotated[
    str | None,
    Field(max_length=512, description="Opaque cursor from a previous page (next_cursor)."),
]
Note = Annotated[str | None, Field(max_length=1000, description="Optional note (max 1000 chars).")]
LeaveStatusFilter = Literal["pending", "approved", "rejected", "cancelled"]
EmploymentStatusFilter = Literal["active", "probation", "inactive"]
LeaveTypeCode = Literal["annual", "sick", "casual", "unpaid"]
