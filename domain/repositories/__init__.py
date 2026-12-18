"""Repositories: tenant-filtered queries. ``AnyRow`` types heterogeneous result rows."""

from typing import Any

from sqlalchemy import Row

type AnyRow = Row[*tuple[Any, ...]]
