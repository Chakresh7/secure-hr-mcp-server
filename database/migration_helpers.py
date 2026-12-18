"""SQL helpers for future Alembic migrations.

Any migration that changes ``role_permissions`` MUST also call
``bump_token_version_for_role_sql`` for every affected role (risk register R-01,
condition 3), so outstanding access tokens of all holders stop working at once.

Usage inside a migration::

    from database.migration_helpers import bump_token_version_for_role_sql
    op.execute(bump_token_version_for_role_sql("hr"))
"""

from __future__ import annotations

import re

_ROLE_NAME = re.compile(r"^[a-z][a-z_]{1,31}$")

_BUMP_TEMPLATE = """
DO $bump$
DECLARE
    org uuid;
BEGIN
    FOR org IN SELECT id FROM organizations LOOP
        PERFORM set_config('app.org_id', org::text, true);
        UPDATE users AS u SET token_version = u.token_version + 1
        WHERE u.org_id = org
          AND EXISTS (
              SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
              WHERE ur.user_id = u.id AND r.name = '__ROLE__'
          );
    END LOOP;
    PERFORM set_config('app.org_id', '', true);
END
$bump$;
"""


def bump_token_version_for_role_sql(role: str) -> str:
    """SQL that bumps token_version of every user holding ``role``, in every tenant.

    It loops over organizations and sets the tenant GUC for each one, so it keeps
    working when FORCE ROW LEVEL SECURITY binds the migration (owner) role.
    """
    if not _ROLE_NAME.match(role):
        raise ValueError(f"invalid role name: {role!r}")
    # Plain template + explicit substitution of the validated name (no f-string SQL).
    return _BUMP_TEMPLATE.replace("__ROLE__", role)
