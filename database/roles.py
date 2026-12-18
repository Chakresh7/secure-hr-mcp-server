"""Database role and session-variable names shared by migrations, runtime and tests.

Roles are created by the bootstrap script (docker/postgres/roles.sql), not by
migrations, because creating roles requires superuser privileges.
"""

from typing import Final

#: Owns the schema; used by Alembic migrations and the seed script.
OWNER_ROLE: Final = "hr_owner"
#: Runtime role for both FastAPI and FastMCP: DML only, NOBYPASSRLS, not an owner.
APP_ROLE: Final = "hr_app"
#: NOLOGIN role that owns authn.lookup_login(); can read only login columns of users.
AUTH_ROLE: Final = "hr_auth"

#: Schema holding the SECURITY DEFINER login lookup function.
AUTHN_SCHEMA: Final = "authn"

#: Transaction-local GUCs read by RLS policies.
TENANT_GUC: Final = "app.org_id"
USER_GUC: Final = "app.user_id"

#: SQL expression for the current tenant. NULLIF because a reset custom GUC reads as ''.
CURRENT_TENANT_SQL: Final = f"NULLIF(current_setting('{TENANT_GUC}', true), '')::uuid"
