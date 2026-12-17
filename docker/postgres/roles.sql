-- Database role bootstrap. Runs ONCE as superuser (roles need superuser to create).
-- Executed by docker/postgres/10-bootstrap.sh (psql variables) and by the test
-- harness (tests/support/db.py substitutes the same variables).
--
--   hr_owner : owns the database and schema; used only by migrations and seeding.
--   hr_app   : runtime role for FastAPI + FastMCP. DML only (granted per table by
--              migration 0004), NOT an owner, NOBYPASSRLS, so RLS always binds it.
--   hr_auth  : NOLOGIN. Owns authn.lookup_login() (SECURITY DEFINER). It can read
--              only the login columns of users (granted by migration 0004).

CREATE ROLE hr_owner LOGIN PASSWORD :'owner_password'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

CREATE ROLE hr_app LOGIN PASSWORD :'app_password'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

CREATE ROLE hr_auth NOLOGIN
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

-- hr_owner must be able to SET ROLE hr_auth to create objects owned by it.
GRANT hr_auth TO hr_owner;

-- Bound runaway queries from the runtime role (DoS hardening).
ALTER ROLE hr_app SET statement_timeout = '5s';
ALTER ROLE hr_app SET idle_in_transaction_session_timeout = '30s';

ALTER DATABASE :"dbname" OWNER TO hr_owner;
REVOKE ALL ON DATABASE :"dbname" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"dbname" TO hr_app;
