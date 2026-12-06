-- Latchkey's Postgres roles and schema. Run once at install against the
-- database Latchkey uses, as a superuser or as a role with CREATEROLE that
-- owns the database:
--
--   psql "$DSN" -v owner_pw=... -v app_pw=... -f datastore/postgres/install.sql
--
-- Any tool that manages roles can create the same instead, such as
-- Terraform. Latchkey needs exactly these names. Its migrations set up the
-- grants and default privileges as latchkey_owner. See
-- docs/pages/guides/deployment/overview.mdx.
--
--   latchkey_owner   LOGIN    owns schema latchkey and every object in it,
--                             runs migrations and audit pruning
--   latchkey_app     LOGIN    runtime role: read and write on policy
--                             tables, read and insert on audit_log, no DDL
--   latchkey_purger  NOLOGIN  EXECUTE on latchkey.purge_resource only,
--                             granted to each product role

\set ON_ERROR_STOP on

-- One transaction, so a failure leaves nothing behind, least of all the
-- installer still able to act as latchkey_owner.
BEGIN;

CREATE ROLE latchkey_owner  LOGIN PASSWORD :'owner_pw';
CREATE ROLE latchkey_app    LOGIN PASSWORD :'app_pw';
CREATE ROLE latchkey_purger NOLOGIN;

ALTER ROLE latchkey_owner SET search_path = latchkey;
ALTER ROLE latchkey_app   SET search_path = latchkey;

-- Postgres 16+ gives a CREATEROLE installer only ADMIN on the roles it
-- creates, not the right to act as them, which CREATE SCHEMA AUTHORIZATION
-- needs. Borrow it for this one statement.
GRANT latchkey_owner TO CURRENT_USER;
CREATE SCHEMA latchkey AUTHORIZATION latchkey_owner;
REVOKE latchkey_owner FROM CURRENT_USER;

COMMIT;

-- Each product role that shares this database (embedded mode) purges
-- bindings inside its own delete transaction. In service mode products call
-- the PurgeResource RPC instead and need no database access. One line per
-- product role, e.g.
--
--   GRANT latchkey_purger TO filament_app;
