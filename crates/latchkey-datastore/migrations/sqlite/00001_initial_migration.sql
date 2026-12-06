-- +goose Up
-- Embedded mode over SQLite (Filament standalone). The Latchkey data lives in
-- its own database file, latchkey.db, next to the product's. SQLite has no
-- schemas or roles, so the boundary is the separate file and the package
-- API, not database privileges. Applied at startup.
--
-- Mirrors datastore/postgres/migrations: uuids and timestamps are TEXT, arrays
-- are JSON text, booleans are INTEGER, and NULLS NOT DISTINCT uniqueness
-- uses expression indexes. Connections must enable PRAGMA foreign_keys.

CREATE TABLE access_revision (
  tenant_id TEXT PRIMARY KEY,
  revision  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE instance_revision (
  id       INTEGER PRIMARY KEY CHECK (id = 1),
  revision INTEGER NOT NULL DEFAULT 0
);
INSERT INTO instance_revision (id) VALUES (1);

-- Domain names match ^[a-z][a-z0-9_]*$ (GLOB, since SQLite has no regex);
-- 'latchkey' is reserved.
CREATE TABLE domains (
  name           TEXT PRIMARY KEY CHECK (name GLOB '[a-z]*' AND name NOT GLOB '*[^a-z0-9_]*' AND name <> 'latchkey'),
  owner_type     TEXT NOT NULL DEFAULT 'service',
  owner_id       TEXT NOT NULL,
  newest_version TEXT,
  db_role        TEXT UNIQUE,
  registered_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  display_name   TEXT CHECK (length(display_name) BETWEEN 1 AND 64),
  logo_url       TEXT CHECK (length(logo_url) BETWEEN 1 AND 2048)
);

CREATE TABLE kinds (
  name            TEXT PRIMARY KEY,
  domain          TEXT NOT NULL REFERENCES domains (name),
  actions         TEXT NOT NULL CHECK (json_valid(actions) AND json_type(actions) = 'array'), -- JSON array of action names
  admin_only      INTEGER NOT NULL DEFAULT 0,
  resource_scoped INTEGER NOT NULL DEFAULT 1,
  parent_kind     TEXT REFERENCES kinds (name),
  retired_at      TEXT,
  display_name    TEXT CHECK (length(display_name) BETWEEN 1 AND 64),
  -- <domain>.<type>, the type under the same rule as domain names.
  CHECK (substr(name, 1, length(domain) + 1) = domain || '.'
         AND substr(name, length(domain) + 2) GLOB '[a-z]*'
         AND substr(name, length(domain) + 2) NOT GLOB '*[^a-z0-9_]*')
);

-- CHECK cannot read json_each, so the action vocabulary is a trigger.
-- +goose StatementBegin
CREATE TRIGGER kinds_actions_insert BEFORE INSERT ON kinds
WHEN EXISTS (SELECT 1 FROM json_each(NEW.actions)
             WHERE type <> 'text' OR value NOT IN ('read','create','update','delete','invoke','use'))
BEGIN
  SELECT RAISE(ABORT, 'kinds.actions holds an action outside the shared vocabulary');
END;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE TRIGGER kinds_actions_update BEFORE UPDATE OF actions ON kinds
WHEN EXISTS (SELECT 1 FROM json_each(NEW.actions)
             WHERE type <> 'text' OR value NOT IN ('read','create','update','delete','invoke','use'))
BEGIN
  SELECT RAISE(ABORT, 'kinds.actions holds an action outside the shared vocabulary');
END;
-- +goose StatementEnd

CREATE TABLE roles (
  id          TEXT PRIMARY KEY,
  tenant_id   TEXT,                           -- NULL for built-in roles
  name        TEXT NOT NULL,
  builtin     INTEGER NOT NULL,
  description TEXT,
  created_by  TEXT,
  created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  CHECK (builtin = (tenant_id IS NULL))
);
CREATE UNIQUE INDEX roles_tenant_name ON roles (ifnull(tenant_id, ''), name);

INSERT INTO roles (id, tenant_id, name, builtin, description) VALUES
  ('00000000-0000-0000-0000-000000000001', NULL, 'admin',   1, 'Every action on every kind'),
  ('00000000-0000-0000-0000-000000000002', NULL, 'creator', 1, 'Every action on every kind that is not admin only'),
  ('00000000-0000-0000-0000-000000000003', NULL, 'viewer',  1, 'Read on every kind that is not admin only');

CREATE TABLE role_permissions (
  role_id      TEXT NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
  kind_pattern TEXT NOT NULL,
  action       TEXT NOT NULL CHECK (action IN ('read','create','update','delete','invoke','use')),
  PRIMARY KEY (role_id, kind_pattern, action)
);

CREATE TABLE subjects (
  tenant_id      TEXT NOT NULL,
  type           TEXT NOT NULL CHECK (type IN ('user','service')),
  id             TEXT NOT NULL,
  source         TEXT NOT NULL CHECK (source IN ('jit','manual','directory','scim')),
  active         INTEGER NOT NULL DEFAULT 1,
  source_version INTEGER,
  display_name   TEXT,
  email          TEXT,
  PRIMARY KEY (tenant_id, type, id)
);

CREATE TABLE groups (
  tenant_id      TEXT NOT NULL,
  id             TEXT PRIMARY KEY,
  name           TEXT NOT NULL,
  source         TEXT NOT NULL CHECK (source IN ('manual','directory','scim','builtin')),
  external_id    TEXT,
  source_version INTEGER,
  deleted_at     TEXT,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, external_id)
);
CREATE UNIQUE INDEX groups_name ON groups (tenant_id, source, name) WHERE source <> 'directory';

CREATE TABLE group_members (
  tenant_id    TEXT NOT NULL,
  group_id     TEXT NOT NULL,
  subject_type TEXT NOT NULL,
  subject_id   TEXT NOT NULL,
  PRIMARY KEY (group_id, subject_type, subject_id),
  FOREIGN KEY (tenant_id, group_id) REFERENCES groups (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, subject_type, subject_id) REFERENCES subjects (tenant_id, type, id)
);

CREATE TABLE bindings (
  tenant_id   TEXT NOT NULL,
  id          TEXT PRIMARY KEY,
  role_id     TEXT NOT NULL REFERENCES roles (id),
  member_type TEXT NOT NULL CHECK (member_type IN ('user','service','group')),
  member_id   TEXT NOT NULL,
  kind        TEXT REFERENCES kinds (name),   -- NULL kind + NULL resource_id = tenant scope
  resource_id TEXT,
  created_by  TEXT NOT NULL,
  created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  CHECK ((kind IS NULL) = (resource_id IS NULL))
);
CREATE UNIQUE INDEX bindings_unique   ON bindings (tenant_id, role_id, member_type, member_id, ifnull(kind, ''), ifnull(resource_id, ''));
CREATE INDEX        bindings_member   ON bindings (tenant_id, member_type, member_id);
CREATE INDEX        bindings_resource ON bindings (tenant_id, kind, resource_id);
-- A role's bindings: refusing to delete a role in use, and the role foreign
-- key check on delete, without scanning every binding.
CREATE INDEX        bindings_role     ON bindings (role_id);

-- Append only: updates are refused. With no partitions in SQLite, `latchkey
-- audit prune` deletes rows older than the retention instead of dropping
-- partitions.
CREATE TABLE audit_log (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id    TEXT,
  revision     INTEGER NOT NULL,
  actor        TEXT NOT NULL,
  impersonator TEXT,
  operation    TEXT NOT NULL,
  before       TEXT,                          -- JSON
  after        TEXT,                          -- JSON
  created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX audit_tenant_time  ON audit_log (tenant_id, created_at);
CREATE INDEX audit_tenant_actor ON audit_log (tenant_id, actor, created_at);

-- +goose StatementBegin
CREATE TRIGGER audit_log_append_only BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append only');
END;
-- +goose StatementEnd

-- +goose Down
DROP TRIGGER audit_log_append_only;
DROP TRIGGER kinds_actions_update;
DROP TRIGGER kinds_actions_insert;
DROP TABLE audit_log;
DROP TABLE bindings;
DROP TABLE group_members;
DROP TABLE groups;
DROP TABLE subjects;
DROP TABLE role_permissions;
DROP TABLE roles;
DROP TABLE kinds;
DROP TABLE domains;
DROP TABLE instance_revision;
DROP TABLE access_revision;
