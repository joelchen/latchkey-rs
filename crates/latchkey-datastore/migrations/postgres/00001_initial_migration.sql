-- +goose Up
-- Runs as latchkey_owner with
-- search_path = latchkey (datastore/postgres/install.sql), so every object here
-- is owned by latchkey_owner and latchkey_app picks up its default grants.
-- Requires Postgres 15+ for UNIQUE NULLS NOT DISTINCT.
--
-- Every write that can change a decision updates access_revision, appends
-- to audit_log with the new revision and issues NOTIFY latchkey,
-- '<tenant>:<revision>'. Writes to domains and kinds do the same with
-- instance_revision and 'instance:<revision>'.

-- One row per tenant. A tenant id is the deployment's own: opaque text,
-- compared exactly (datastore.ValidTenantID).
CREATE TABLE access_revision (
  tenant_id text PRIMARY KEY,
  revision  bigint NOT NULL DEFAULT 0
);

-- One row; bumped by writes to domains and kinds.
CREATE TABLE instance_revision (
  id       bool PRIMARY KEY DEFAULT true CHECK (id),
  revision bigint NOT NULL DEFAULT 0
);
INSERT INTO instance_revision DEFAULT VALUES;

-- Shared by every tenant; one row per registered domain, the namespace a
-- product registers its kinds under.
CREATE TABLE domains (
  name           text PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]*$' AND name <> 'latchkey'),
  -- Written from LATCHKEY_DOMAINS at startup; registration must come from
  -- this identity. Not a tenant subject, so no foreign key.
  owner_type     text NOT NULL DEFAULT 'service',
  owner_id       text NOT NULL,
  -- Newest version pushed; an older push changes nothing.
  newest_version text,
  -- The owning product's Postgres role in embedded mode; purge_resource checks it.
  -- A role purges for one domain only.
  db_role        text UNIQUE,
  registered_at  timestamptz NOT NULL DEFAULT now(),
  -- What people see for the domain. NULL shows the name as it is, and no
  -- logo. The checks match the write path's.
  display_name   text CHECK (char_length(display_name) BETWEEN 1 AND 64),
  logo_url       text CHECK (char_length(logo_url) BETWEEN 1 AND 2048)
);

-- Shared by every tenant; written by domain registration.
CREATE TABLE kinds (
  name            text PRIMARY KEY,           -- 'filament.pipeline'
  domain          text NOT NULL REFERENCES domains (name),
  actions         text[] NOT NULL CHECK (actions <@ ARRAY['read','create','update','delete','invoke','use']),
  admin_only      bool NOT NULL DEFAULT false,
  resource_scoped bool NOT NULL DEFAULT true, -- false for child kinds
  parent_kind     text REFERENCES kinds,      -- 'filament.pipeline' for 'filament.run'
  retired_at      timestamptz,
  display_name    text CHECK (char_length(display_name) BETWEEN 1 AND 64), -- NULL shows the name
  CHECK (name ~ '^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$' AND starts_with(name, domain || '.'))
);

CREATE TABLE roles (
  id          uuid PRIMARY KEY,
  tenant_id   text,                           -- NULL for built-in roles
  name        text NOT NULL,                  -- 'admin', 'creator', 'viewer', or custom
  builtin     bool NOT NULL,
  description text,
  created_by  text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  CHECK (builtin = (tenant_id IS NULL)),
  UNIQUE NULLS NOT DISTINCT (tenant_id, name)
);

-- Built-in roles are shared by every tenant. Their permissions are computed
-- from the registered kinds, never stored.
INSERT INTO roles (id, tenant_id, name, builtin, description) VALUES
  ('00000000-0000-0000-0000-000000000001', NULL, 'admin',   true, 'Every action on every kind'),
  ('00000000-0000-0000-0000-000000000002', NULL, 'creator', true, 'Every action on every kind that is not admin only'),
  ('00000000-0000-0000-0000-000000000003', NULL, 'viewer',  true, 'Read on every kind that is not admin only');

-- Custom roles only; built-ins are computed.
CREATE TABLE role_permissions (
  role_id      uuid REFERENCES roles ON DELETE CASCADE,
  kind_pattern text NOT NULL,                 -- 'filament.pipeline' or 'filament.*'
  action       text NOT NULL CHECK (action IN ('read','create','update','delete','invoke','use')),
  PRIMARY KEY (role_id, kind_pattern, action)
);

CREATE TABLE subjects (
  tenant_id      text NOT NULL,
  type           text NOT NULL CHECK (type IN ('user','service')),
  id             text NOT NULL,               -- IdP immutable id
  source         text NOT NULL CHECK (source IN ('jit','manual','directory','scim')),
  active         bool NOT NULL DEFAULT true,  -- false => deny everything
  source_version bigint,                      -- newest directory change applied
  display_name   text,
  email          text,
  PRIMARY KEY (tenant_id, type, id)
);

CREATE TABLE groups (
  tenant_id      text NOT NULL,
  id             uuid PRIMARY KEY,
  name           text NOT NULL,
  -- The Everyone group is a 'builtin' row; its membership is computed
  -- and never stored in group_members.
  source         text NOT NULL CHECK (source IN ('manual','directory','scim','builtin')),
  external_id    text,                        -- directory or SCIM id; directory groups upsert by it
  source_version bigint,                      -- newest directory change applied
  deleted_at     timestamptz,                 -- directory groups are soft-deleted; a recreated group keeps its bindings
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, external_id)
);
-- Manual group names are unique. Directory groups are keyed by external_id,
-- so two may share a name, and a deleted one keeps its name.
CREATE UNIQUE INDEX groups_name ON groups (tenant_id, source, name) WHERE source <> 'directory';

-- Flat: members are subjects only. The composite keys keep a member in its
-- group's tenant.
CREATE TABLE group_members (
  tenant_id    text NOT NULL,
  group_id     uuid NOT NULL,
  subject_type text NOT NULL,
  subject_id   text NOT NULL,
  PRIMARY KEY (group_id, subject_type, subject_id),
  FOREIGN KEY (tenant_id, group_id) REFERENCES groups (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, subject_type, subject_id) REFERENCES subjects (tenant_id, type, id)
);

CREATE TABLE bindings (
  tenant_id   text NOT NULL,
  id          uuid PRIMARY KEY,
  role_id     uuid NOT NULL REFERENCES roles,
  -- member_type folds the subject type in, so a binding names its member
  -- without a join and user ids can never collide with service ids.
  member_type text NOT NULL CHECK (member_type IN ('user','service','group')),
  member_id   text NOT NULL,
  kind        text REFERENCES kinds,          -- NULL kind + NULL resource_id = tenant scope
  resource_id text,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  CHECK ((kind IS NULL) = (resource_id IS NULL)),
  UNIQUE NULLS NOT DISTINCT (tenant_id, role_id, member_type, member_id, kind, resource_id)
);
CREATE INDEX bindings_member   ON bindings (tenant_id, member_type, member_id);
CREATE INDEX bindings_resource ON bindings (tenant_id, kind, resource_id);
-- A role's bindings: refusing to delete a role in use, and the role foreign
-- key check on delete, without scanning every binding.
CREATE INDEX bindings_role     ON bindings (role_id);

-- Append only; partitioned by month. The default partition catches any row
-- whose month has no partition yet, so an audit write, including the one
-- purge_resource makes inside a product's delete, never fails for lack of a
-- partition. ensure_audit_partitions creates the months ahead and moves rows
-- out of the default, and prune_audit_partitions drops old months.
CREATE TABLE audit_log (
  id           bigserial,
  tenant_id    text,                          -- NULL for instance-level writes (domains, kinds)
  revision     bigint NOT NULL,               -- the tenant's, or the instance's when tenant_id is NULL
  actor        text NOT NULL,                 -- subject, 'directory' or an operator
  impersonator text,                          -- the staff member, when acting as the subject
  operation    text NOT NULL,                 -- 'binding.create', 'group.members' (a diff), ...
  before       jsonb,
  after        jsonb,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);
CREATE INDEX audit_tenant_time  ON audit_log (tenant_id, created_at);
CREATE INDEX audit_tenant_actor ON audit_log (tenant_id, actor, created_at);
CREATE TABLE audit_log_default PARTITION OF audit_log DEFAULT;
REVOKE UPDATE, DELETE ON audit_log, audit_log_default FROM latchkey_app;

-- Creates this month's audit partition and the next p_months_ahead, and one
-- for any other month with rows in the default partition, such as the old
-- months `latchkey export` copies in, and moves those rows into their month.
-- The runtime calls it at start and daily, and so does `server -migrate`, so
-- a month's partition normally exists long before the month begins. It runs
-- with the owner's rights but does nothing else. Privileges on a partition
-- are its own, so each new one is made append only too.
-- +goose StatementBegin
CREATE FUNCTION ensure_audit_partitions(p_months_ahead int DEFAULT 2) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = latchkey, pg_temp
SET TimeZone = 'UTC'
AS $$
DECLARE
  first_month timestamp := date_trunc('month', now());
  m timestamp;
  part text;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('latchkey.audit_partitions'));
  FOR m IN
    SELECT generate_series(first_month, first_month + make_interval(months => p_months_ahead), interval '1 month')
    UNION
    SELECT date_trunc('month', created_at)::timestamp FROM audit_log_default
    ORDER BY 1
  LOOP
    part := 'audit_log_' || to_char(m, 'YYYY_MM');
    CONTINUE WHEN to_regclass(part) IS NOT NULL;
    -- Hold writes to the default while this month's rows move out of it, so
    -- attaching the new partition cannot fail its check of the default.
    LOCK TABLE audit_log_default IN EXCLUSIVE MODE;
    EXECUTE format('CREATE TABLE %I (LIKE audit_log INCLUDING DEFAULTS INCLUDING CONSTRAINTS)', part);
    EXECUTE format('WITH moved AS (DELETE FROM audit_log_default WHERE created_at >= %L AND created_at < %L RETURNING *) '
                   'INSERT INTO %I SELECT * FROM moved', m, m + interval '1 month', part);
    EXECUTE format('ALTER TABLE audit_log ATTACH PARTITION %I FOR VALUES FROM (%L) TO (%L)',
                   part, m, m + interval '1 month');
    EXECUTE format('REVOKE UPDATE, DELETE ON %I FROM latchkey_app', part);
  END LOOP;
END $$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION ensure_audit_partitions(int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ensure_audit_partitions(int) TO latchkey_app;
SELECT ensure_audit_partitions(2);

-- Drops the audit partitions of the months, in UTC, that ended before the
-- month p_before is in, and returns them as YYYY-MM, oldest first. It
-- refuses a cutoff that is not a past time. Only the owner of a partition
-- can drop it, so only latchkey_owner can prune, as `latchkey audit prune`
-- does. A drop waits for anything reading the log and holds audit writes
-- behind it, so it gives up after five seconds.
-- +goose StatementBegin
CREATE FUNCTION prune_audit_partitions(p_before timestamptz) RETURNS SETOF text
LANGUAGE plpgsql STRICT
SET search_path = latchkey, pg_temp
SET TimeZone = 'UTC'
SET lock_timeout = '5s'
AS $$
DECLARE
  cutoff text;
  part text;
BEGIN
  IF NOT isfinite(p_before) OR p_before > now() THEN
    RAISE EXCEPTION 'audit prune cutoff % is not a past time', p_before USING ERRCODE = 'invalid_parameter_value';
  END IF;
  cutoff := to_char(date_trunc('month', p_before), 'YYYY_MM');
  -- Take the lock that keeps runs apart, then the log and its partitions,
  -- parent first as a reader does, so a drop cannot deadlock with one.
  PERFORM pg_advisory_xact_lock(hashtext('latchkey.audit_partitions'));
  LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE;
  -- Rows in the default partition get their months first, so the old ones
  -- are dropped with them.
  PERFORM ensure_audit_partitions();
  FOR part IN
    SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
     WHERE i.inhparent = 'audit_log'::regclass AND c.relname ~ '^audit_log_[0-9]{4}_[0-9]{2}$'
     ORDER BY c.relname
  LOOP
    CONTINUE WHEN right(part, 7) >= cutoff;
    EXECUTE format('DROP TABLE %I', part);
    RETURN NEXT replace(right(part, 7), '_', '-');
  END LOOP;
END $$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION prune_audit_partitions(timestamptz) FROM PUBLIC;

-- The only crossing from product code into the latchkey schema: embedded
-- products call it inside their own delete transaction. NOTIFY is delivered
-- only on commit.
-- +goose StatementBegin
CREATE FUNCTION purge_resource(p_tenant text, p_kind text, p_id text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = latchkey, pg_temp AS $$
DECLARE new_rev bigint;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM kinds k JOIN domains d ON d.name = k.domain
                  WHERE k.name = p_kind AND d.db_role = session_user) THEN
    RAISE EXCEPTION 'kind % does not belong to role %', p_kind, session_user;
  END IF;
  -- Lock the revision row before the bindings, as every write does, so a
  -- purge and a management write cannot deadlock.
  PERFORM 1 FROM access_revision WHERE tenant_id = p_tenant FOR UPDATE;
  DELETE FROM bindings
   WHERE tenant_id = p_tenant AND kind = p_kind AND resource_id = p_id;
  IF NOT FOUND THEN RETURN NULL; END IF;
  UPDATE access_revision SET revision = revision + 1
   WHERE tenant_id = p_tenant RETURNING revision INTO new_rev;
  INSERT INTO audit_log (tenant_id, revision, actor, operation, after)
    VALUES (p_tenant, new_rev, session_user, 'resource.purge',
            jsonb_build_object('kind', p_kind, 'resource_id', p_id));
  PERFORM pg_notify('latchkey', p_tenant || ':' || new_rev);
  RETURN new_rev;
END $$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION purge_resource(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_resource(text, text, text) TO latchkey_purger;

-- goose creates goose_db_version as latchkey_owner before this runs, so the
-- default grants let latchkey_app write it. The runtime only reads it, to
-- check the schema version at startup.
REVOKE INSERT, UPDATE, DELETE ON goose_db_version FROM latchkey_app;

-- +goose Down
DROP FUNCTION purge_resource(text, text, text);
DROP FUNCTION prune_audit_partitions(timestamptz);
DROP FUNCTION ensure_audit_partitions(int);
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
