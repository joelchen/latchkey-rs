-- The worked example for storetest.WorkedExample, the same policy as
-- tests/integration/postgres/testdata/worked_example.sql in SQLite's types.
-- Keep the two in step.

UPDATE instance_revision SET revision = 9;

INSERT INTO domains (name, owner_id) VALUES ('filament', 'service:filament');
INSERT INTO kinds (name, domain, actions, admin_only, resource_scoped, parent_kind, retired_at) VALUES
  ('filament.pipeline',   'filament', '["read","create","update","delete","invoke"]', 0, 1, NULL, NULL),
  ('filament.run',        'filament', '["read"]',                                     0, 0, 'filament.pipeline', NULL),
  ('filament.connection', 'filament', '["read","create","update","delete","use"]',    0, 1, NULL, NULL),
  ('filament.host',       'filament', '["read","update"]',                            1, 1, NULL, NULL),
  ('filament.legacy',     'filament', '["read"]',                                     0, 1, NULL, '2026-01-01T00:00:00.000Z');

-- acme
INSERT INTO access_revision (tenant_id, revision) VALUES ('aaaaaaaa-0000-0000-0000-000000000001', 42);
INSERT INTO subjects (tenant_id, type, id, source) VALUES
  ('aaaaaaaa-0000-0000-0000-000000000001', 'user',    'derek',       'manual'),
  ('aaaaaaaa-0000-0000-0000-000000000001', 'user',    'rickastley',  'manual'),
  ('aaaaaaaa-0000-0000-0000-000000000001', 'service', 'ci-deployer', 'manual');
INSERT INTO groups (tenant_id, id, name, source, external_id, deleted_at) VALUES
  ('aaaaaaaa-0000-0000-0000-000000000001', '99999999-0000-0000-0000-000000000001', 'Everyone', 'builtin',   NULL, NULL),
  ('aaaaaaaa-0000-0000-0000-000000000001', '99999999-0000-0000-0000-000000000002', 'data-eng',    'manual',    NULL, NULL),
  ('aaaaaaaa-0000-0000-0000-000000000001', '99999999-0000-0000-0000-000000000003', 'old-team',    'directory', 'x1', '2026-01-01T00:00:00.000Z'),
  ('aaaaaaaa-0000-0000-0000-000000000001', '99999999-0000-0000-0000-000000000006', 'platform',    'manual',    NULL, NULL);
-- rickastley's platform membership goes in first, so only an ORDER BY
-- returns data-eng before platform.
INSERT INTO group_members (tenant_id, group_id, subject_type, subject_id) VALUES
  ('aaaaaaaa-0000-0000-0000-000000000001', '99999999-0000-0000-0000-000000000006', 'user', 'rickastley'),
  ('aaaaaaaa-0000-0000-0000-000000000001', '99999999-0000-0000-0000-000000000002', 'user', 'rickastley'),
  ('aaaaaaaa-0000-0000-0000-000000000001', '99999999-0000-0000-0000-000000000003', 'user', 'derek');
INSERT INTO roles (id, tenant_id, name, builtin) VALUES
  ('cccccccc-0000-0000-0000-000000000001', 'aaaaaaaa-0000-0000-0000-000000000001', 'Pipeline editor', 0);
-- update goes in first, so only an ORDER BY returns invoke before update.
INSERT INTO role_permissions (role_id, kind_pattern, action) VALUES
  ('cccccccc-0000-0000-0000-000000000001', 'filament.pipeline', 'update'),
  ('cccccccc-0000-0000-0000-000000000001', 'filament.pipeline', 'invoke');
INSERT INTO bindings (tenant_id, id, role_id, member_type, member_id, kind, resource_id, created_by, created_at) VALUES
  -- Everyone -> Viewer, the default every tenant gets
  ('aaaaaaaa-0000-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000003',
   'group', '99999999-0000-0000-0000-000000000001', NULL, NULL, 'test', '2026-01-01T00:00:00.000Z'),
  -- Derek edits pipeline abc123
  ('aaaaaaaa-0000-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-000000000002', 'cccccccc-0000-0000-0000-000000000001',
   'user', 'derek', 'filament.pipeline', 'abc123', 'test', '2026-01-02T00:00:00.000Z'),
  -- Admin through the deleted group: must grant nothing
  ('aaaaaaaa-0000-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-000000000003', '00000000-0000-0000-0000-000000000001',
   'group', '99999999-0000-0000-0000-000000000003', NULL, NULL, 'test', '2026-01-03T00:00:00.000Z');

-- globex: provisioned, no policy of its own
INSERT INTO access_revision (tenant_id, revision) VALUES ('org_01HGLOBEX0000000000000000', 7);
INSERT INTO groups (tenant_id, id, name, source) VALUES
  ('org_01HGLOBEX0000000000000000', '99999999-0000-0000-0000-000000000004', 'Everyone', 'builtin');
-- globex's directory records, which the management API may not change
INSERT INTO groups (tenant_id, id, name, source, external_id) VALUES
  ('org_01HGLOBEX0000000000000000', '99999999-0000-0000-0000-000000000007', 'eng', 'directory', 'x2');
INSERT INTO subjects (tenant_id, type, id, source) VALUES
  ('org_01HGLOBEX0000000000000000', 'user', 'dir-user', 'directory');

-- acme: an inactive user, and two tenant-wide grants whose creation order
-- differs from their id order, inserted out of order. Creation order wins.
INSERT INTO subjects (tenant_id, type, id, source, active) VALUES
  ('aaaaaaaa-0000-0000-0000-000000000001', 'user', 'former', 'manual', 0);
INSERT INTO bindings (tenant_id, id, role_id, member_type, member_id, kind, resource_id, created_by, created_at) VALUES
  -- Admin for rickastley, created second
  ('aaaaaaaa-0000-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-000000000004', '00000000-0000-0000-0000-000000000001',
   'user', 'rickastley', NULL, NULL, 'test', '2026-01-05T00:00:00.000Z'),
  -- Creator for data-eng, created first
  ('aaaaaaaa-0000-0000-0000-000000000001', 'bbbbbbbb-0000-0000-0000-000000000005', '00000000-0000-0000-0000-000000000002',
   'group', '99999999-0000-0000-0000-000000000002', NULL, NULL, 'test', '2026-01-04T00:00:00.000Z');

-- Rows under a tenant with no revision row: not provisioned, so none load.
INSERT INTO subjects (tenant_id, type, id, source) VALUES
  ('aaaaaaaa-0000-0000-0000-000000000003', 'user', 'derek', 'manual');
INSERT INTO groups (tenant_id, id, name, source) VALUES
  ('aaaaaaaa-0000-0000-0000-000000000003', '99999999-0000-0000-0000-000000000005', 'Everyone', 'builtin');
INSERT INTO group_members (tenant_id, group_id, subject_type, subject_id) VALUES
  ('aaaaaaaa-0000-0000-0000-000000000003', '99999999-0000-0000-0000-000000000005', 'user', 'derek');
INSERT INTO roles (id, tenant_id, name, builtin) VALUES
  ('cccccccc-0000-0000-0000-000000000002', 'aaaaaaaa-0000-0000-0000-000000000003', 'Pipeline editor', 0);
INSERT INTO role_permissions (role_id, kind_pattern, action) VALUES
  ('cccccccc-0000-0000-0000-000000000002', 'filament.*', 'update');
INSERT INTO bindings (tenant_id, id, role_id, member_type, member_id, kind, resource_id, created_by, created_at) VALUES
  ('aaaaaaaa-0000-0000-0000-000000000003', 'bbbbbbbb-0000-0000-0000-000000000006', '00000000-0000-0000-0000-000000000001',
   'user', 'derek', NULL, NULL, 'test', '2026-01-01T00:00:00.000Z');
