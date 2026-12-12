const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const cloud = fs.readFileSync(path.join(root, 'cloud.js'), 'utf8');
const config = fs.readFileSync(path.join(root, 'supabase-config.js'), 'utf8');
const migration = fs.readFileSync(path.join(root, 'supabase/migrations/20261212124159_fraudx_phase4_cloud_access.sql'), 'utf8');

test('cloud client uses the public publishable key, never a secret key', () => {
  assert.match(config, /sb_publishable_/);
  assert.doesNotMatch(config, /service_role|sb_secret_/i);
  assert.doesNotMatch(cloud, /service_role|sb_secret_/i);
});

test('synthetic and generated CDR records are excluded from cloud persistence', () => {
  assert.match(cloud, /record\.synthetic \|\| record\.isCDR/);
});

test('raw analyzed SMS and call text is not stored in fraud_events by default', () => {
  assert.match(cloud, /message_text: null/);
  assert.match(cloud, /Raw SMS\/call text is not stored by default/);
});

test('report text is stored only when the user opts in', () => {
  assert.match(cloud, /message_text: saveText \?/);
});

test('database migration removes anonymous grants and retains authenticated owner policies', () => {
  assert.match(migration, /REVOKE ALL PRIVILEGES[\s\S]*FROM anon, authenticated/);
  assert.match(migration, /TO authenticated/);
  assert.match(migration, /fraud_events_user_external_id_uidx/);
  assert.match(migration, /BLOCK_RECOMMENDED/);
});

test('cloud module parses as JavaScript', () => {
  assert.doesNotThrow(() => new Function(cloud));
});
