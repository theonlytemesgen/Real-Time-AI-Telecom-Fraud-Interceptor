const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const cloud = fs.readFileSync(path.join(root, 'cloud.js'), 'utf8');
const config = fs.readFileSync(path.join(root, 'supabase-config.js'), 'utf8');
const migration = fs.readFileSync(path.join(root, 'supabase/migrations/20261212124159_fraudx_phase4_cloud_access.sql'), 'utf8');\nconst upsertMigration = fs.readFileSync(path.join(root, 'supabase/migrations/20261212130000_fraudx_event_upsert_index.sql'), 'utf8');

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

test('cloud event metadata uses an allow-list and omits message evidence', () => {\n  const helper = cloud.match(/function safeEventAnalysis\\(record\\) \\{([\\s\\S]*?)\\n  \\}\\n\\n  function mapEvent/);\n  assert.ok(helper, 'safeEventAnalysis helper should exist');\n  assert.doesNotMatch(helper[1], /evidenceSentences|credentialRequestEvidence|matchedTerms|record\\.text|item\\.detail/);\n  assert.match(helper[1], /triggerCount/);\n  assert.match(helper[1], /trigger_reasons: triggerReasons/);\n});\n\ntest('cloud loading ignores stale responses after the signed-in account changes', () => {\n  assert.match(cloud, /if \\(!currentUser \\|\\| currentUser\\.id !== userId\\) return/);\n});\n\ntest('email confirmation redirects to the site root', () => {\n  assert.match(cloud, /emailRedirectTo: global\\.location\\.origin \\+ '\\/'/);\n});\n\ntest('report text is stored only when the user opts in', () => {
  assert.match(cloud, /message_text: saveText \?/);
});

test('database migration removes anonymous grants and retains authenticated owner policies', () => {
  assert.match(migration, /REVOKE ALL PRIVILEGES[\s\S]*FROM anon, authenticated/);
  assert.match(migration, /TO authenticated/);
  assert.match(migration, /fraud_events_user_external_id_uidx/);
  assert.match(migration, /BLOCK_RECOMMENDED/);\n});\n\ntest('event upsert index is non-partial and matches the onConflict columns', () => {\n  assert.match(upsertMigration, /CREATE UNIQUE INDEX fraud_events_user_external_id_uidx\\s+ON public\\.fraud_events \\(user_id, external_id\\)/);\n  assert.doesNotMatch(upsertMigration, /WHERE\\s+external_id/i);\n  assert.match(cloud, /onConflict: 'user_id,external_id'/);
});

test('cloud module parses as JavaScript', () => {
  assert.doesNotThrow(() => new Function(cloud));
});
