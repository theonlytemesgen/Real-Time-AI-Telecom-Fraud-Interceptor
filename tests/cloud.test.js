const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const cloud = fs.readFileSync(path.join(root, 'cloud.js'), 'utf8');
const config = fs.readFileSync(path.join(root, 'supabase-config.js'), 'utf8');
const migration = fs.readFileSync(path.join(root, 'supabase/migrations/20261212124159_fraudx_phase4_cloud_access.sql'), 'utf8');
const upsertMigration = fs.readFileSync(path.join(root, 'supabase/migrations/20261212125152_fraudx_event_upsert_index.sql'), 'utf8');
const adminMigration = fs.readFileSync(path.join(root, 'supabase/migrations/20261212163016_fraudx_admin_console.sql'), 'utf8');
const admin = fs.readFileSync(path.join(root, 'admin.js'), 'utf8');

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
  assert.match(cloud, /Message bodies, evidence sentences, matched terms and free-form trigger details are not stored/);
});

test('cloud event metadata uses an allow-list and omits message evidence', () => {
  const helper = cloud.match(/function safeEventAnalysis\(record\) \{([\s\S]*?)\n  \}\n\n  function mapEvent/);
  assert.ok(helper, 'safeEventAnalysis helper should exist');
  assert.doesNotMatch(helper[1], /evidenceSentences|credentialRequestEvidence|matchedTerms|record\.text|item\.detail/);
  assert.match(helper[1], /triggerCount/);
  assert.match(helper[1], /trigger_reasons: triggerReasons/);
});

test('cloud loading ignores stale responses after the signed-in account changes', () => {
  assert.match(cloud, /if \(!currentUser \|\| currentUser\.id !== userId\) return/);
});

test('email confirmation redirects to the production site root', () => {
  assert.match(cloud, /emailRedirectTo: 'https:\/\/fraudx-pi\.vercel\.app\/'/);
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

test('event upsert index is non-partial and matches the onConflict columns', () => {
  assert.match(upsertMigration, /CREATE UNIQUE INDEX fraud_events_user_external_id_uidx\s+ON public\.fraud_events \(user_id, external_id\)/);
  assert.doesNotMatch(upsertMigration, /WHERE\s+external_id/i);
  assert.match(cloud, /onConflict: 'user_id,external_id'/);
});

test('admin authorization trusts app_metadata and never user-editable user_metadata', () => {
  assert.match(cloud, /app_metadata\.role === 'admin'/);
  assert.doesNotMatch(cloud, /user_metadata\.role/);
  assert.match(adminMigration, /auth\.jwt\(\) -> 'app_metadata' ->> 'role'/);
  const adminMigrationWithoutComments = adminMigration.replace(/^\\s*--.*$/gm, '');
  assert.doesNotMatch(adminMigrationWithoutComments, /user_metadata/);
});

test('admin console uses only the existing public client and gates its data view', () => {
  assert.match(admin, /FraudXCloud\.isAdmin\(\)/);
  assert.match(admin, /FraudXCloud\.getClient\(\)/);
  assert.match(admin, /admin_audit_logs/);
  assert.match(admin, /message_text/);
  assert.doesNotMatch(admin, /service_role|sb_secret_/i);
  assert.doesNotThrow(() => new Function(admin));
});

test('admin console page loads public cloud configuration and cloud client', () => {
  const html = fs.readFileSync(path.join(root, 'admin.html'), 'utf8');
  assert.match(html, /supabase-config\.js/);
  assert.match(html, /cloud\.js/);
  assert.match(html, /admin\.js/);
});

test('admin module parses as JavaScript', () => {
  assert.doesNotThrow(() => new Function(admin));
});

test('cloud module parses as JavaScript', () => {
  assert.doesNotThrow(() => new Function(cloud));
});

test('all app pages load the cloud configuration and client', () => {
  const pages = ['index.html', 'simulation.html', 'dashboard.html', 'cdr-stream.html', 'consortium.html', 'investigations.html', 'report.html', 'rules-lab.html', 'admin.html'];
  for (const page of pages) {
    const html = fs.readFileSync(path.join(root, page), 'utf8');
    assert.match(html, /supabase-config\.js/, page + ' should load public cloud config');
    assert.match(html, /cloud\.js/, page + ' should load cloud client');
  }
});

test('global styles include narrow-screen and mobile table handling', () => {
  const css = fs.readFileSync(path.join(root, 'style.css'), 'utf8');
  assert.match(css, /@media \(max-width: 760px\)/);
  assert.match(css, /@media \(max-width: 420px\)/);
  assert.match(css, /-webkit-overflow-scrolling: touch/);
});
