-- Applied to the FraudX Supabase project as migration fraudx_phase4_cloud_access.
-- Keep existing owner-scoped RLS policies; grant only the operations the browser app needs.
REVOKE ALL PRIVILEGES ON TABLE
  public.fraud_events,
  public.scam_reports,
  public.investigations,
  public.fraud_rules,
  public.blacklist_entries
FROM anon, authenticated;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.fraud_events,
  public.investigations,
  public.fraud_rules,
  public.blacklist_entries
TO authenticated;

GRANT SELECT, INSERT, DELETE ON TABLE
  public.scam_reports
TO authenticated;

ALTER TABLE public.fraud_events
  DROP CONSTRAINT IF EXISTS fraud_events_verdict_check;
ALTER TABLE public.fraud_events
  ADD CONSTRAINT fraud_events_verdict_check
  CHECK (verdict = ANY (ARRAY['SAFE'::text, 'WARNING'::text, 'BLOCK_RECOMMENDED'::text, 'BLOCKED'::text]));

CREATE UNIQUE INDEX IF NOT EXISTS fraud_events_user_external_id_uidx
  ON public.fraud_events (user_id, external_id)
  WHERE external_id IS NOT NULL;
