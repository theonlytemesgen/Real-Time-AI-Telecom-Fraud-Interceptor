-- Phase 5: make the event upsert conflict target inferable by PostgREST/PostgreSQL.
-- Version matches the migration recorded by the connected Supabase project.
-- PostgreSQL permits multiple NULL external_id values in a normal UNIQUE index.
DROP INDEX IF EXISTS public.fraud_events_user_external_id_uidx;
CREATE UNIQUE INDEX fraud_events_user_external_id_uidx
  ON public.fraud_events (user_id, external_id);
