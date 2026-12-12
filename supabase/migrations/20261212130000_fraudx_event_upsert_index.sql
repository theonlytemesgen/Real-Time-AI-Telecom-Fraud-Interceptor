-- Phase 5: make the event upsert conflict target inferable by PostgREST/PostgreSQL.
-- PostgreSQL permits multiple NULL external_id values in a normal UNIQUE index.
-- This keeps the intended uniqueness for identified events without a partial predicate.
DROP INDEX IF EXISTS public.fraud_events_user_external_id_uidx;
CREATE UNIQUE INDEX fraud_events_user_external_id_uidx
  ON public.fraud_events (user_id, external_id);
