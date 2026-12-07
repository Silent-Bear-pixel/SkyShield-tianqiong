-- DESTRUCTIVE TEST TEARDOWN ONLY.
BEGIN;
ALTER TABLE public.ai_builtin_agent_config ALTER COLUMN run_seconds SET DEFAULT 1200;
ALTER TABLE public.ai_custom_agent ALTER COLUMN run_seconds SET DEFAULT 1200;
-- Previous per-row limits cannot be inferred. Production recovery uses the
-- pre-upgrade backup; never invent deadlines or restart tasks on rollback.
COMMIT;
