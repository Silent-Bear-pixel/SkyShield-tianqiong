-- DESTRUCTIVE TEST TEARDOWN ONLY. Production recovery uses a backup or forward fix.
BEGIN;
DROP TABLE public.code_audit_checkpoint;
COMMIT;
