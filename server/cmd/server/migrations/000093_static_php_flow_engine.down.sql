-- DESTRUCTIVE TEST TEARDOWN ONLY.
BEGIN;
-- Isolated teardown only. Never discard deployed Psalm evidence to downgrade.
DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM public.code_audit_static_finding WHERE engine = 'psalm') THEN
  RAISE EXCEPTION 'Cannot remove Psalm engine while its findings exist';
 END IF;
END $$;
ALTER TABLE public.code_audit_static_finding
 DROP CONSTRAINT code_audit_static_finding_engine_check;
ALTER TABLE public.code_audit_static_finding
 ADD CONSTRAINT code_audit_static_finding_engine_check
 CHECK (engine IN ('codeql', 'semgrep'));
COMMIT;
