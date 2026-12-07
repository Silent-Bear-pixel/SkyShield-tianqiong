BEGIN;
ALTER TABLE public.code_audit_static_finding
 DROP CONSTRAINT code_audit_static_finding_engine_check;
ALTER TABLE public.code_audit_static_finding
 ADD CONSTRAINT code_audit_static_finding_engine_check
 CHECK (engine IN ('codeql', 'semgrep', 'psalm'));
COMMIT;
