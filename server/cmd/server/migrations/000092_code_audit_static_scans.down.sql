-- DESTRUCTIVE TEST TEARDOWN ONLY.
BEGIN;
DROP TABLE public.code_audit_static_finding;
DROP TABLE public.code_audit_static_scan;
COMMIT;
