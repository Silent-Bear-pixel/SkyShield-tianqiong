-- DESTRUCTIVE TEST TEARDOWN ONLY.
BEGIN;
DROP FUNCTION public.tq_code_audit_purge_allowed(text,jsonb);
ALTER FUNCTION public.tq_purge_allowed_before_resource_cleanup(text,jsonb) RENAME TO tq_code_audit_purge_allowed;
DROP TABLE public.ai_vulnerability_evidence_snapshot;
DROP TABLE public.ai_resource_deletion;
DROP INDEX public.ai_llm_record_conversation;
DROP FUNCTION public.tq_guard_ai_resource_deletion();
COMMIT;
