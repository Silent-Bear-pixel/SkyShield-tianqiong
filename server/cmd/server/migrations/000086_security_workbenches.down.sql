-- DESTRUCTIVE TEST TEARDOWN ONLY.
BEGIN;
-- Isolated empty-state teardown only; preserve deployed evidence with a forward fix.
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM public.workbench_project) THEN
  RAISE EXCEPTION 'workbench evidence exists; use backup restore or a forward fix';
 END IF;
END $$;
DROP TRIGGER tq_code_finding_projection ON tianqiong_ai.findings;
DROP FUNCTION public.tq_project_code_finding();
DROP TABLE public.workbench_finding_occurrence;
DROP TABLE public.workbench_run;
DROP TABLE public.code_audit_file;
DROP TABLE public.code_audit_revision;
DROP FUNCTION public.tq_immutable_code_source();
DROP TABLE public.workbench_project;
ALTER TABLE public.vulnerability DROP CONSTRAINT vulnerability_origin_check;
ALTER TABLE public.vulnerability DROP COLUMN workbench_fingerprint, DROP COLUMN workbench_kind, DROP COLUMN organization_id;
ALTER TABLE public.vulnerability ALTER COLUMN target_id SET NOT NULL;
ALTER TABLE public.ai_task DROP COLUMN workbench_kind;
COMMIT;
