-- DESTRUCTIVE TEST TEARDOWN ONLY. Deleted source bytes require backup recovery.
BEGIN;
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM public.workbench_project WHERE deleted_at IS NOT NULL) THEN
  RAISE EXCEPTION 'deleted source content cannot be restored by a down migration';
 END IF;
END; $$;
CREATE OR REPLACE FUNCTION public.tq_immutable_code_source() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'code audit source revisions are immutable'; END;
$$;
DROP TABLE public.code_audit_source_read;
ALTER TABLE public.code_audit_file RESET (autovacuum_vacuum_scale_factor,autovacuum_vacuum_threshold,toast.autovacuum_vacuum_scale_factor,toast.autovacuum_vacuum_threshold);
DROP INDEX public.workbench_project_active_owner;
ALTER TABLE public.workbench_project DROP COLUMN deleted_at;
COMMIT;
