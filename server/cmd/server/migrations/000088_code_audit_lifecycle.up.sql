BEGIN;
ALTER TABLE public.workbench_project ADD COLUMN deleted_at timestamptz;
CREATE INDEX workbench_project_active_owner ON public.workbench_project(tenant_id,owner_user_id,created_at DESC,id) WHERE deleted_at IS NULL;

-- Reclaim source/TOAST tuples promptly without blocking VACUUM FULL.
ALTER TABLE public.code_audit_file SET (autovacuum_vacuum_scale_factor=0.01,autovacuum_vacuum_threshold=1,toast.autovacuum_vacuum_scale_factor=0.01,toast.autovacuum_vacuum_threshold=1);

CREATE TABLE public.code_audit_source_read (
 task_id bigint NOT NULL REFERENCES public.ai_task(id),
 revision_id uuid NOT NULL REFERENCES public.code_audit_revision(id),
 path text NOT NULL,
 start_line integer NOT NULL CHECK(start_line>0),
 end_line integer NOT NULL CHECK(end_line>=start_line AND end_line-start_line<200),
 run_id uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(task_id,revision_id,path,start_line,end_line)
);

-- Immutable content can only be removed after its project has been tombstoned.
-- Revision metadata and submitted evidence survive source reclamation.
CREATE OR REPLACE FUNCTION public.tq_immutable_code_source() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' AND TG_TABLE_NAME='code_audit_file' THEN
 IF EXISTS(
   SELECT 1 FROM public.code_audit_revision r JOIN public.workbench_project p ON p.id=r.project_id
   WHERE r.id=OLD.revision_id AND p.deleted_at IS NOT NULL
 ) THEN RETURN OLD; END IF;
 END IF;
 RAISE EXCEPTION 'code audit source revisions are immutable';
END;
$$;
COMMIT;
