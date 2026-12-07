BEGIN;
CREATE TABLE public.code_audit_checkpoint (
 task_id bigint NOT NULL REFERENCES public.workbench_run(task_id) ON DELETE CASCADE,
 phase text NOT NULL CHECK (phase IN ('PROFILE','DATAFLOW','AUTHZ','STATE','CONFIG','MEMORY','REVIEW','REPORT')),
 status text NOT NULL CHECK (status IN ('pending','reviewed','not_applicable','blocked')),
 summary text NOT NULL DEFAULT '' CHECK (octet_length(summary)<=131072),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(task_id,phase)
);
COMMENT ON TABLE public.code_audit_checkpoint IS 'Private source audit progress; writes require a live task execution lease.';
COMMIT;
