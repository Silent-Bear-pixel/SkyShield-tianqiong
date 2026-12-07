-- DESTRUCTIVE TEST TEARDOWN ONLY. Deployed evidence must be retained.
BEGIN;
DO $$ BEGIN IF EXISTS(SELECT 1 FROM public.intranet_project) THEN RAISE EXCEPTION 'Cannot remove deployed intranet project evidence'; END IF; END $$;
DROP TRIGGER project_intranet_finding ON tianqiong_ai.findings;
DROP FUNCTION public.tq_project_intranet_finding();
DROP FUNCTION public.tq_save_intranet_finding(uuid,uuid,text,text,text,text,text,text,bigint);
DROP TABLE public.intranet_directory_snapshot,public.intranet_finding,public.intranet_service,public.intranet_host,public.intranet_observation,public.intranet_scan,public.intranet_run,public.intranet_project;
COMMIT;
