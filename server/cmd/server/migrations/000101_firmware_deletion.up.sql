BEGIN;
-- Receipts contain identifiers only, survive task purges and fence retries.
CREATE TABLE public.firmware_deletion (
 id uuid PRIMARY KEY,
 kind text NOT NULL CHECK(kind IN ('run','project')),
 project_id uuid NOT NULL REFERENCES public.firmware_project(id),
 request_id uuid,
 task_id bigint NOT NULL DEFAULT 0,
 exploration_id bigint,
 tenant_id uuid NOT NULL,
 owner_user_id integer NOT NULL,
 deletion_txid bigint NOT NULL DEFAULT txid_current(),
 deleted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 files_cleaned_at timestamptz,
 CHECK((kind='run' AND task_id>0 AND request_id IS NOT NULL) OR (kind='project' AND id=project_id AND task_id=0 AND request_id IS NULL AND exploration_id IS NULL)),
 UNIQUE(project_id,request_id)
);
CREATE UNIQUE INDEX firmware_deletion_task ON public.firmware_deletion(task_id) WHERE kind='run';
CREATE INDEX firmware_deletion_pending ON public.firmware_deletion(deleted_at) WHERE files_cleaned_at IS NULL;
CREATE FUNCTION public.tq_guard_firmware_deletion() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (to_jsonb(NEW)-'files_cleaned_at') IS DISTINCT FROM (to_jsonb(OLD)-'files_cleaned_at') THEN RAISE EXCEPTION 'firmware deletion receipt is immutable'; END IF;
  RETURN NEW;
 END IF;
 IF NEW.deletion_txid<>txid_current() OR NOT EXISTS(
  SELECT 1 FROM public.firmware_project p
  JOIN public.tenant_membership m ON m.tenant_id=p.tenant_id AND m.user_id=p.owner_user_id AND m.role IN ('admin','analyst')
  JOIN public.auth_user u ON u.id=m.user_id AND u.is_active
  JOIN public.tenant ten ON ten.id=m.tenant_id AND ten.status='active'
  JOIN public.organization o ON o.id=p.organization_id AND o.deleted_at IS NULL
  WHERE p.id=NEW.project_id AND p.tenant_id=NEW.tenant_id AND p.owner_user_id=NEW.owner_user_id
 ) THEN RAISE EXCEPTION 'firmware deletion project scope rejected'; END IF;
 IF NEW.kind='run' THEN
  IF current_setting('tianqiong.execution_mode',true) IS DISTINCT FROM 'firmware_delete'
  OR NEW.task_id IS DISTINCT FROM NULLIF(current_setting('tianqiong.task_id',true),'')::bigint
  OR NEW.owner_user_id IS DISTINCT FROM NULLIF(current_setting('tianqiong.owner_user_id',true),'')::integer
  OR NOT EXISTS(
   SELECT 1 FROM public.firmware_run r JOIN public.ai_task t ON t.id=r.task_id
   WHERE r.id=NEW.id AND r.project_id=NEW.project_id AND r.request_id=NEW.request_id
   AND t.id=NEW.task_id AND t.exploration_id IS NOT DISTINCT FROM NEW.exploration_id
   AND t.tenant_id=NEW.tenant_id AND t.owner_user_id=NEW.owner_user_id AND t.workbench_kind='firmware_audit'
   AND NOT t.queued AND NOT COALESCE(t.lease_until>clock_timestamp(),false)
   AND NOT EXISTS(SELECT 1 FROM public.ai_task_main_chat_run c WHERE c.task_id=t.id AND c.lease_until>clock_timestamp())
  ) THEN RAISE EXCEPTION 'firmware deletion task scope rejected'; END IF;
 ELSE
  IF NOT EXISTS(SELECT 1 FROM public.firmware_project p WHERE p.id=NEW.project_id AND p.deleted_at IS NOT NULL)
  OR EXISTS(SELECT 1 FROM public.firmware_run WHERE project_id=NEW.project_id)
  OR EXISTS(SELECT 1 FROM public.firmware_image WHERE project_id=NEW.project_id)
  THEN RAISE EXCEPTION 'firmware deletion project not purged'; END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER firmware_deletion_guard BEFORE INSERT OR UPDATE ON public.firmware_deletion FOR EACH ROW EXECUTE FUNCTION public.tq_guard_firmware_deletion();

-- Reuse the DELETE-only graph fence from 000094. Ordinary graph writes and
-- code-audit deletion keep their exact authorization; firmware uses its own
-- current-transaction receipt, task, owner and execution mode.
CREATE OR REPLACE FUNCTION public.tq_code_audit_purge_allowed(kind text, old_row jsonb) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE exp bigint; task bigint;
BEGIN
 IF COALESCE(current_setting('tianqiong.execution_mode',true),'') NOT IN ('code_audit_delete','firmware_delete') THEN RETURN false; END IF;
 CASE kind
  WHEN 'explorations' THEN exp:=(old_row->>'id')::bigint;
  WHEN 'exploration_nodes','exploration_edges','activity','main_sessions','task_constraints' THEN exp:=(old_row->>'exploration_id')::bigint;
  WHEN 'exploration_anchors' THEN
   SELECT exploration_id INTO exp FROM tianqiong_ai.exploration_nodes WHERE id=(old_row->>'node_id')::bigint;
  WHEN 'findings','task_intelligence','finding_cases','ai_finding_case_review','auto_hint_staging' THEN task:=(old_row->>'task_id')::bigint;
  ELSE RETURN false;
 END CASE;
 IF current_setting('tianqiong.execution_mode',true)='firmware_delete' THEN
  RETURN EXISTS(SELECT 1 FROM public.firmware_deletion d WHERE d.kind='run' AND d.deletion_txid=txid_current()
   AND d.task_id=NULLIF(current_setting('tianqiong.task_id',true),'')::bigint
   AND d.owner_user_id=NULLIF(current_setting('tianqiong.owner_user_id',true),'')::integer
   AND (d.task_id=task OR d.exploration_id=exp));
 END IF;
 RETURN EXISTS (
  SELECT 1 FROM public.code_audit_run_deletion d
  WHERE d.deletion_txid=txid_current()
  AND d.task_id=NULLIF(current_setting('tianqiong.task_id',true),'')::bigint
  AND d.owner_user_id=NULLIF(current_setting('tianqiong.owner_user_id',true),'')::integer
  AND (d.task_id=task OR d.exploration_id=exp)
 );
END $$;
COMMIT;
