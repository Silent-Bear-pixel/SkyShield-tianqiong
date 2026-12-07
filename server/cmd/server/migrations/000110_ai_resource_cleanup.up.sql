BEGIN;
-- Durable, owner-scoped deletion receipts make filesystem reclamation retryable.
CREATE TABLE public.ai_resource_deletion (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 tenant_id uuid NOT NULL,
 owner_user_id integer NOT NULL,
 kind text NOT NULL CHECK(kind IN ('conversation','task','task_conversation')),
 resource_id text NOT NULL,
 task_id bigint NOT NULL DEFAULT 0,
 exploration_id bigint NOT NULL DEFAULT 0,
 firmware_run_id uuid,
 delete_vulnerabilities boolean NOT NULL DEFAULT false,
 deletion_txid bigint NOT NULL DEFAULT txid_current(),
 ready_after timestamptz NOT NULL DEFAULT clock_timestamp(),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 files_cleaned_at timestamptz,
 UNIQUE(tenant_id,owner_user_id,kind,resource_id)
);
CREATE INDEX ai_llm_record_conversation ON public.ai_llm_record(tenant_id,owner_user_id,conversation_id) WHERE conversation_id IS NOT NULL;
CREATE INDEX ai_resource_deletion_pending ON public.ai_resource_deletion(ready_after) WHERE files_cleaned_at IS NULL;
CREATE FUNCTION public.tq_guard_ai_resource_deletion() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (to_jsonb(NEW)-'files_cleaned_at') IS DISTINCT FROM (to_jsonb(OLD)-'files_cleaned_at') THEN
   RAISE EXCEPTION 'AI deletion receipt is immutable';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.deletion_txid<>txid_current() OR NOT EXISTS(
  SELECT 1 FROM public.tenant_membership m JOIN public.auth_user u ON u.id=m.user_id AND u.is_active
  JOIN public.tenant t ON t.id=m.tenant_id AND t.status='active'
  WHERE m.tenant_id=NEW.tenant_id AND m.user_id=NEW.owner_user_id AND m.role IN ('admin','analyst')
 ) THEN RAISE EXCEPTION 'AI deletion owner rejected'; END IF;
 IF NEW.kind='conversation' THEN
  IF NEW.task_id<>0 OR NEW.exploration_id<>0 OR NOT EXISTS(SELECT 1 FROM public.ai_conversation c
   WHERE c.id::text=NEW.resource_id AND c.tenant_id=NEW.tenant_id AND c.owner_user_id=NEW.owner_user_id)
  THEN RAISE EXCEPTION 'AI conversation deletion scope rejected'; END IF;
 ELSE
  IF NEW.firmware_run_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM public.firmware_run r WHERE r.id=NEW.firmware_run_id AND r.task_id=NEW.task_id) THEN RAISE EXCEPTION 'AI firmware artifact scope rejected'; END IF;
  IF NOT EXISTS(SELECT 1 FROM public.ai_task t WHERE t.id=NEW.task_id AND t.id::text=NEW.resource_id
   AND t.exploration_id=NEW.exploration_id AND t.tenant_id=NEW.tenant_id AND t.owner_user_id=NEW.owner_user_id AND t.deleted_at IS NULL)
  THEN RAISE EXCEPTION 'AI task deletion scope rejected'; END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER ai_resource_deletion_guard BEFORE INSERT OR UPDATE ON public.ai_resource_deletion
FOR EACH ROW EXECUTE FUNCTION public.tq_guard_ai_resource_deletion();

-- Evidence snapshots remain owned and readable after their chat is removed.
CREATE TABLE public.ai_vulnerability_evidence_snapshot (
 source_report_id bigint PRIMARY KEY,
 tenant_id uuid NOT NULL,
 owner_user_id integer NOT NULL,
 vulnerability_id integer NOT NULL REFERENCES public.vulnerability(id) ON DELETE CASCADE,
 evidence jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX ai_vulnerability_evidence_snapshot_owner ON public.ai_vulnerability_evidence_snapshot(vulnerability_id,tenant_id,owner_user_id);

ALTER FUNCTION public.tq_code_audit_purge_allowed(text,jsonb) RENAME TO tq_purge_allowed_before_resource_cleanup;
CREATE FUNCTION public.tq_code_audit_purge_allowed(kind text, old_row jsonb) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE mode text:=current_setting('tianqiong.execution_mode',true); exp bigint; task bigint;
BEGIN
 IF public.tq_purge_allowed_before_resource_cleanup(kind,old_row) THEN RETURN true; END IF;
 IF mode='record_delete' AND kind='activity' THEN
  RETURN old_row->>'kind' IN ('tool_use','tool_result')
   AND (old_row->>'id')::bigint=ANY(COALESCE(NULLIF(current_setting('tianqiong.deletion_activity_ids',true),'')::bigint[],'{}'))
   AND EXISTS(SELECT 1 FROM public.ai_task t JOIN public.tenant_membership m ON m.tenant_id=t.tenant_id AND m.user_id=t.owner_user_id
    JOIN public.auth_user u ON u.id=m.user_id AND u.is_active JOIN public.tenant ten ON ten.id=m.tenant_id AND ten.status='active'
    WHERE t.exploration_id=(old_row->>'exploration_id')::bigint AND t.owner_user_id=NULLIF(current_setting('tianqiong.owner_user_id',true),'')::integer
    AND m.role IN ('admin','analyst') AND NOT COALESCE(tianqiong_ai.task_run_live(t.id,t.owner_user_id,(old_row->>'execution_id')::uuid),false));
 END IF;
 IF mode IS DISTINCT FROM 'resource_delete' THEN RETURN false; END IF;
 CASE kind
  WHEN 'explorations' THEN exp:=(old_row->>'id')::bigint;
  WHEN 'exploration_nodes','exploration_edges','activity','main_sessions','task_constraints' THEN exp:=(old_row->>'exploration_id')::bigint;
  WHEN 'exploration_anchors' THEN SELECT exploration_id INTO exp FROM tianqiong_ai.exploration_nodes WHERE id=(old_row->>'node_id')::bigint;
  WHEN 'findings','task_intelligence','finding_cases','ai_finding_case_review','auto_hint_staging' THEN task:=(old_row->>'task_id')::bigint;
  ELSE RETURN false;
 END CASE;
 RETURN EXISTS(SELECT 1 FROM public.ai_resource_deletion d WHERE d.deletion_txid=txid_current()
  AND d.id::text=current_setting('tianqiong.deletion_id',true)
  AND (d.task_id=task OR d.exploration_id=exp)
  AND (d.kind='task' OR d.kind='task_conversation' AND (kind='main_sessions' OR kind='activity' AND old_row->>'worker'='mainagent')));
END $$;
COMMIT;
