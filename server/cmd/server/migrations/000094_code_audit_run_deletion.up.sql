BEGIN;
-- Small receipts retain no prompts, evidence or reports. They authorize only
-- this transaction's purge and allow file reclamation to resume after a crash.
CREATE TABLE public.code_audit_run_deletion (
 run_id uuid PRIMARY KEY,
 project_id uuid NOT NULL REFERENCES public.workbench_project(id),
 request_id uuid NOT NULL,
 task_id bigint NOT NULL UNIQUE,
 exploration_id bigint,
 tenant_id uuid NOT NULL,
 owner_user_id integer NOT NULL,
 findings bigint NOT NULL,
 deletion_txid bigint NOT NULL DEFAULT txid_current(),
 deleted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 files_cleaned_at timestamptz,
 UNIQUE(project_id,request_id)
);
CREATE INDEX code_audit_run_deletion_pending ON public.code_audit_run_deletion(deleted_at) WHERE files_cleaned_at IS NULL;

CREATE FUNCTION public.tq_guard_code_audit_run_deletion() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (to_jsonb(NEW)-'files_cleaned_at') IS DISTINCT FROM (to_jsonb(OLD)-'files_cleaned_at') THEN
   RAISE EXCEPTION 'code audit deletion receipt is immutable';
  END IF;
  RETURN NEW;
 END IF;
 IF current_setting('tianqiong.execution_mode',true) IS DISTINCT FROM 'code_audit_delete'
 OR NEW.deletion_txid<>txid_current() OR NOT EXISTS (
  SELECT 1 FROM public.workbench_run r JOIN public.ai_task t ON t.id=r.task_id
  JOIN public.workbench_project p ON p.id=r.project_id
  JOIN public.tenant_membership m ON m.tenant_id=p.tenant_id AND m.user_id=p.owner_user_id
  JOIN public.auth_user u ON u.id=m.user_id AND u.is_active
  JOIN public.tenant ten ON ten.id=m.tenant_id AND ten.status='active'
  WHERE r.id=NEW.run_id AND r.request_id=NEW.request_id AND p.id=NEW.project_id AND p.deleted_at IS NULL AND p.kind='code_audit'
  AND t.id=NEW.task_id AND t.exploration_id IS NOT DISTINCT FROM NEW.exploration_id
  AND t.tenant_id=NEW.tenant_id AND p.tenant_id=NEW.tenant_id
  AND t.owner_user_id=NEW.owner_user_id AND p.owner_user_id=NEW.owner_user_id
  AND t.workbench_kind='code_audit' AND m.role IN ('admin','analyst')
  AND NEW.task_id=NULLIF(current_setting('tianqiong.task_id',true),'')::bigint
  AND NEW.owner_user_id=NULLIF(current_setting('tianqiong.owner_user_id',true),'')::integer
  AND NOT t.queued AND NOT (t.status='running' AND COALESCE(t.lease_until>clock_timestamp(),false))
  AND NOT EXISTS(SELECT 1 FROM public.ai_task_main_chat_run c WHERE c.task_id=t.id AND c.lease_until>clock_timestamp())
 ) THEN RAISE EXCEPTION 'code audit deletion scope rejected'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER code_audit_run_deletion_guard BEFORE INSERT OR UPDATE ON public.code_audit_run_deletion
 FOR EACH ROW EXECUTE FUNCTION public.tq_guard_code_audit_run_deletion();

-- Graph fences keep their original behavior for every other execution mode,
-- operation, project and task. A receipt from an earlier transaction cannot
-- authorize deletion, including after a connection is returned to the pool.
CREATE FUNCTION public.tq_code_audit_purge_allowed(kind text, old_row jsonb) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE exp bigint; task bigint;
BEGIN
 IF current_setting('tianqiong.execution_mode',true) IS DISTINCT FROM 'code_audit_delete' THEN RETURN false; END IF;
 CASE kind
  WHEN 'explorations' THEN exp:=(old_row->>'id')::bigint;
  WHEN 'exploration_nodes','exploration_edges','activity','main_sessions','task_constraints' THEN exp:=(old_row->>'exploration_id')::bigint;
  WHEN 'exploration_anchors' THEN
   SELECT exploration_id INTO exp FROM tianqiong_ai.exploration_nodes WHERE id=(old_row->>'node_id')::bigint;
  WHEN 'findings','task_intelligence','finding_cases','ai_finding_case_review','auto_hint_staging' THEN task:=(old_row->>'task_id')::bigint;
  ELSE RETURN false;
 END CASE;
 RETURN EXISTS (
  SELECT 1 FROM public.code_audit_run_deletion d
  WHERE d.deletion_txid=txid_current()
  AND d.task_id=NULLIF(current_setting('tianqiong.task_id',true),'')::bigint
  AND d.owner_user_id=NULLIF(current_setting('tianqiong.owner_user_id',true),'')::integer
  AND (d.task_id=task OR d.exploration_id=exp)
 );
END $$;

-- Existing trigger function definitions, with a DELETE-only authorized scope,
-- follow below. Their insert/update and ordinary execution checks are unchanged.

CREATE OR REPLACE FUNCTION tianqiong_ai.guard_graph_write()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE v_exp BIGINT; v_node BIGINT; v_asset BIGINT; v_task public.ai_task%ROWTYPE;
BEGIN
 IF TG_OP='DELETE' AND public.tq_code_audit_purge_allowed(TG_TABLE_NAME,to_jsonb(OLD)) THEN RETURN OLD; END IF;
 IF TG_TABLE_NAME='explorations' THEN
   IF TG_OP='DELETE' THEN v_exp:=OLD.id; ELSE v_exp:=NEW.id; END IF;
 ELSIF TG_TABLE_NAME='exploration_anchors' THEN
   IF TG_OP='DELETE' THEN v_node:=OLD.node_id;v_asset:=OLD.asset_id; ELSE v_node:=NEW.node_id;v_asset:=NEW.asset_id; END IF;
   SELECT exploration_id INTO v_exp FROM tianqiong_ai.exploration_nodes WHERE id=v_node;
 ELSIF TG_TABLE_NAME='findings' THEN
   IF TG_OP='DELETE' THEN v_node:=OLD.node_id; ELSE v_node:=NEW.node_id; END IF;
   SELECT exploration_id INTO v_exp FROM tianqiong_ai.exploration_nodes WHERE id=v_node;
 ELSIF TG_TABLE_NAME='task_intelligence' THEN
   IF TG_OP='DELETE' THEN SELECT exploration_id INTO v_exp FROM public.ai_task WHERE id=OLD.task_id;
   ELSE SELECT exploration_id INTO v_exp FROM public.ai_task WHERE id=NEW.task_id; END IF;
 ELSE
   IF TG_OP='DELETE' THEN v_exp:=OLD.exploration_id; ELSE v_exp:=NEW.exploration_id; END IF;
 END IF;
 v_task:=tianqiong_ai.assert_task_write(v_exp,v_asset);
 IF TG_OP<>'DELETE' AND TG_TABLE_NAME='exploration_edges' THEN
   IF NOT EXISTS(SELECT 1 FROM tianqiong_ai.exploration_nodes WHERE id=NEW.src_id AND exploration_id=v_exp)
      OR NOT EXISTS(SELECT 1 FROM tianqiong_ai.exploration_nodes WHERE id=NEW.dst_id AND exploration_id=v_exp) THEN
      RAISE EXCEPTION 'AI task graph edge crosses exploration boundary';
   END IF;
 END IF;
 IF TG_OP<>'DELETE' AND TG_TABLE_NAME='findings' THEN
   IF NEW.task_id<>v_task.id THEN RAISE EXCEPTION 'AI finding crosses task boundary'; END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION tianqiong_ai.guard_goal_node_write()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE v_exp BIGINT;v_task public.ai_task%ROWTYPE;
BEGIN
 IF TG_OP='DELETE' AND public.tq_code_audit_purge_allowed(TG_TABLE_NAME,to_jsonb(OLD)) THEN RETURN OLD; END IF;
 IF TG_OP='DELETE' THEN v_exp:=OLD.exploration_id; ELSE v_exp:=NEW.exploration_id; END IF;
 IF current_setting('tianqiong.execution_mode',TRUE)='human_goal' THEN
  v_task:=tianqiong_ai.assert_human_goal_scope(v_exp);
  IF TG_OP='INSERT' AND (NEW.kind<>'goal' OR NEW.state<>'open' OR NEW.origin IS DISTINCT FROM 'human' OR NEW.priority<>0 OR NEW.owner IS NOT NULL) THEN RAISE EXCEPTION 'AI human goal creation rejected'; END IF;
  IF TG_OP='UPDATE' AND (OLD.kind<>'goal' OR (to_jsonb(NEW)-'payload'-'updated_at') IS DISTINCT FROM (to_jsonb(OLD)-'payload'-'updated_at')) THEN RAISE EXCEPTION 'AI human goal update rejected'; END IF;
  IF TG_OP='DELETE' AND (OLD.kind<>'goal' OR OLD.id IS DISTINCT FROM NULLIF(current_setting('tianqiong.goal_id',TRUE),'')::BIGINT) THEN RAISE EXCEPTION 'AI human goal deletion rejected'; END IF;
 ELSIF current_setting('tianqiong.execution_mode',TRUE)='human_intent' THEN
  v_task:=tianqiong_ai.assert_human_goal_scope(v_exp);
  IF TG_OP<>'UPDATE' OR OLD.kind<>'intent' OR NEW.content_version<>OLD.content_version+1 OR
    (NEW.state='open' AND (OLD.state NOT IN ('blocked','exhausted','stopped','paused') OR (NULLIF(current_setting('tianqiong.intent_id',TRUE),'') IS NULL AND OLD.state<>'blocked') OR (NULLIF(current_setting('tianqiong.intent_id',TRUE),'') IS NOT NULL AND OLD.id IS DISTINCT FROM NULLIF(current_setting('tianqiong.intent_id',TRUE),'')::BIGINT) OR NEW.owner IS NOT NULL OR NEW.blocked_reason IS NOT NULL OR NEW.completed_at IS NOT NULL OR (to_jsonb(NEW)-'state'-'owner'-'blocked_reason'-'completed_at'-'content_version'-'updated_at') IS DISTINCT FROM (to_jsonb(OLD)-'state'-'owner'-'blocked_reason'-'completed_at'-'content_version'-'updated_at'))) OR
    (NEW.state='deleted' AND (OLD.state NOT IN ('open','paused','running') OR OLD.id IS DISTINCT FROM NULLIF(current_setting('tianqiong.intent_id',TRUE),'')::BIGINT OR (OLD.state='running' AND v_task.status='running' AND v_task.lease_until>clock_timestamp()) OR btrim(COALESCE(NEW.delete_reason,''))='' OR NEW.blocked_reason IS NOT NULL OR NEW.completed_at IS NULL OR (to_jsonb(NEW)-'state'-'delete_reason'-'blocked_reason'-'completed_at'-'content_version'-'updated_at') IS DISTINCT FROM (to_jsonb(OLD)-'state'-'delete_reason'-'blocked_reason'-'completed_at'-'content_version'-'updated_at'))) OR
    NEW.state NOT IN ('open','deleted')
  THEN RAISE EXCEPTION 'AI human intent update rejected'; END IF;
 ELSIF current_setting('tianqiong.execution_mode',TRUE)='human_intent_hard' THEN
  v_task:=tianqiong_ai.assert_human_goal_scope(v_exp);
  IF TG_OP<>'DELETE' OR NOT (OLD.id=ANY(COALESCE(NULLIF(current_setting('tianqiong.delete_ids',TRUE),'')::bigint[],'{}'::bigint[]))) OR OLD.kind='goal' OR (OLD.kind='fact' AND OLD.state='origin') OR (OLD.kind='intent' AND OLD.state='running' AND v_task.status='running' AND v_task.lease_until>clock_timestamp()) THEN RAISE EXCEPTION 'AI hard intent node deletion rejected'; END IF;
 ELSE v_task:=tianqiong_ai.assert_task_write(v_exp,NULL); END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF; RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION tianqiong_ai.guard_goal_edge_write()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE v_exp BIGINT;v_goal BIGINT;v_task public.ai_task%ROWTYPE;
BEGIN
 IF TG_OP='DELETE' AND public.tq_code_audit_purge_allowed(TG_TABLE_NAME,to_jsonb(OLD)) THEN RETURN OLD; END IF;
 IF TG_OP='DELETE' THEN v_exp:=OLD.exploration_id; ELSE v_exp:=NEW.exploration_id; END IF;
 IF current_setting('tianqiong.execution_mode',TRUE)='human_goal' THEN
  v_task:=tianqiong_ai.assert_human_goal_scope(v_exp);v_goal:=NULLIF(current_setting('tianqiong.goal_id',TRUE),'')::BIGINT;
  IF TG_OP='INSERT' THEN
   IF NEW.rel<>'spawns' OR NEW.dst_id IS DISTINCT FROM v_goal OR NOT EXISTS(SELECT 1 FROM tianqiong_ai.exploration_nodes WHERE id=NEW.src_id AND exploration_id=v_exp AND kind='fact' AND state='origin') OR NOT EXISTS(SELECT 1 FROM tianqiong_ai.exploration_nodes WHERE id=NEW.dst_id AND exploration_id=v_exp AND kind='goal') THEN RAISE EXCEPTION 'AI human goal edge rejected'; END IF;
  ELSIF TG_OP='DELETE' THEN
   IF pg_trigger_depth()<2 OR (OLD.src_id IS DISTINCT FROM v_goal AND OLD.dst_id IS DISTINCT FROM v_goal) THEN RAISE EXCEPTION 'AI human goal edge deletion rejected'; END IF;
  ELSE RAISE EXCEPTION 'AI human goal edge update rejected'; END IF;
 ELSIF current_setting('tianqiong.execution_mode',TRUE)='human_intent_hard' THEN
  v_task:=tianqiong_ai.assert_human_goal_scope(v_exp);
  IF TG_OP<>'DELETE' OR pg_trigger_depth()<2 OR NOT (OLD.src_id=ANY(COALESCE(NULLIF(current_setting('tianqiong.delete_ids',TRUE),'')::bigint[],'{}'::bigint[])) OR OLD.dst_id=ANY(COALESCE(NULLIF(current_setting('tianqiong.delete_ids',TRUE),'')::bigint[],'{}'::bigint[]))) THEN RAISE EXCEPTION 'AI hard intent edge deletion rejected'; END IF;
 ELSE
  v_task:=tianqiong_ai.assert_task_write(v_exp,NULL);
  IF TG_OP<>'DELETE' THEN
   IF NOT EXISTS(SELECT 1 FROM tianqiong_ai.exploration_nodes WHERE id=NEW.dst_id AND exploration_id=v_exp) THEN RAISE EXCEPTION 'AI task graph edge target crosses exploration boundary'; END IF;
   IF NOT EXISTS(SELECT 1 FROM tianqiong_ai.exploration_nodes WHERE id=NEW.src_id AND exploration_id=v_exp) AND NOT (((NEW.rel='derived_from' AND EXISTS(SELECT 1 FROM tianqiong_ai.exploration_nodes WHERE id=NEW.dst_id AND exploration_id=v_exp AND kind='intent')) OR (NEW.rel='proves' AND EXISTS(SELECT 1 FROM tianqiong_ai.exploration_nodes WHERE id=NEW.dst_id AND exploration_id=v_exp AND kind='goal'))) AND EXISTS(
    SELECT 1 FROM public.ai_task_relation r JOIN public.ai_task source ON source.id=r.source_task_id AND source.tenant_id=v_task.tenant_id AND source.owner_user_id=v_task.owner_user_id AND source.deleted_at IS NULL AND (source.original_target_id IS NULL OR EXISTS(SELECT 1 FROM public.target WHERE id=source.target_id AND deleted_at IS NULL))
    JOIN tianqiong_ai.exploration_nodes parent ON parent.exploration_id=source.exploration_id AND parent.id=NEW.src_id AND parent.kind IN ('fact','finding')
    WHERE r.task_id=v_task.id AND r.tenant_id=v_task.tenant_id
   )) THEN RAISE EXCEPTION 'AI task graph edge source crosses exploration boundary'; END IF;
  END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF; RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION tianqiong_ai.guard_goal_dependent_write()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE v_exp BIGINT;v_goal BIGINT;v_task public.ai_task%ROWTYPE;v_node BIGINT;v_asset BIGINT;
BEGIN
 IF TG_OP='DELETE' AND public.tq_code_audit_purge_allowed(TG_TABLE_NAME,to_jsonb(OLD)) THEN RETURN OLD; END IF;
 IF current_setting('tianqiong.execution_mode',TRUE)='human_goal' THEN
  SELECT exploration_id INTO v_exp FROM public.ai_task WHERE id=NULLIF(current_setting('tianqiong.task_id',TRUE),'')::BIGINT;
  v_task:=tianqiong_ai.assert_human_goal_scope(v_exp);v_goal:=NULLIF(current_setting('tianqiong.goal_id',TRUE),'')::BIGINT;
  IF pg_trigger_depth()<2 THEN RAISE EXCEPTION 'AI goal dependent operation rejected'; END IF;
  IF TG_TABLE_NAME='exploration_anchors' THEN
   IF TG_OP<>'DELETE' OR OLD.node_id IS DISTINCT FROM v_goal THEN RAISE EXCEPTION 'AI goal anchor operation rejected'; END IF;
  ELSIF TG_TABLE_NAME IN ('activity','task_intelligence') THEN
   IF TG_OP<>'UPDATE' OR OLD.node_id IS DISTINCT FROM v_goal OR NEW.node_id IS NOT NULL OR (to_jsonb(NEW)-'node_id') IS DISTINCT FROM (to_jsonb(OLD)-'node_id') THEN RAISE EXCEPTION 'AI goal reference update rejected'; END IF;
  ELSE RAISE EXCEPTION 'AI goal dependent table rejected'; END IF;
 ELSIF current_setting('tianqiong.execution_mode',TRUE)='human_intelligence' THEN
  SELECT exploration_id INTO v_exp FROM public.ai_task WHERE id=NULLIF(current_setting('tianqiong.task_id',TRUE),'')::bigint;
  v_task:=tianqiong_ai.assert_human_goal_scope(v_exp);
  IF TG_TABLE_NAME<>'task_intelligence' OR TG_OP<>'UPDATE' OR OLD.task_id<>v_task.id OR OLD.id IS DISTINCT FROM NULLIF(current_setting('tianqiong.intelligence_id',TRUE),'')::bigint OR (to_jsonb(NEW)-'status'-'updated_at') IS DISTINCT FROM (to_jsonb(OLD)-'status'-'updated_at') OR NOT ((OLD.kind='credential' AND NEW.status IN ('unverified','verified','invalid')) OR (OLD.kind='lead' AND NEW.status IN ('pending','in_progress','dismissed','converted')) OR (OLD.kind='sensitive_data' AND NEW.status IN ('suspected','confirmed','dismissed'))) THEN RAISE EXCEPTION 'AI human intelligence update rejected'; END IF;
 ELSIF current_setting('tianqiong.execution_mode',TRUE)='human_intent_hard' THEN
  SELECT exploration_id INTO v_exp FROM public.ai_task WHERE id=NULLIF(current_setting('tianqiong.task_id',TRUE),'')::bigint;
  v_task:=tianqiong_ai.assert_human_goal_scope(v_exp);
  IF TG_TABLE_NAME='exploration_anchors' THEN
   IF TG_OP<>'DELETE' OR pg_trigger_depth()<2 OR NOT (OLD.node_id=ANY(COALESCE(NULLIF(current_setting('tianqiong.delete_ids',TRUE),'')::bigint[],'{}'::bigint[]))) THEN RAISE EXCEPTION 'AI hard intent anchor deletion rejected'; END IF;
  ELSIF TG_TABLE_NAME='activity' THEN
   IF TG_OP='DELETE' THEN
    IF OLD.exploration_id<>v_exp OR OLD.node_id IS NULL OR NOT (OLD.node_id=ANY(COALESCE(NULLIF(current_setting('tianqiong.delete_ids',TRUE),'')::bigint[],'{}'::bigint[]))) THEN RAISE EXCEPTION 'AI hard intent activity deletion rejected'; END IF;
   ELSIF TG_OP='UPDATE' THEN
    IF pg_trigger_depth()<2 OR OLD.exploration_id<>v_exp OR OLD.node_id IS NULL OR NOT (OLD.node_id=ANY(COALESCE(NULLIF(current_setting('tianqiong.delete_ids',TRUE),'')::bigint[],'{}'::bigint[]))) OR NEW.node_id IS NOT NULL OR (to_jsonb(NEW)-'node_id') IS DISTINCT FROM (to_jsonb(OLD)-'node_id') THEN RAISE EXCEPTION 'AI hard intent activity reference rejected'; END IF;
   ELSIF TG_OP='INSERT' THEN
    IF NEW.exploration_id<>v_exp OR NEW.node_id IS NOT NULL OR NEW.worker IS DISTINCT FROM 'token-ledger' OR NEW.kind IS DISTINCT FROM 'result' OR NEW.metadata->>'token_rollup' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'AI hard intent ledger rejected'; END IF;
   ELSE RAISE EXCEPTION 'AI hard intent activity rejected'; END IF;
  ELSIF TG_TABLE_NAME='task_intelligence' THEN
   IF TG_OP<>'UPDATE' OR pg_trigger_depth()<2 OR OLD.task_id<>v_task.id OR OLD.node_id IS NULL OR NOT (OLD.node_id=ANY(COALESCE(NULLIF(current_setting('tianqiong.delete_ids',TRUE),'')::bigint[],'{}'::bigint[]))) OR NEW.node_id IS NOT NULL OR (to_jsonb(NEW)-'node_id') IS DISTINCT FROM (to_jsonb(OLD)-'node_id') THEN RAISE EXCEPTION 'AI hard intent intelligence reference rejected'; END IF;
  ELSE RAISE EXCEPTION 'AI hard intent dependent table rejected'; END IF;
 ELSE
  IF TG_TABLE_NAME='exploration_anchors' THEN
   IF TG_OP='DELETE' THEN v_node:=OLD.node_id;v_asset:=OLD.asset_id; ELSE v_node:=NEW.node_id;v_asset:=NEW.asset_id; END IF;
   SELECT exploration_id INTO v_exp FROM tianqiong_ai.exploration_nodes WHERE id=v_node;
  ELSIF TG_TABLE_NAME='task_intelligence' THEN
   IF TG_OP='DELETE' THEN SELECT exploration_id INTO v_exp FROM public.ai_task WHERE id=OLD.task_id; ELSE SELECT exploration_id INTO v_exp FROM public.ai_task WHERE id=NEW.task_id; END IF;
  ELSE
   IF TG_OP='DELETE' THEN v_exp:=OLD.exploration_id; ELSE v_exp:=NEW.exploration_id; END IF;
  END IF;
  v_task:=tianqiong_ai.assert_task_write(v_exp,v_asset);
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF; RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION tianqiong_ai.guard_task_constraint_write()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE v_exp BIGINT;v_task public.ai_task%ROWTYPE;v_id BIGINT;v_owner INTEGER;
BEGIN
 IF TG_OP='DELETE' AND public.tq_code_audit_purge_allowed(TG_TABLE_NAME,to_jsonb(OLD)) THEN RETURN OLD; END IF;
 IF TG_OP='DELETE' THEN v_exp:=OLD.exploration_id; ELSE v_exp:=NEW.exploration_id; END IF;
 IF current_setting('tianqiong.execution_mode',TRUE)='human_constraint' THEN
  IF TG_OP='INSERT' AND NEW.origin IS DISTINCT FROM 'human' THEN RAISE EXCEPTION 'AI constraint origin rejected'; END IF;
  IF TG_OP='UPDATE' AND (to_jsonb(NEW)-'kind'-'text'-'updated_at') IS DISTINCT FROM (to_jsonb(OLD)-'kind'-'text'-'updated_at') THEN RAISE EXCEPTION 'AI constraint identity cannot change'; END IF;
  v_id:=NULLIF(current_setting('tianqiong.task_id',TRUE),'')::BIGINT;
  v_owner:=NULLIF(current_setting('tianqiong.owner_user_id',TRUE),'')::INTEGER;
  SELECT task.* INTO v_task FROM public.ai_task task
  JOIN public.tenant_membership m ON m.tenant_id=task.tenant_id AND m.user_id=task.owner_user_id
  JOIN public.auth_user u ON u.id=m.user_id JOIN public.tenant tenant ON tenant.id=m.tenant_id
  WHERE task.id=v_id AND task.owner_user_id=v_owner AND task.exploration_id=v_exp AND task.deleted_at IS NULL
  AND u.is_active=TRUE AND tenant.status='active' AND m.role IN ('admin','analyst')
  AND (task.original_target_id IS NULL OR EXISTS(SELECT 1 FROM public.target WHERE id=task.target_id AND deleted_at IS NULL))
  FOR SHARE OF task,m,u;
  IF NOT FOUND THEN RAISE EXCEPTION 'AI constraint scope rejected'; END IF;
 ELSE
  v_task:=tianqiong_ai.assert_task_write(v_exp,NULL);
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION tianqiong_ai.guard_finding_write()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE v_task public.ai_task%ROWTYPE;v_exp BIGINT;v_node BIGINT;v_id BIGINT;v_owner INTEGER;v_run UUID;
BEGIN
 IF TG_OP='DELETE' AND public.tq_code_audit_purge_allowed(TG_TABLE_NAME,to_jsonb(OLD)) THEN RETURN OLD; END IF;
 IF current_setting('tianqiong.execution_mode',TRUE)='human_finding_status' THEN
  IF TG_OP<>'UPDATE' OR (to_jsonb(NEW)-'status') IS DISTINCT FROM (to_jsonb(OLD)-'status') OR OLD.id IS DISTINCT FROM NULLIF(current_setting('tianqiong.finding_id',TRUE),'')::bigint OR NEW.status NOT IN ('pending','in_progress','confirmed','resolved','fixed','false_positive','ignored','duplicate','risk_accepted') THEN RAISE EXCEPTION 'AI human finding status rejected'; END IF;
  SELECT exploration_id INTO v_exp FROM public.ai_task WHERE id=OLD.task_id;
  v_task:=tianqiong_ai.assert_human_goal_scope(v_exp);
  IF v_task.id IS DISTINCT FROM OLD.task_id OR EXISTS(SELECT 1 FROM public.ai_task_archive a WHERE a.task_id=v_task.id AND a.state IN ('archive_queued','archiving','restore_queued','restoring','delete_queued','deleting')) THEN RAISE EXCEPTION 'AI human finding status scope rejected'; END IF;
  RETURN NEW;
 END IF;
 IF TG_OP='UPDATE' AND current_setting('tianqiong.execution_mode',TRUE) IN ('human_evidence','reporter_evidence') THEN
  IF (to_jsonb(NEW)-'evidence_version') IS DISTINCT FROM (to_jsonb(OLD)-'evidence_version') OR NEW.evidence_version<>OLD.evidence_version+1 THEN RAISE EXCEPTION 'AI evidence scope can only advance the evidence version'; END IF;
  SELECT exploration_id INTO v_exp FROM public.ai_task WHERE id=OLD.task_id;
  v_task:=tianqiong_ai.assert_finding_evidence_scope(v_exp,OLD.id);
  IF v_task.id IS DISTINCT FROM OLD.task_id THEN RAISE EXCEPTION 'AI evidence task mismatch'; END IF;
  RETURN NEW;
 END IF;
 IF current_setting('tianqiong.execution_mode',TRUE)='human_intent_hard' THEN
  SELECT exploration_id INTO v_exp FROM public.ai_task WHERE id=NULLIF(current_setting('tianqiong.task_id',TRUE),'')::bigint;
  v_task:=tianqiong_ai.assert_human_goal_scope(v_exp);
  IF TG_OP<>'DELETE' OR OLD.task_id IS DISTINCT FROM v_task.id OR OLD.node_id IS NULL OR NOT (OLD.node_id=ANY(COALESCE(NULLIF(current_setting('tianqiong.delete_ids',TRUE),'')::bigint[],'{}'::bigint[]))) OR EXISTS(SELECT 1 FROM public.ai_finding_retest WHERE finding_id=OLD.id AND status IN ('pending','running')) THEN RAISE EXCEPTION 'AI hard intent finding deletion rejected'; END IF;
  RETURN OLD;
 END IF;
 IF TG_OP='UPDATE' AND current_setting('tianqiong.execution_mode',TRUE)='conversation_retest' THEN
   IF (to_jsonb(NEW)-'status') IS DISTINCT FROM (to_jsonb(OLD)-'status') OR NEW.status<>'fixed' OR pg_trigger_depth()<2 THEN
     RAISE EXCEPTION 'AI retest scope can only mark a finding fixed';
   END IF;
   v_id:=NULLIF(current_setting('tianqiong.task_id',TRUE),'')::BIGINT;
   v_owner:=NULLIF(current_setting('tianqiong.owner_user_id',TRUE),'')::INTEGER;
   v_run:=NULLIF(current_setting('tianqiong.execution_id',TRUE),'')::UUID;
   SELECT task.* INTO v_task FROM public.ai_task task
   JOIN public.tenant_membership m ON m.tenant_id=task.tenant_id AND m.user_id=task.owner_user_id
   JOIN public.auth_user u ON u.id=m.user_id JOIN public.tenant tenant ON tenant.id=m.tenant_id
   JOIN public.ai_finding_retest retest ON retest.finding_id=OLD.id AND retest.tenant_id=task.tenant_id AND retest.owner_user_id=task.owner_user_id
   JOIN public.ai_run run ON run.id=retest.run_id AND run.owner_user_id=task.owner_user_id AND run.tenant_id=task.tenant_id
   WHERE task.id=v_id AND task.id=OLD.task_id AND task.owner_user_id=v_owner AND task.deleted_at IS NULL
   AND m.role IN ('admin','analyst') AND u.is_active=TRUE AND tenant.status='active'
   AND (task.original_target_id IS NULL OR EXISTS(SELECT 1 FROM public.target WHERE id=task.target_id AND deleted_at IS NULL))
   AND run.id=v_run AND run.status='completed' AND retest.status='completed' AND retest.verdict='fixed' FOR SHARE OF task,m,u;
   IF NOT FOUND THEN RAISE EXCEPTION 'AI retest execution scope rejected'; END IF;
   RETURN NEW;
 END IF;
 IF TG_OP='UPDATE' AND current_setting('tianqiong.execution_mode',TRUE)='conversation_report' THEN
   IF (to_jsonb(NEW)-'report'-'report_evidence_version') IS DISTINCT FROM (to_jsonb(OLD)-'report'-'report_evidence_version') THEN
     RAISE EXCEPTION 'AI report scope can only update report fields';
   END IF;
   v_id:=NULLIF(current_setting('tianqiong.task_id',TRUE),'')::BIGINT;
   v_owner:=NULLIF(current_setting('tianqiong.owner_user_id',TRUE),'')::INTEGER;
   v_run:=NULLIF(current_setting('tianqiong.execution_id',TRUE),'')::UUID;
   SELECT task.* INTO v_task FROM public.ai_task task
   JOIN public.tenant_membership m ON m.tenant_id=task.tenant_id AND m.user_id=task.owner_user_id
   JOIN public.auth_user u ON u.id=m.user_id JOIN public.tenant tenant ON tenant.id=m.tenant_id
   JOIN tianqiong_ai.exploration_nodes n ON n.id=OLD.node_id AND n.exploration_id=task.exploration_id
   WHERE task.id=v_id AND task.id=OLD.task_id AND task.owner_user_id=v_owner AND task.deleted_at IS NULL
   AND u.is_active=TRUE AND tenant.status='active' AND m.role IN ('admin','analyst')
   AND (task.original_target_id IS NULL OR EXISTS(SELECT 1 FROM public.target WHERE id=task.target_id AND deleted_at IS NULL))
   AND (EXISTS(SELECT 1 FROM public.ai_run r WHERE r.tenant_id=task.tenant_id AND r.owner_user_id=v_owner AND r.id=v_run AND r.status='running' AND r.lease_until>clock_timestamp())
        OR EXISTS(SELECT 1 FROM public.ai_task source WHERE source.tenant_id=task.tenant_id AND source.owner_user_id=v_owner AND source.active_run=v_run AND source.status='running' AND source.lease_until>clock_timestamp() AND source.deleted_at IS NULL)
        OR EXISTS(SELECT 1 FROM public.ai_task_main_chat_run c WHERE c.task_id=task.id AND c.tenant_id=task.tenant_id AND c.owner_user_id=v_owner AND c.run_id=v_run AND c.status='running' AND c.lease_until>clock_timestamp() AND tianqiong_ai.task_run_live(task.id,v_owner,v_run)))
   FOR SHARE OF task,m,u;
   IF NOT FOUND THEN RAISE EXCEPTION 'AI report execution scope rejected'; END IF;
   RETURN NEW;
 END IF;
 IF TG_OP='DELETE' THEN v_node:=OLD.node_id; ELSE v_node:=NEW.node_id; END IF;
 SELECT exploration_id INTO v_exp FROM tianqiong_ai.exploration_nodes WHERE id=v_node;
 v_task:=tianqiong_ai.assert_task_write(v_exp,NULL);
 IF TG_OP<>'DELETE' AND NEW.task_id<>v_task.id THEN RAISE EXCEPTION 'AI finding crosses task boundary'; END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION tianqiong_ai.guard_finding_case_write()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE v_task public.ai_task%ROWTYPE;
BEGIN
 IF TG_OP='DELETE' AND public.tq_code_audit_purge_allowed(TG_TABLE_NAME,to_jsonb(OLD)) THEN RETURN OLD; END IF;
 -- Only internal triggers may advance a group's version or dissolve it when
 -- a previously authorized finding changes or a member is removed.
 IF TG_OP='UPDATE' AND pg_trigger_depth()>1 AND
    (to_jsonb(NEW)-'version'-'active') IS NOT DISTINCT FROM (to_jsonb(OLD)-'version'-'active') AND
    NEW.version BETWEEN OLD.version AND OLD.version+1 AND (OLD.active OR NOT NEW.active) THEN
  RETURN NEW;
 END IF;
 -- The task foreign key may detach retained case history during task deletion.
 IF TG_OP='UPDATE' AND pg_trigger_depth()>1 AND NEW.task_id IS NULL AND OLD.task_id IS NOT NULL AND
    (to_jsonb(NEW)-'task_id') IS NOT DISTINCT FROM (to_jsonb(OLD)-'task_id') THEN RETURN NEW; END IF;
 IF TG_OP='DELETE' AND pg_trigger_depth()>1 THEN RETURN OLD; END IF;
 v_task:=tianqiong_ai.assert_finding_case_scope();
 IF TG_OP='DELETE' OR NEW.task_id IS DISTINCT FROM v_task.id OR NEW.origin_task_id IS DISTINCT FROM v_task.id OR
    NEW.tenant_id IS DISTINCT FROM v_task.tenant_id OR NEW.owner_user_id IS DISTINCT FROM v_task.owner_user_id THEN
  RAISE EXCEPTION 'AI finding case crosses task boundary';
 END IF;
 IF TG_OP='UPDATE' AND (NEW.id IS DISTINCT FROM OLD.id OR NEW.task_id IS DISTINCT FROM OLD.task_id OR
    NEW.origin_task_id IS DISTINCT FROM OLD.origin_task_id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR
    NEW.owner_user_id IS DISTINCT FROM OLD.owner_user_id OR NEW.created_at IS DISTINCT FROM OLD.created_at) THEN
  RAISE EXCEPTION 'AI finding case identity is immutable';
 END IF;
 RETURN NEW;
END $function$;

CREATE OR REPLACE FUNCTION tianqiong_ai.guard_finding_case_review()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE v_task public.ai_task%ROWTYPE; v_exp BIGINT; v_count INTEGER; v_distinct INTEGER; v_mode TEXT;
BEGIN
 IF TG_OP='DELETE' AND public.tq_code_audit_purge_allowed(TG_TABLE_NAME,to_jsonb(OLD)) THEN RETURN OLD; END IF;
 IF TG_OP='DELETE' AND pg_trigger_depth()>1 THEN RETURN OLD; END IF;
 IF TG_OP='UPDATE' AND pg_trigger_depth()>1 AND
    (to_jsonb(NEW)-'state'-'task_id'-'run_id'-'conversation_id'-'job_id'-'error'-'started_at'-'finished_at') IS NOT DISTINCT FROM
    (to_jsonb(OLD)-'state'-'task_id'-'run_id'-'conversation_id'-'job_id'-'error'-'started_at'-'finished_at') AND
    (NEW.task_id IS NOT DISTINCT FROM OLD.task_id OR (OLD.task_id IS NOT NULL AND NEW.task_id IS NULL)) AND
    (NEW.state=OLD.state OR (OLD.state='queued' AND NEW.state IN ('running','failed','stopped')) OR (OLD.state='running' AND NEW.state IN ('completed','failed','stopped'))) THEN
  RETURN NEW;
 END IF;
 v_mode:=current_setting('tianqiong.execution_mode',TRUE);
 IF TG_OP='INSERT' AND v_mode='human_finding_case_review' THEN
  SELECT exploration_id INTO v_exp FROM public.ai_task WHERE id=NEW.task_id;
  v_task:=tianqiong_ai.assert_human_goal_scope(v_exp);
  IF NEW.task_id IS DISTINCT FROM v_task.id OR NEW.origin_task_id IS DISTINCT FROM v_task.id OR NEW.tenant_id IS DISTINCT FROM v_task.tenant_id OR NEW.owner_user_id IS DISTINCT FROM v_task.owner_user_id OR
     NEW.state<>'queued' OR NEW.run_id IS NOT NULL OR NEW.conclusion<>'{}'::jsonb OR NEW.reviewed_ids<>'[]'::jsonb OR NEW.reviewed_fingerprints<>'{}'::jsonb OR
     NOT EXISTS(SELECT 1 FROM public.ai_agent_trigger_job j WHERE j.id=NEW.job_id AND j.tenant_id=NEW.tenant_id AND j.owner_user_id=NEW.owner_user_id AND j.source_task_id=NEW.task_id AND j.conversation_id=NEW.conversation_id AND j.agent_key='reporter' AND j.status='queued') OR
     NOT EXISTS(SELECT 1 FROM public.ai_conversation c WHERE c.id=NEW.conversation_id AND c.tenant_id=NEW.tenant_id AND c.owner_user_id=NEW.owner_user_id AND c.agent_key='reporter') OR
     EXISTS(SELECT 1 FROM public.ai_task_archive a WHERE a.task_id=v_task.id AND a.state IN ('archive_queued','archiving','restore_queued','restoring','delete_queued','deleting')) THEN
   RAISE EXCEPTION 'AI finding case review creation scope rejected';
  END IF;
  IF EXISTS(SELECT 1 FROM jsonb_array_elements(NEW.finding_ids) x WHERE jsonb_typeof(x.value)<>'number' OR x.value::text !~ '^[1-9][0-9]{0,18}$') THEN RAISE EXCEPTION 'AI finding case review IDs rejected'; END IF;
  SELECT count(*),count(DISTINCT value) INTO v_count,v_distinct FROM jsonb_array_elements_text(NEW.finding_ids);
  IF v_count<>v_distinct OR EXISTS(SELECT 1 FROM jsonb_array_elements_text(NEW.finding_ids) x WHERE NOT EXISTS(SELECT 1 FROM tianqiong_ai.findings f WHERE f.id=x.value::bigint AND f.task_id=v_task.id)) THEN
   RAISE EXCEPTION 'AI finding case review crosses task boundary';
  END IF;
  RETURN NEW;
 END IF;
 IF TG_OP='UPDATE' AND v_mode='reporter_finding_case' THEN
  v_task:=tianqiong_ai.assert_finding_case_scope();
  IF OLD.task_id IS DISTINCT FROM v_task.id OR OLD.state<>'running' OR OLD.run_id IS DISTINCT FROM NULLIF(current_setting('tianqiong.execution_id',TRUE),'')::uuid OR
     (to_jsonb(NEW)-'reviewed_ids'-'reviewed_fingerprints'-'conclusion') IS DISTINCT FROM (to_jsonb(OLD)-'reviewed_ids'-'reviewed_fingerprints'-'conclusion') OR
     NOT (NEW.reviewed_ids @> OLD.reviewed_ids) OR NOT (OLD.finding_ids @> NEW.reviewed_ids) OR
     (OLD.conclusion<>'{}'::jsonb AND (NEW.conclusion IS DISTINCT FROM OLD.conclusion OR NEW.reviewed_fingerprints IS DISTINCT FROM OLD.reviewed_fingerprints)) THEN
   RAISE EXCEPTION 'AI finding case review update rejected';
  END IF;
  IF EXISTS(SELECT 1 FROM jsonb_each(NEW.reviewed_fingerprints) x WHERE x.key !~ '^[1-9][0-9]{0,18}$' OR jsonb_typeof(x.value)<>'string' OR (x.value#>>'{}') !~ '^[0-9a-f]{64}$' OR NOT (OLD.finding_ids @> jsonb_build_array(x.key::bigint))) THEN
   RAISE EXCEPTION 'AI finding case review fingerprints rejected';
  END IF;
  SELECT count(*),count(DISTINCT value) INTO v_count,v_distinct FROM jsonb_array_elements_text(NEW.reviewed_ids);
  IF v_count<>v_distinct THEN RAISE EXCEPTION 'AI finding case review reads duplicated'; END IF;
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'AI finding case review mutation rejected';
END $function$;

CREATE OR REPLACE FUNCTION tianqiong_ai.guard_auto_hint_staging()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE v_exp BIGINT; v_task public.ai_task%ROWTYPE;
BEGIN
 IF TG_OP='DELETE' AND public.tq_code_audit_purge_allowed(TG_TABLE_NAME,to_jsonb(OLD)) THEN RETURN OLD; END IF;
 IF TG_OP='DELETE' AND pg_trigger_depth()>1 THEN RETURN OLD; END IF;
 IF current_setting('tianqiong.execution_mode',TRUE) IS DISTINCT FROM 'auto_hint' THEN RAISE EXCEPTION 'AI Auto hint staging rejected'; END IF;
 IF TG_OP='INSERT' THEN
  IF pg_trigger_depth()<2 OR NEW.transaction_id<>txid_current() OR NEW.run_id IS DISTINCT FROM NULLIF(current_setting('tianqiong.execution_id',TRUE),'')::UUID THEN RAISE EXCEPTION 'AI Auto hint staging insertion rejected'; END IF;
  SELECT exploration_id INTO v_exp FROM tianqiong_ai.exploration_nodes WHERE id=NEW.node_id AND kind='hint' AND state='active' AND origin='human';
  v_task:=tianqiong_ai.assert_auto_hint_scope(v_exp,NULL);
  IF NEW.task_id<>v_task.id THEN RAISE EXCEPTION 'AI Auto hint staging scope rejected'; END IF;
  RETURN NEW;
 ELSIF TG_OP='DELETE' THEN
  IF OLD.transaction_id<>txid_current() OR OLD.run_id IS DISTINCT FROM NULLIF(current_setting('tianqiong.execution_id',TRUE),'')::UUID THEN RAISE EXCEPTION 'AI Auto hint staging cleanup rejected'; END IF;
  SELECT exploration_id INTO v_exp FROM public.ai_task WHERE id=OLD.task_id;
  v_task:=tianqiong_ai.assert_auto_hint_scope(v_exp,NULL);
  RETURN OLD;
 END IF;
 RAISE EXCEPTION 'AI Auto hint staging update rejected';
END $function$;

CREATE OR REPLACE FUNCTION tianqiong_ai.guard_main_session()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE v_exp bigint; v_task public.ai_task%ROWTYPE; v_next integer;
BEGIN
 IF TG_OP='DELETE' AND public.tq_code_audit_purge_allowed(TG_TABLE_NAME,to_jsonb(OLD)) THEN RETURN OLD; END IF;
 IF TG_OP='DELETE' THEN
  IF pg_trigger_depth()>1 AND NOT EXISTS(SELECT 1 FROM tianqiong_ai.explorations WHERE id=OLD.exploration_id) THEN RETURN OLD; END IF;
  RAISE EXCEPTION 'AI main session deletion rejected';
 END IF;
 v_exp:=NEW.exploration_id;
 IF TG_OP<>'INSERT' OR current_setting('tianqiong.execution_mode',TRUE) IS DISTINCT FROM 'human_main_session' THEN RAISE EXCEPTION 'AI main session write rejected'; END IF;
 v_task:=tianqiong_ai.assert_human_goal_scope(v_exp);
 SELECT COALESCE(MAX(seq),0)+1 INTO v_next FROM tianqiong_ai.main_sessions WHERE exploration_id=v_exp;
 IF NEW.seq<>v_next OR NEW.seq<1 THEN RAISE EXCEPTION 'AI main session sequence rejected'; END IF;
 RETURN NEW;
END;
$function$;

COMMIT;
