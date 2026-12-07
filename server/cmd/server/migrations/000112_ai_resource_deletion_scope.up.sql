BEGIN;
-- Qualify the resource kind through a distinct parameter alias. The receipt
-- table also has a kind column; bare kind made populated-history deletion fail.
CREATE OR REPLACE FUNCTION public.tq_code_audit_purge_allowed(kind text, old_row jsonb) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE resource_kind ALIAS FOR $1; mode text:=current_setting('tianqiong.execution_mode',true); exp bigint; task bigint;
BEGIN
 IF public.tq_purge_allowed_before_resource_cleanup(resource_kind,old_row) THEN RETURN true; END IF;
 IF mode='record_delete' AND resource_kind='activity' THEN
  RETURN old_row->>'kind' IN ('tool_use','tool_result')
   AND (old_row->>'id')::bigint=ANY(COALESCE(NULLIF(current_setting('tianqiong.deletion_activity_ids',true),'')::bigint[],'{}'))
   AND EXISTS(SELECT 1 FROM public.ai_task t JOIN public.tenant_membership m ON m.tenant_id=t.tenant_id AND m.user_id=t.owner_user_id
    JOIN public.auth_user u ON u.id=m.user_id AND u.is_active JOIN public.tenant ten ON ten.id=m.tenant_id AND ten.status='active'
    WHERE t.exploration_id=(old_row->>'exploration_id')::bigint AND t.owner_user_id=NULLIF(current_setting('tianqiong.owner_user_id',true),'')::integer
    AND m.role IN ('admin','analyst') AND NOT COALESCE(tianqiong_ai.task_run_live(t.id,t.owner_user_id,(old_row->>'execution_id')::uuid),false));
 END IF;
 IF mode IS DISTINCT FROM 'resource_delete' THEN RETURN false; END IF;
 CASE resource_kind
  WHEN 'explorations' THEN exp:=(old_row->>'id')::bigint;
  WHEN 'exploration_nodes','exploration_edges','activity','main_sessions','task_constraints' THEN exp:=(old_row->>'exploration_id')::bigint;
  WHEN 'exploration_anchors' THEN SELECT exploration_id INTO exp FROM tianqiong_ai.exploration_nodes WHERE id=(old_row->>'node_id')::bigint;
  WHEN 'findings','task_intelligence','finding_cases','ai_finding_case_review','auto_hint_staging' THEN task:=(old_row->>'task_id')::bigint;
  ELSE RETURN false;
 END CASE;
 RETURN EXISTS(SELECT 1 FROM public.ai_resource_deletion d WHERE d.deletion_txid=txid_current()
  AND d.id::text=current_setting('tianqiong.deletion_id',true)
  AND (d.task_id=task OR d.exploration_id=exp)
  AND (d.kind='task' OR d.kind='task_conversation' AND (resource_kind='main_sessions' OR resource_kind='activity' AND old_row->>'worker'='mainagent')));
END $$;
COMMIT;
