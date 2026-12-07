-- DESTRUCTIVE TEST TEARDOWN ONLY. Production recovery uses a forward fix or verified backup.
BEGIN;
CREATE OR REPLACE FUNCTION public.tq_code_audit_purge_allowed(kind text, old_row jsonb) RETURNS boolean LANGUAGE plpgsql AS $$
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
DROP TABLE public.firmware_deletion;
DROP FUNCTION public.tq_guard_firmware_deletion();
COMMIT;
