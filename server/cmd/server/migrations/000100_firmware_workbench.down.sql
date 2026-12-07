-- DESTRUCTIVE TEST TEARDOWN ONLY.
-- Production rollback uses backup restore or a forward fix.
BEGIN;
DO $$ BEGIN IF EXISTS(SELECT 1 FROM public.firmware_project) THEN RAISE EXCEPTION 'firmware projects exist; export and remove them before downgrade'; END IF; END; $$;
DROP TRIGGER project_firmware_finding ON tianqiong_ai.findings;
DROP FUNCTION public.tq_project_firmware_finding();
DROP TABLE public.firmware_finding, public.firmware_check, public.firmware_evidence, public.firmware_run, public.firmware_image, public.firmware_project;
DROP FUNCTION public.tq_firmware_immutable();
CREATE OR REPLACE FUNCTION tianqiong_ai.sync_finding_risk(p_finding BIGINT) RETURNS void LANGUAGE plpgsql AS $$
DECLARE f tianqiong_ai.findings%ROWTYPE;v_target INTEGER;v_asset BIGINT;v_url TEXT;v_risk INTEGER;v_severity TEXT;v_type TEXT;v_raw JSONB;
BEGIN
 SELECT * INTO f FROM tianqiong_ai.findings WHERE id=p_finding FOR UPDATE;
 IF NOT FOUND THEN RETURN; END IF;
 IF EXISTS(SELECT 1 FROM public.ai_task WHERE id=f.task_id AND workbench_kind='code_audit') THEN RETURN; END IF;
 -- A NULL link means the inventory row was explicitly deleted; do not restore it.
 IF EXISTS(SELECT 1 FROM public.ai_finding_risk_link WHERE finding_id=f.id) THEN RETURN; END IF;
 SELECT t.target_id INTO v_target FROM public.ai_task t
 JOIN public.target x ON x.id=t.target_id AND x.deleted_at IS NULL
 JOIN public.tenant_membership m ON m.tenant_id=t.tenant_id AND m.user_id=t.owner_user_id
 JOIN public.auth_user u ON u.id=m.user_id JOIN public.tenant tenant ON tenant.id=m.tenant_id
 WHERE t.id=f.task_id AND t.deleted_at IS NULL AND u.is_active AND tenant.status='active' AND m.role IN ('admin','analyst')
 AND NOT EXISTS(SELECT 1 FROM public.ai_task_archive a WHERE a.task_id=t.id AND a.state IN ('archive_queued','archiving','restore_queued','restoring','delete_queued','deleting'));
 IF v_target IS NULL THEN RETURN; END IF;
 SELECT asset_id,url INTO v_asset,v_url FROM tianqiong_ai.finding_risk_destination(f.id);
 IF v_url IS NULL THEN RETURN; END IF;
 v_severity:=CASE WHEN lower(f.severity) IN ('critical','high','medium','low','info') THEN lower(f.severity) ELSE 'unknown' END;
 v_type:=left(COALESCE(NULLIF(btrim(f.vulnclass),''),NULLIF(btrim(f.name),''),'未分类'),200);
 v_raw:=jsonb_build_object('aiTaskId',f.task_id::text,'aiFindingId',f.id::text,'evidence',f.evidence,'status','needs_review','confidence','agent_report');
 IF f.report<>'' THEN v_raw:=v_raw||jsonb_build_object('aiReports',jsonb_build_object(f.id::text,jsonb_build_object('report',f.report,'evidenceVersion',f.report_evidence_version))); END IF;
 INSERT INTO public.vulnerability(target_id,asset_id,url,vuln_type,severity,source,description,raw_output,reviewed,created_at)
 VALUES(v_target,v_asset,v_url,v_type,v_severity,'ai',f.summary,v_raw,FALSE,f.created_at)
 ON CONFLICT(target_id,url,vuln_type,severity) DO NOTHING RETURNING id INTO v_risk;
 IF v_risk IS NULL THEN SELECT id INTO v_risk FROM public.vulnerability WHERE target_id=v_target AND url=v_url AND vuln_type=v_type AND severity=v_severity; END IF;
 INSERT INTO public.ai_finding_risk_link(finding_id,task_id,vulnerability_id) VALUES(f.id,f.task_id,v_risk) ON CONFLICT DO NOTHING;
END;
$$;



COMMIT;
