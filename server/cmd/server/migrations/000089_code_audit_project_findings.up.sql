BEGIN;

-- Code audit evidence belongs to the private source project. It never creates
-- inventory vulnerabilities or their risk links through either projector.
CREATE OR REPLACE FUNCTION public.tq_project_code_finding() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r public.workbench_run%ROWTYPE; p public.workbench_project%ROWTYPE;
 e jsonb;
BEGIN
 SELECT * INTO r FROM public.workbench_run WHERE task_id=NEW.task_id;
 IF NOT FOUND THEN RETURN NEW; END IF;
 SELECT project.* INTO p FROM public.workbench_project project JOIN public.organization org ON org.id=project.organization_id AND org.deleted_at IS NULL WHERE project.id=r.project_id AND project.deleted_at IS NULL;
 IF NOT FOUND THEN RAISE EXCEPTION 'workbench organization is unavailable'; END IF;
 e:=NEW.evidence::jsonb;
 IF e->>'kind' IS DISTINCT FROM 'code_audit' OR e->>'revisionId' IS DISTINCT FROM r.revision_id::text
  OR COALESCE(e->>'fingerprint','') !~ '^[0-9a-f]{64}$'
  OR COALESCE(e->>'verification','') NOT IN ('source_only','runtime_required')
  OR NOT EXISTS(SELECT 1 FROM public.code_audit_file f WHERE f.revision_id=r.revision_id AND f.path=e->>'path' AND f.sha256=e->>'fileSha256' AND f.text)
 THEN RAISE EXCEPTION 'code finding requires evidence from its immutable source revision'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p.id::text||(e->>'fingerprint'),0));
 INSERT INTO public.workbench_finding_occurrence(finding_id,run_id,fingerprint,vulnerability_id,evidence)
 VALUES(NEW.id,r.id,e->>'fingerprint',NULL,e) ON CONFLICT(run_id,fingerprint) DO NOTHING;
 RETURN NEW;
END;
$$;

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
