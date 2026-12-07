BEGIN;
CREATE TABLE public.firmware_project (
 id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES public.tenant(id),
 owner_user_id integer NOT NULL REFERENCES public.auth_user(id),
 organization_id integer NOT NULL REFERENCES public.organization(id),
 asset_id bigint NOT NULL,
 FOREIGN KEY(tenant_id,asset_id) REFERENCES public.asset_entity(tenant_id,id),
 display_name text NOT NULL, description text NOT NULL DEFAULT '',
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), deleted_at timestamptz
);
CREATE INDEX firmware_project_owner ON public.firmware_project(tenant_id,owner_user_id,created_at DESC) WHERE deleted_at IS NULL;
CREATE TABLE public.firmware_image (
 id uuid PRIMARY KEY, project_id uuid NOT NULL REFERENCES public.firmware_project(id),
 display_name text NOT NULL, sha256 varchar(64) NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 size bigint NOT NULL CHECK(size>0 AND size<=2147483648), storage_key text NOT NULL UNIQUE,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), UNIQUE(project_id,sha256), UNIQUE(project_id,id)
);
CREATE FUNCTION public.tq_firmware_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'firmware source/evidence is immutable'; END; $$;
CREATE TRIGGER firmware_image_immutable BEFORE UPDATE ON public.firmware_image FOR EACH ROW EXECUTE FUNCTION public.tq_firmware_immutable();
CREATE TABLE public.firmware_run (
 id uuid PRIMARY KEY, project_id uuid NOT NULL REFERENCES public.firmware_project(id),
 image_id uuid NOT NULL, task_id bigint NOT NULL UNIQUE REFERENCES public.ai_task(id),
 request_id uuid NOT NULL, request_hash varchar(64) NOT NULL,
 baseline_version text NOT NULL, revision bigint NOT NULL DEFAULT 0, analysis jsonb NOT NULL DEFAULT '{}',
 report text NOT NULL DEFAULT '', report_name text NOT NULL DEFAULT '',
 chat_enabled boolean NOT NULL DEFAULT false, chat_deleted_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(project_id,image_id) REFERENCES public.firmware_image(project_id,id),
 UNIQUE(project_id,request_id)
);
CREATE INDEX firmware_run_project ON public.firmware_run(project_id,created_at DESC);
CREATE INDEX firmware_run_chat ON public.firmware_run(task_id DESC) WHERE chat_enabled AND chat_deleted_at IS NULL;
CREATE TABLE public.firmware_evidence (
 id uuid PRIMARY KEY, run_id uuid NOT NULL REFERENCES public.firmware_run(id),
 tool text NOT NULL, status text NOT NULL CHECK(status IN('complete','partial','failed','unavailable')),
 target_sha256 varchar(64) NOT NULL CHECK(target_sha256 ~ '^[0-9a-f]{64}$'),
 sha256 varchar(64) NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'), payload bytea NOT NULL CHECK(octet_length(payload)<=8388608),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), UNIQUE(run_id,id)
);
CREATE INDEX firmware_evidence_run ON public.firmware_evidence(run_id,created_at,id);
CREATE TRIGGER firmware_evidence_immutable BEFORE UPDATE ON public.firmware_evidence FOR EACH ROW EXECUTE FUNCTION public.tq_firmware_immutable();
CREATE TABLE public.firmware_check (
 run_id uuid NOT NULL REFERENCES public.firmware_run(id), check_id text NOT NULL,
 status text NOT NULL CHECK(status IN('pass','fail','unknown','not_applicable')),
 reason text NOT NULL, evidence_ids jsonb NOT NULL DEFAULT '[]',
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), PRIMARY KEY(run_id,check_id)
);
CREATE TABLE public.firmware_finding (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), run_id uuid NOT NULL REFERENCES public.firmware_run(id),
 graph_finding_id bigint NOT NULL UNIQUE REFERENCES tianqiong_ai.findings(id),
 fingerprint varchar(64) NOT NULL, data jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), UNIQUE(run_id,fingerprint)
);
CREATE FUNCTION public.tq_project_firmware_finding() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r public.firmware_run%ROWTYPE; e jsonb; item text; fp text;
BEGIN
 SELECT * INTO r FROM public.firmware_run WHERE task_id=NEW.task_id;
 IF NOT FOUND THEN RETURN NEW; END IF;
 e:=NEW.evidence::jsonb;
 IF e->>'kind' IS DISTINCT FROM 'firmware_audit' OR e->>'runId' IS DISTINCT FROM r.id::text
 OR jsonb_typeof(e->'finding'->'evidenceIds') IS DISTINCT FROM 'array'
 OR jsonb_array_length(e->'finding'->'evidenceIds')=0 THEN RAISE EXCEPTION 'firmware finding requires run evidence'; END IF;
 FOR item IN SELECT jsonb_array_elements_text(e->'finding'->'evidenceIds') LOOP
  IF NOT EXISTS(SELECT 1 FROM public.firmware_evidence WHERE run_id=r.id AND id::text=item AND status IN('complete','partial')) THEN RAISE EXCEPTION 'firmware evidence unavailable'; END IF;
 END LOOP;
 fp:=encode(sha256(convert_to(jsonb_build_array(NEW.name,e->'finding'->>'location',e->'finding'->>'category')::text,'UTF8')),'hex');
 INSERT INTO public.firmware_finding(run_id,graph_finding_id,fingerprint,data) VALUES(r.id,NEW.id,fp,e->'finding') ON CONFLICT(run_id,fingerprint) DO NOTHING;
 UPDATE public.firmware_run SET report='',report_name='',revision=revision+1 WHERE id=r.id;
 RETURN NEW;
END; $$;
CREATE TRIGGER project_firmware_finding AFTER INSERT ON tianqiong_ai.findings FOR EACH ROW EXECUTE FUNCTION public.tq_project_firmware_finding();
COMMENT ON TABLE public.firmware_evidence IS 'Immutable private tool evidence. Bound to one firmware image/task. Static analysis only.';
CREATE OR REPLACE FUNCTION tianqiong_ai.sync_finding_risk(p_finding BIGINT) RETURNS void LANGUAGE plpgsql AS $$
DECLARE f tianqiong_ai.findings%ROWTYPE;v_target INTEGER;v_asset BIGINT;v_url TEXT;v_risk INTEGER;v_severity TEXT;v_type TEXT;v_raw JSONB;
BEGIN
 SELECT * INTO f FROM tianqiong_ai.findings WHERE id=p_finding FOR UPDATE;
 IF NOT FOUND THEN RETURN; END IF;
 IF EXISTS(SELECT 1 FROM public.ai_task WHERE id=f.task_id AND workbench_kind IN ('code_audit','firmware_audit')) THEN RETURN; END IF;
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
