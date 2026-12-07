BEGIN;

ALTER TABLE public.ai_task ADD COLUMN workbench_kind text NOT NULL DEFAULT 'asm'
 CHECK (workbench_kind IN ('asm','code_audit','internal_pentest','firmware_audit'));

CREATE TABLE public.workbench_project (
 id uuid PRIMARY KEY,
 tenant_id uuid NOT NULL REFERENCES public.tenant(id),
 owner_user_id integer NOT NULL REFERENCES public.auth_user(id),
 organization_id integer NOT NULL REFERENCES public.organization(id) ON DELETE RESTRICT,
 asset_id bigint NOT NULL,
 kind text NOT NULL CHECK(kind IN ('code_audit','internal_pentest','firmware_audit')),
 display_name varchar(200) NOT NULL CHECK(length(btrim(display_name))>0),
 description text NOT NULL DEFAULT '',
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(tenant_id,asset_id) REFERENCES public.asset_entity(tenant_id,id),
 UNIQUE(tenant_id,id), UNIQUE(id,asset_id)
);
CREATE INDEX workbench_project_owner ON public.workbench_project(tenant_id,owner_user_id,created_at DESC,id);
CREATE INDEX workbench_project_organization ON public.workbench_project(organization_id,kind);

CREATE TABLE public.code_audit_revision (
 id uuid PRIMARY KEY,
 project_id uuid NOT NULL REFERENCES public.workbench_project(id),
 display_name varchar(200) NOT NULL,
 sha256 varchar(64) NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 file_count integer NOT NULL CHECK(file_count BETWEEN 1 AND 10000),
 total_bytes bigint NOT NULL CHECK(total_bytes BETWEEN 0 AND 67108864),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(project_id,sha256), UNIQUE(project_id,id)
);
CREATE TABLE public.code_audit_file (
 revision_id uuid NOT NULL REFERENCES public.code_audit_revision(id),
 path text COLLATE "C" NOT NULL CHECK(length(path) BETWEEN 1 AND 512),
 sha256 varchar(64) NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 size integer NOT NULL CHECK(size BETWEEN 0 AND 2097152),
 text boolean NOT NULL,
 content bytea NOT NULL,
 PRIMARY KEY(revision_id,path),
 CHECK(octet_length(content)=size),
 CHECK(encode(sha256(content),'hex')=sha256)
);
CREATE FUNCTION public.tq_immutable_code_source() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'code audit source revisions are immutable'; END;
$$;
CREATE TRIGGER immutable_code_audit_revision BEFORE UPDATE OR DELETE ON public.code_audit_revision
 FOR EACH ROW EXECUTE FUNCTION public.tq_immutable_code_source();
CREATE TRIGGER immutable_code_audit_file BEFORE UPDATE OR DELETE ON public.code_audit_file
 FOR EACH ROW EXECUTE FUNCTION public.tq_immutable_code_source();

CREATE TABLE public.workbench_run (
 id uuid PRIMARY KEY,
 project_id uuid NOT NULL REFERENCES public.workbench_project(id),
 revision_id uuid NOT NULL,
 task_id bigint NOT NULL UNIQUE REFERENCES public.ai_task(id) ON DELETE RESTRICT,
 request_id uuid NOT NULL,
 request_hash varchar(64) NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 execution_profile text NOT NULL CHECK(execution_profile='code_audit_static_v1'),
 skill_digest varchar(64) NOT NULL CHECK(skill_digest ~ '^[0-9a-f]{64}$'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(project_id,revision_id) REFERENCES public.code_audit_revision(project_id,id),
 UNIQUE(project_id,request_id)
);
CREATE INDEX workbench_run_project ON public.workbench_run(project_id,created_at DESC,id);

-- Code and firmware findings must not manufacture a domain/IP scan target.
ALTER TABLE public.vulnerability ALTER COLUMN target_id DROP NOT NULL;
ALTER TABLE public.vulnerability ADD COLUMN organization_id integer REFERENCES public.organization(id) ON DELETE RESTRICT;
ALTER TABLE public.vulnerability ADD COLUMN workbench_kind text;
ALTER TABLE public.vulnerability ADD COLUMN workbench_fingerprint varchar(64);
ALTER TABLE public.vulnerability ADD CONSTRAINT vulnerability_origin_check CHECK (
 (workbench_kind IS NULL AND target_id IS NOT NULL AND workbench_fingerprint IS NULL) OR
 (workbench_kind IS NOT NULL AND workbench_fingerprint IS NOT NULL AND workbench_kind IN ('code_audit','internal_pentest','firmware_audit') AND organization_id IS NOT NULL AND asset_id IS NOT NULL AND workbench_fingerprint ~ '^[0-9a-f]{64}$')
);
CREATE UNIQUE INDEX vulnerability_workbench_identity ON public.vulnerability(asset_id,workbench_kind,workbench_fingerprint)
 WHERE workbench_kind IS NOT NULL;
CREATE INDEX vulnerability_organization ON public.vulnerability(organization_id,created_at DESC,id);

CREATE TABLE public.workbench_finding_occurrence (
 finding_id bigint PRIMARY KEY REFERENCES tianqiong_ai.findings(id) ON DELETE RESTRICT,
 run_id uuid NOT NULL REFERENCES public.workbench_run(id),
 fingerprint varchar(64) NOT NULL,
 vulnerability_id integer REFERENCES public.vulnerability(id) ON DELETE SET NULL,
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(run_id,fingerprint)
);
CREATE INDEX workbench_finding_risk ON public.workbench_finding_occurrence(vulnerability_id);

CREATE FUNCTION public.tq_project_code_finding() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r public.workbench_run%ROWTYPE; p public.workbench_project%ROWTYPE;
 e jsonb; risk integer; prior boolean; v_url text;
BEGIN
 SELECT * INTO r FROM public.workbench_run WHERE task_id=NEW.task_id;
 IF NOT FOUND THEN RETURN NEW; END IF;
 SELECT project.* INTO p FROM public.workbench_project project JOIN public.organization org ON org.id=project.organization_id AND org.deleted_at IS NULL WHERE project.id=r.project_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'workbench organization is unavailable'; END IF;
 e:=NEW.evidence::jsonb;
 IF e->>'kind' IS DISTINCT FROM 'code_audit' OR e->>'revisionId' IS DISTINCT FROM r.revision_id::text
  OR COALESCE(e->>'fingerprint','') !~ '^[0-9a-f]{64}$'
  OR COALESCE(e->>'verification','') NOT IN ('source_only','runtime_required')
  OR NOT EXISTS(SELECT 1 FROM public.code_audit_file f WHERE f.revision_id=r.revision_id AND f.path=e->>'path' AND f.sha256=e->>'fileSha256' AND f.text)
 THEN RAISE EXCEPTION 'code finding requires evidence from its immutable source revision'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p.id::text||(e->>'fingerprint'),0));
 -- A deleted inventory record is a deliberate tombstone, even across reruns.
 SELECT o.vulnerability_id,TRUE INTO risk,prior FROM public.workbench_finding_occurrence o
 JOIN public.workbench_run wr ON wr.id=o.run_id WHERE wr.project_id=p.id AND o.fingerprint=e->>'fingerprint'
 ORDER BY o.created_at,o.finding_id LIMIT 1;
 IF prior IS DISTINCT FROM TRUE THEN
  v_url:='code://'||p.id::text||'/'||(e->>'path')||'#L'||(e->>'startLine');
  INSERT INTO public.vulnerability(asset_id,organization_id,workbench_kind,workbench_fingerprint,url,vuln_type,display_name,severity,source,description,raw_output,reviewed)
  VALUES(p.asset_id,p.organization_id,p.kind,e->>'fingerprint',v_url,left(NEW.vulnclass,200),NEW.name,NEW.severity,'code_audit',NEW.summary,
   jsonb_build_object('workbenchProjectId',p.id,'workbenchRunId',r.id,'sourceRevisionId',r.revision_id,'aiTaskId',r.task_id::text,'aiFindingId',NEW.id::text,'status','needs_review','codeEvidence',e),FALSE)
  ON CONFLICT(asset_id,workbench_kind,workbench_fingerprint) WHERE workbench_kind IS NOT NULL DO NOTHING RETURNING id INTO risk;
  IF risk IS NULL THEN SELECT id INTO risk FROM public.vulnerability WHERE asset_id=p.asset_id AND workbench_kind=p.kind AND workbench_fingerprint=e->>'fingerprint'; END IF;
 END IF;
 INSERT INTO public.workbench_finding_occurrence(finding_id,run_id,fingerprint,vulnerability_id,evidence)
 VALUES(NEW.id,r.id,e->>'fingerprint',risk,e) ON CONFLICT(run_id,fingerprint) DO NOTHING;
 INSERT INTO public.ai_finding_risk_link(finding_id,task_id,vulnerability_id) VALUES(NEW.id,NEW.task_id,risk) ON CONFLICT DO NOTHING;
 RETURN NEW;
END;
$$;
CREATE CONSTRAINT TRIGGER tq_code_finding_projection AFTER INSERT ON tianqiong_ai.findings
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.tq_project_code_finding();
COMMIT;
