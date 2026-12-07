BEGIN;

CREATE TABLE public.intranet_project (
 id uuid PRIMARY KEY,
 tenant_id uuid NOT NULL REFERENCES public.tenant(id),
 owner_user_id integer NOT NULL REFERENCES public.auth_user(id),
 organization_id integer NOT NULL REFERENCES public.organization(id),
 asset_id bigint NOT NULL,
 display_name varchar(200) NOT NULL CHECK(length(btrim(display_name))>0),
 description text NOT NULL DEFAULT '',
 cidrs jsonb NOT NULL CHECK(jsonb_typeof(cidrs)='array' AND jsonb_array_length(cidrs) BETWEEN 1 AND 32),
 ports jsonb NOT NULL CHECK(jsonb_typeof(ports)='array' AND jsonb_array_length(ports) BETWEEN 1 AND 256),
 bloodhound_mcp_id uuid REFERENCES public.ai_mcp_server(id) ON DELETE SET NULL,
 domain_sid text NOT NULL DEFAULT '',
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 deleted_at timestamptz,
 FOREIGN KEY(tenant_id,asset_id) REFERENCES public.asset_entity(tenant_id,id),
 UNIQUE(tenant_id,id)
);
CREATE INDEX intranet_project_owner ON public.intranet_project(tenant_id,owner_user_id,created_at DESC);
CREATE INDEX intranet_project_org ON public.intranet_project(organization_id) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX intranet_project_domain ON public.intranet_project(bloodhound_mcp_id,domain_sid) WHERE bloodhound_mcp_id IS NOT NULL AND deleted_at IS NULL;

CREATE TABLE public.intranet_run (
 id uuid PRIMARY KEY,
 project_id uuid NOT NULL REFERENCES public.intranet_project(id),
 task_id bigint NOT NULL UNIQUE REFERENCES public.ai_task(id),
 request_id uuid NOT NULL,
 request_hash text NOT NULL,
 report text NOT NULL DEFAULT '',
 chat_deleted_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(project_id,request_id)
);

CREATE TABLE public.intranet_scan (
 id uuid PRIMARY KEY,
 project_id uuid NOT NULL REFERENCES public.intranet_project(id),
 task_id bigint REFERENCES public.ai_task(id),
 execution_id uuid,
 request_id uuid NOT NULL,
 request_hash text NOT NULL,
 mode text NOT NULL CHECK(mode IN ('discovery','assessment','bloodhound')),
 targets jsonb NOT NULL CHECK(jsonb_typeof(targets)='array'),
 ports jsonb NOT NULL CHECK(jsonb_typeof(ports)='array'),
 status text NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','cancelling','cancelled','succeeded','partial','failed')),
 phase text NOT NULL DEFAULT '等待执行',
 engine_version text NOT NULL DEFAULT '',
 diagnostic text NOT NULL DEFAULT '',
 input_payload bytea CHECK(octet_length(input_payload)<=33554432),
 input_filename text NOT NULL DEFAULT '',
 input_digest text NOT NULL DEFAULT '',
 observation_count integer NOT NULL DEFAULT 0,
 finding_count integer NOT NULL DEFAULT 0,
 lease_token uuid,
 lease_until timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 started_at timestamptz,
 finished_at timestamptz,
 CHECK ((task_id IS NULL)=(execution_id IS NULL)),
 UNIQUE(project_id,request_id), UNIQUE(project_id,id)
);
CREATE INDEX intranet_scan_queue ON public.intranet_scan(status,created_at);
CREATE INDEX intranet_scan_project ON public.intranet_scan(project_id,created_at DESC);

CREATE TABLE public.intranet_observation (
 id uuid PRIMARY KEY,
 project_id uuid NOT NULL,
 scan_id uuid NOT NULL,
 fingerprint varchar(64) NOT NULL,
 ip inet NOT NULL,
 port integer NOT NULL DEFAULT 0 CHECK(port BETWEEN 0 AND 65535),
 kind text NOT NULL CHECK(kind IN ('HOST','PORT','SERVICE','VULN')),
 status text NOT NULL,
 details jsonb NOT NULL CHECK(jsonb_typeof(details)='object'),
 observed_at timestamptz NOT NULL,
 FOREIGN KEY(project_id,scan_id) REFERENCES public.intranet_scan(project_id,id) ON DELETE CASCADE,
 UNIQUE(scan_id,fingerprint), UNIQUE(project_id,id)
);
CREATE INDEX intranet_observation_project ON public.intranet_observation(project_id,observed_at DESC,id);

CREATE TABLE public.intranet_host (
 id uuid PRIMARY KEY,
 project_id uuid NOT NULL REFERENCES public.intranet_project(id),
 ip inet NOT NULL,
 asset_id bigint NOT NULL REFERENCES public.asset_entity(id),
 hostname text NOT NULL DEFAULT '',
 operating_system text NOT NULL DEFAULT '',
 first_seen_at timestamptz NOT NULL,
 last_seen_at timestamptz NOT NULL,
 UNIQUE(project_id,ip)
);
CREATE TABLE public.intranet_service (
 id uuid PRIMARY KEY,
 project_id uuid NOT NULL,
 ip inet NOT NULL,
 port integer NOT NULL CHECK(port BETWEEN 1 AND 65535),
 protocol text NOT NULL DEFAULT 'tcp' CHECK(protocol IN ('tcp','udp')),
 asset_id bigint NOT NULL REFERENCES public.asset_entity(id),
 service_name text NOT NULL DEFAULT '',
 version text NOT NULL DEFAULT '',
 banner text NOT NULL DEFAULT '',
 observation_id uuid REFERENCES public.intranet_observation(id) ON DELETE SET NULL,
 first_seen_at timestamptz NOT NULL,
 last_seen_at timestamptz NOT NULL,
 FOREIGN KEY(project_id,ip) REFERENCES public.intranet_host(project_id,ip),
 UNIQUE(project_id,ip,port,protocol)
);

CREATE TABLE public.intranet_finding (
 id uuid PRIMARY KEY,
 project_id uuid NOT NULL REFERENCES public.intranet_project(id),
 observation_id uuid NOT NULL,
 asset_id bigint NOT NULL REFERENCES public.asset_entity(id),
 graph_finding_id bigint REFERENCES tianqiong_ai.findings(id) ON DELETE SET NULL,
 vulnerability_id integer REFERENCES public.vulnerability(id) ON DELETE SET NULL,
 fingerprint varchar(64) NOT NULL CHECK(fingerprint ~ '^[0-9a-f]{64}$'),
 display_name text NOT NULL,
 severity text NOT NULL CHECK(severity IN ('critical','high','medium','low','info')),
 vulnclass text NOT NULL,
 summary text NOT NULL,
 recommendation text NOT NULL DEFAULT '',
 source text NOT NULL CHECK(source IN ('fscan','ai')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(project_id,observation_id) REFERENCES public.intranet_observation(project_id,id),
 UNIQUE(project_id,fingerprint)
);
CREATE TABLE public.intranet_directory_snapshot (
 project_id uuid PRIMARY KEY REFERENCES public.intranet_project(id),
 scan_id uuid NOT NULL REFERENCES public.intranet_scan(id),
 domain_sid text NOT NULL,
 graph jsonb NOT NULL CHECK(jsonb_typeof(graph)='object'),
 truncated boolean NOT NULL DEFAULT false,
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Both scanner and AI findings use the same atomic attribution and tombstones.
CREATE FUNCTION public.tq_save_intranet_finding(p_project uuid,p_observation uuid,p_name text,p_severity text,p_class text,p_summary text,p_recommendation text,p_source text,p_graph bigint DEFAULT NULL)
 RETURNS uuid LANGUAGE plpgsql AS $$
DECLARE p public.intranet_project%ROWTYPE; o public.intranet_observation%ROWTYPE;
 a bigint; fp text; found_id uuid; risk integer; destination text;
BEGIN
 SELECT * INTO p FROM public.intranet_project WHERE id=p_project AND deleted_at IS NULL FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'intranet project unavailable'; END IF;
 SELECT * INTO o FROM public.intranet_observation WHERE project_id=p.id AND id=p_observation;
 IF NOT FOUND THEN RAISE EXCEPTION 'intranet finding needs stored observation'; END IF;
 SELECT asset_id INTO a FROM public.intranet_service WHERE project_id=p.id AND ip=o.ip AND port=o.port AND protocol='tcp';
 IF a IS NULL THEN SELECT asset_id INTO a FROM public.intranet_host WHERE project_id=p.id AND ip=o.ip; END IF;
 IF a IS NULL THEN RAISE EXCEPTION 'intranet finding asset unavailable'; END IF;
 fp:=encode(sha256(convert_to(jsonb_build_array(p.id,host(o.ip),o.port,p_class,p_name)::text,'UTF8')),'hex');
 SELECT id,vulnerability_id INTO found_id,risk FROM public.intranet_finding WHERE project_id=p.id AND fingerprint=fp;
 IF found_id IS NOT NULL THEN
   -- Keep the existing risk (including a deliberately deleted risk), while
   -- linking a later AI confirmation to its original unified finding.
   IF p_graph IS NOT NULL AND risk IS NOT NULL THEN
     INSERT INTO public.ai_finding_risk_link(finding_id,task_id,vulnerability_id)
     SELECT p_graph,task_id,risk FROM tianqiong_ai.findings WHERE id=p_graph ON CONFLICT DO NOTHING;
   END IF;
   RETURN found_id;
 END IF;
 destination:='tcp://'||CASE WHEN family(o.ip)=6 THEN '['||host(o.ip)||']' ELSE host(o.ip) END||CASE WHEN o.port>0 THEN ':'||o.port ELSE '' END;
 INSERT INTO public.vulnerability(asset_id,organization_id,workbench_kind,workbench_fingerprint,url,vuln_type,display_name,severity,source,description,raw_output,reviewed)
 VALUES(a,p.organization_id,'internal_pentest',fp,destination,p_class,p_name,p_severity,'internal_pentest',p_summary,jsonb_build_object('projectId',p.id,'observationId',o.id,'scanId',o.scan_id,'recommendation',p_recommendation,'evidence',o.details),false)
 ON CONFLICT(asset_id,workbench_kind,workbench_fingerprint) WHERE workbench_kind IS NOT NULL DO NOTHING RETURNING id INTO risk;
 IF risk IS NULL THEN SELECT id INTO risk FROM public.vulnerability WHERE asset_id=a AND workbench_kind='internal_pentest' AND workbench_fingerprint=fp; END IF;
 found_id:=gen_random_uuid();
 INSERT INTO public.intranet_finding(id,project_id,observation_id,asset_id,graph_finding_id,vulnerability_id,fingerprint,display_name,severity,vulnclass,summary,recommendation,source)
 VALUES(found_id,p.id,o.id,a,p_graph,risk,fp,p_name,p_severity,p_class,p_summary,p_recommendation,p_source);
 IF p_graph IS NOT NULL THEN INSERT INTO public.ai_finding_risk_link(finding_id,task_id,vulnerability_id) SELECT p_graph,task_id,risk FROM tianqiong_ai.findings WHERE id=p_graph ON CONFLICT DO NOTHING; END IF;
 RETURN found_id;
END;
$$;

CREATE FUNCTION public.tq_project_intranet_finding() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p uuid; e jsonb;
BEGIN
 SELECT project_id INTO p FROM public.intranet_run WHERE task_id=NEW.task_id;
 IF p IS NULL THEN RETURN NEW; END IF;
 e:=NEW.evidence::jsonb;
 IF e->>'kind' IS DISTINCT FROM 'internal_pentest' OR e->>'projectId' IS DISTINCT FROM p::text THEN
  RAISE EXCEPTION 'intranet finding requires project evidence';
 END IF;
 PERFORM public.tq_save_intranet_finding(p,(e->>'observationId')::uuid,NEW.name,lower(NEW.severity),NEW.vulnclass,NEW.summary,COALESCE(e->>'recommendation',''),'ai',NEW.id);
 RETURN NEW;
END;
$$;
CREATE TRIGGER project_intranet_finding AFTER INSERT ON tianqiong_ai.findings FOR EACH ROW EXECUTE FUNCTION public.tq_project_intranet_finding();

COMMENT ON TABLE public.intranet_project IS 'Owner-scoped network engagement with immutable organization and explicit IP ranges. Private address identities include this network project.';
COMMENT ON TABLE public.intranet_observation IS 'Stored fscan evidence. Model output cannot manufacture observations or move them between projects.';
COMMIT;
