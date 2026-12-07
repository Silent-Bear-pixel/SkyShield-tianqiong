BEGIN;
CREATE TABLE public.code_audit_static_scan (
 id uuid PRIMARY KEY,
 project_id uuid NOT NULL REFERENCES public.workbench_project(id),
 revision_id uuid NOT NULL REFERENCES public.code_audit_revision(id),
 request_id uuid NOT NULL,
 request_hash text NOT NULL,
 languages jsonb NOT NULL CHECK(jsonb_typeof(languages)='array'),
 rule_digest text NOT NULL,
 status text NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','cancelling','cancelled','succeeded','partial','failed')),
 phase text NOT NULL DEFAULT '等待执行',
 results jsonb NOT NULL DEFAULT '[]',
 sarif jsonb NOT NULL DEFAULT '{}',
 error_message text NOT NULL DEFAULT '',
 finding_count integer NOT NULL DEFAULT 0 CHECK(finding_count>=0),
 lease_token uuid,
 lease_until timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 started_at timestamptz,
 finished_at timestamptz,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(project_id,request_id)
);
CREATE INDEX code_audit_static_scan_queue ON public.code_audit_static_scan(status,created_at);
CREATE INDEX code_audit_static_scan_project ON public.code_audit_static_scan(project_id,created_at DESC);
CREATE TABLE public.code_audit_static_finding (
 id uuid PRIMARY KEY,
 scan_id uuid NOT NULL REFERENCES public.code_audit_static_scan(id) ON DELETE CASCADE,
 fingerprint text NOT NULL,
 engine text NOT NULL CHECK(engine IN ('codeql','semgrep')),
 language text NOT NULL,
 rule_id text NOT NULL,
 display_name text NOT NULL,
 severity text NOT NULL CHECK(severity IN ('critical','high','medium','low','info')),
 vulnclass text NOT NULL,
 summary text NOT NULL,
 evidence jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(scan_id,fingerprint)
);
COMMENT ON TABLE public.code_audit_static_scan IS 'Standalone local static analysis; project ownership authorizes reads and writes. No AI task or organization risk synchronization.';
COMMENT ON TABLE public.code_audit_static_finding IS 'Static rule matches requiring review. Evidence is resolved against the immutable revision, never trusted from scanner snippets.';
COMMIT;
