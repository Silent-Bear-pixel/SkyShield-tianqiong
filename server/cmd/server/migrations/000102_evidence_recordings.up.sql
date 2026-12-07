BEGIN;

-- Each row identifies the original evidence owner, even when findings share
-- one inventory vulnerability. Visibility is rechecked on every media read.
CREATE VIEW evidence_recording_source AS
SELECT 'firmware'::text AS kind, f.id::text AS id, r.id::text AS scope_id,
 p.tenant_id, p.owner_user_id, NULL::integer AS vulnerability_id,
 coalesce(f.data->>'name','固件发现') AS title,
 jsonb_build_object('finding',f.data,'runId',r.id,'projectId',p.id,'image',to_jsonb(i)-'storage_key',
 'report',r.report,'reportName',r.report_name,'revision',r.revision) AS snapshot
FROM firmware_finding f JOIN firmware_run r ON r.id=f.run_id
JOIN firmware_project p ON p.id=r.project_id AND p.deleted_at IS NULL
JOIN organization o ON o.id=p.organization_id AND o.deleted_at IS NULL
JOIN firmware_image i ON i.id=r.image_id
JOIN ai_task t ON t.id=r.task_id AND t.deleted_at IS NULL
UNION ALL
SELECT 'task', f.id::text, t.id::text, t.tenant_id, t.owner_user_id, l.vulnerability_id,
 coalesce(nullif(f.name,''),f.vulnclass), jsonb_build_object('finding',to_jsonb(f),'taskId',t.id)
FROM tianqiong_ai.findings f JOIN ai_task t ON t.id=f.task_id AND t.deleted_at IS NULL AND t.workbench_kind='asm'
LEFT JOIN ai_finding_risk_link l ON l.finding_id=f.id
WHERE (t.original_target_id IS NULL OR EXISTS(SELECT 1 FROM target WHERE id=t.target_id AND deleted_at IS NULL))
UNION ALL
SELECT 'conversation', r.id::text, r.conversation_id::text, r.tenant_id, r.owner_user_id, r.vulnerability_id,
 coalesce(r.report->>'name',v.display_name,v.vuln_type),
 jsonb_build_object('finding',r.report,'evidence',r.evidence,'conversationId',r.conversation_id,'runId',r.run_id,'toolUseId',r.tool_use_id)
FROM ai_conversation_vulnerability_report r JOIN ai_conversation c ON c.id=r.conversation_id
 AND c.tenant_id=r.tenant_id AND c.owner_user_id=r.owner_user_id
JOIN vulnerability v ON v.id=r.vulnerability_id
JOIN target target_scope ON target_scope.id=v.target_id AND target_scope.deleted_at IS NULL
UNION ALL
SELECT 'intranet', f.id::text, p.id::text, p.tenant_id, p.owner_user_id, f.vulnerability_id,
 f.display_name, jsonb_build_object('finding',to_jsonb(f),'observation',to_jsonb(obs),'projectId',p.id)
FROM intranet_finding f JOIN intranet_project p ON p.id=f.project_id AND p.deleted_at IS NULL
JOIN organization o ON o.id=p.organization_id AND o.deleted_at IS NULL
JOIN intranet_observation obs ON obs.id=f.observation_id AND obs.project_id=p.id;

CREATE TABLE evidence_recording (
 id uuid PRIMARY KEY,
 tenant_id uuid NOT NULL REFERENCES tenant(id),
 owner_user_id integer NOT NULL REFERENCES auth_user(id),
 source_kind text NOT NULL CHECK(source_kind IN ('firmware','task','conversation','intranet')),
 source_id text NOT NULL,
 scope_id text NOT NULL,
 request_id uuid NOT NULL,
 request_hash text NOT NULL,
 title text NOT NULL,
 snapshot jsonb NOT NULL,
 capture text NOT NULL CHECK(capture IN ('screen','native','import')),
 status text NOT NULL DEFAULT 'recording' CHECK(status IN ('recording','interrupted','ready','deleted')),
 environment text NOT NULL DEFAULT '',
 version text NOT NULL DEFAULT '',
 summary text NOT NULL DEFAULT '',
 verdict text NOT NULL DEFAULT 'unreviewed' CHECK(verdict IN ('unreviewed','reproduced','fixed','inconclusive')),
 log_text text NOT NULL DEFAULT '',
 chunk_count integer NOT NULL DEFAULT 0,
 bytes bigint NOT NULL DEFAULT 0,
 sha256 text NOT NULL DEFAULT '',
 media_type text NOT NULL DEFAULT '',
 duration_ms bigint NOT NULL DEFAULT 0,
 error text NOT NULL DEFAULT '',
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 deleted_at timestamptz,
 files_cleaned_at timestamptz,
 UNIQUE(tenant_id,owner_user_id,request_id)
);
CREATE INDEX evidence_recording_source_lookup ON evidence_recording(tenant_id,owner_user_id,source_kind,scope_id,created_at DESC);
CREATE TABLE evidence_recording_chunk (
 recording_id uuid NOT NULL REFERENCES evidence_recording(id),
 ordinal integer NOT NULL CHECK(ordinal>=0),
 size bigint NOT NULL CHECK(size>0),
 sha256 text NOT NULL,
 PRIMARY KEY(recording_id,ordinal)
);
CREATE TABLE evidence_recording_mark (
 id uuid PRIMARY KEY,
 recording_id uuid NOT NULL REFERENCES evidence_recording(id),
 source_kind text NOT NULL,
 source_id text NOT NULL,
 offset_ms bigint NOT NULL CHECK(offset_ms>=0),
 label text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX evidence_recording_mark_source ON evidence_recording_mark(source_kind,source_id,recording_id);
COMMIT;
