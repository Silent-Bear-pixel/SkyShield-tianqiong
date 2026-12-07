BEGIN;

-- Retire only the shipped screen-recording tool and its catalog bindings.
-- Keep historical media metadata, evidence and all other tool settings intact.
DELETE FROM ai_tool_catalog
WHERE key = 'recording_evidence' AND system = TRUE AND kind = 'builtin';

COMMIT;
