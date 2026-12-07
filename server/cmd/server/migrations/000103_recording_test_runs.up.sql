BEGIN;
ALTER TABLE evidence_recording ADD COLUMN test_run jsonb NOT NULL DEFAULT '{}';
COMMIT;
