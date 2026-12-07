-- DESTRUCTIVE TEST TEARDOWN ONLY. Production recovery uses backup restore or a forward fix.
BEGIN;
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM evidence_recording WHERE deleted_at IS NULL) THEN
  RAISE EXCEPTION 'recording evidence exists; restore a verified backup or use a forward migration';
 END IF;
END $$;
DROP TABLE evidence_recording_mark;
DROP TABLE evidence_recording_chunk;
DROP TABLE evidence_recording;
DROP VIEW evidence_recording_source;
COMMIT;
