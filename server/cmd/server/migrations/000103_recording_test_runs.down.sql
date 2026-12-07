-- DESTRUCTIVE TEST TEARDOWN ONLY. Production recovery uses a forward fix or backup restore.
BEGIN;
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM evidence_recording WHERE test_run<>'{}') THEN
  RAISE EXCEPTION 'test evidence exists; restore a verified backup or use a forward migration';
 END IF;
END $$;
ALTER TABLE evidence_recording DROP COLUMN test_run;
COMMIT;
