-- DESTRUCTIVE TEST TEARDOWN ONLY. Production recovery uses a backup or forward fix.
BEGIN;
DROP INDEX public.workbench_run_visible_chat;
ALTER TABLE public.workbench_run DROP COLUMN chat_deleted_at;
COMMIT;
