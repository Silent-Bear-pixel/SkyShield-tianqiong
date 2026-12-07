-- DESTRUCTIVE TEST TEARDOWN ONLY.
BEGIN;
DROP INDEX public.intranet_run_chat_entry;
DROP INDEX public.workbench_run_chat_entry;
ALTER TABLE public.intranet_run DROP COLUMN chat_enabled;
ALTER TABLE public.workbench_run DROP COLUMN chat_enabled;
COMMIT;
