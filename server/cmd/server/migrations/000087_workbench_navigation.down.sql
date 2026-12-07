-- DESTRUCTIVE TEST TEARDOWN ONLY.
BEGIN;
DROP INDEX public.ai_task_workbench_page;
COMMENT ON COLUMN public.ai_task.workbench_kind IS NULL;
COMMIT;
