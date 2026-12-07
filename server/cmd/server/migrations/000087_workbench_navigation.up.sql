BEGIN;
-- Workbench lists are scoped before cursor pagination, including pinned tasks.
CREATE INDEX ai_task_workbench_page ON public.ai_task
 (tenant_id,owner_user_id,workbench_kind,pinned_at DESC NULLS LAST,id DESC)
 WHERE deleted_at IS NULL;
COMMENT ON COLUMN public.ai_task.workbench_kind IS
 'Owns the workbench task list, independent MainAgent conversations and tool execution records. Code conversations retain the workbench_run source binding.';
COMMIT;
