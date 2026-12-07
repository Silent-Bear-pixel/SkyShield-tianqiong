BEGIN;
-- The conversation entry has its own lifecycle. Project evidence and audit
-- tasks survive removing a conversation from the shared AI workbench.
ALTER TABLE public.workbench_run ADD COLUMN chat_deleted_at timestamptz;
CREATE INDEX workbench_run_visible_chat ON public.workbench_run(task_id DESC) WHERE chat_deleted_at IS NULL;
COMMIT;
