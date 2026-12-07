BEGIN;

-- An interactive conversation is an explicit creation choice. Ordinary tasks
-- retain their execution, transcripts and findings without entering the chat rail.
ALTER TABLE public.workbench_run ADD COLUMN chat_enabled boolean NOT NULL DEFAULT false;
ALTER TABLE public.intranet_run ADD COLUMN chat_enabled boolean NOT NULL DEFAULT false;

-- Older versions did not record the entry point. Preserve chat-only histories
-- with actual operator messages and no automatic execution or queued task.
-- Ambiguous/background histories remain accessible from their task detail.
UPDATE public.workbench_run r SET chat_enabled=true
FROM public.ai_task t
WHERE t.id=r.task_id AND t.lease_epoch=0 AND NOT t.queued
  AND EXISTS(SELECT 1 FROM tianqiong_ai.activity a
    WHERE a.exploration_id=t.exploration_id AND a.worker='mainagent' AND a.kind='human_message');
UPDATE public.intranet_run r SET chat_enabled=true
FROM public.ai_task t
WHERE t.id=r.task_id AND t.lease_epoch=0 AND NOT t.queued
  AND EXISTS(SELECT 1 FROM tianqiong_ai.activity a
    WHERE a.exploration_id=t.exploration_id AND a.worker='mainagent' AND a.kind='human_message');

CREATE INDEX workbench_run_chat_entry ON public.workbench_run(task_id DESC)
  WHERE chat_enabled AND chat_deleted_at IS NULL;
CREATE INDEX intranet_run_chat_entry ON public.intranet_run(task_id DESC)
  WHERE chat_enabled AND chat_deleted_at IS NULL;
COMMIT;
