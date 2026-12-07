BEGIN;

-- Explicit product policy: remove all saved task/Agent turn and wall-clock
-- limits. This intentionally includes administrator-saved limits. Do not queue
-- or resume tasks, change outcomes, or erase completed evidence.
ALTER TABLE public.ai_builtin_agent_config ALTER COLUMN run_seconds SET DEFAULT 0;
ALTER TABLE public.ai_custom_agent ALTER COLUMN run_seconds SET DEFAULT 0;

UPDATE public.ai_task
SET max_turns=0,timeout_seconds=0,deadline_at=NULL,budget_paused_at=NULL
WHERE max_turns<>0 OR timeout_seconds<>0 OR deadline_at IS NOT NULL OR budget_paused_at IS NOT NULL;

UPDATE public.ai_agent_setting SET max_turns=0,run_seconds=0
WHERE max_turns<>0 OR run_seconds<>0;
UPDATE public.ai_builtin_agent_config SET max_turns=0,run_seconds=0
WHERE max_turns<>0 OR run_seconds<>0;
UPDATE public.ai_custom_agent SET max_turns=0,run_seconds=0
WHERE max_turns<>0 OR run_seconds<>0;
UPDATE public.ai_agent_wrapup_config SET wrapup_max_turns=0,task_timeout_max_turns=0
WHERE wrapup_max_turns<>0 OR task_timeout_max_turns<>0;

COMMIT;
