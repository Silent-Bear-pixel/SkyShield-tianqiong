-- DESTRUCTIVE TEST TEARDOWN ONLY.
BEGIN;
DROP TRIGGER ai_task_pause_budget ON public.ai_task;
DROP FUNCTION public.tq_ai_task_pause_budget();
ALTER TABLE public.ai_task DROP COLUMN budget_paused_at;
COMMIT;
