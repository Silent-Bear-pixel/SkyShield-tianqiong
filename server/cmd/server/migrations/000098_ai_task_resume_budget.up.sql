BEGIN;

-- A suspended deadline preserves the remaining execution time. Its clock is
-- restarted only when the next execution is stamped, not while it is queued.
ALTER TABLE public.ai_task ADD COLUMN budget_paused_at TIMESTAMPTZ;
UPDATE public.ai_task SET budget_paused_at=COALESCE(completed_at,updated_at)
WHERE status IN ('paused','failed') AND first_run_at IS NOT NULL AND deadline_at IS NOT NULL;

CREATE FUNCTION public.tq_ai_task_pause_budget() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.deadline_at IS NULL OR NEW.status IN ('done','timeout','stopped') THEN
    NEW.budget_paused_at:=NULL;
  ELSIF NEW.status IN ('paused','failed') AND NEW.budget_paused_at IS NULL THEN
    -- Recovering an expired execution freezes at the last valid lease, not
    -- when the server eventually restarts. All task pause paths share this.
    NEW.budget_paused_at:=CASE
      WHEN OLD.status='running' AND OLD.lease_until IS NOT NULL
      THEN LEAST(clock_timestamp(),OLD.lease_until)
      ELSE clock_timestamp() END;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER ai_task_pause_budget BEFORE UPDATE OF status,deadline_at ON public.ai_task
FOR EACH ROW EXECUTE FUNCTION public.tq_ai_task_pause_budget();

COMMIT;
