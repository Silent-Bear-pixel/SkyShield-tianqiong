-- DESTRUCTIVE TEST TEARDOWN ONLY.
BEGIN;
ALTER TABLE public.intranet_project
  DROP COLUMN target_inputs,
  DROP CONSTRAINT intranet_project_cidrs_check,
  ADD CONSTRAINT intranet_project_cidrs_check
    CHECK (jsonb_typeof(cidrs) = 'array' AND jsonb_array_length(cidrs) BETWEEN 1 AND 32);
COMMIT;
