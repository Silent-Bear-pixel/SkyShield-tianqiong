-- DESTRUCTIVE TEST TEARDOWN ONLY.
BEGIN;
ALTER TABLE public.intranet_project
  DROP CONSTRAINT intranet_project_target_inputs_check,
  ADD CONSTRAINT intranet_project_target_inputs_check
    CHECK (jsonb_typeof(target_inputs) = 'array' AND jsonb_array_length(target_inputs) BETWEEN 1 AND 32),
  DROP CONSTRAINT intranet_project_cidrs_check,
  ADD CONSTRAINT intranet_project_cidrs_check
    CHECK (jsonb_typeof(cidrs) = 'array' AND jsonb_array_length(cidrs) BETWEEN 1 AND 4096);
COMMIT;
