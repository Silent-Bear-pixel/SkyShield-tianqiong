BEGIN;
ALTER TABLE public.intranet_project
  DROP CONSTRAINT intranet_project_target_inputs_check,
  ADD CONSTRAINT intranet_project_target_inputs_check
    CHECK (jsonb_typeof(target_inputs) = 'array' AND jsonb_array_length(target_inputs) > 0),
  DROP CONSTRAINT intranet_project_cidrs_check,
  ADD CONSTRAINT intranet_project_cidrs_check
    CHECK (jsonb_typeof(cidrs) = 'array' AND jsonb_array_length(cidrs) > 0);
COMMIT;
