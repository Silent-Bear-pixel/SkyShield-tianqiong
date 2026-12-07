BEGIN;
ALTER TABLE public.intranet_project
  ADD COLUMN target_inputs jsonb
    CHECK (jsonb_typeof(target_inputs) = 'array' AND jsonb_array_length(target_inputs) BETWEEN 1 AND 32),
  DROP CONSTRAINT intranet_project_cidrs_check,
  ADD CONSTRAINT intranet_project_cidrs_check
    CHECK (jsonb_typeof(cidrs) = 'array' AND jsonb_array_length(cidrs) BETWEEN 1 AND 4096);
COMMENT ON COLUMN public.intranet_project.target_inputs IS
  'Operator-entered IPs, CIDRs and DNS names. cidrs holds their saved IP scope. NULL uses the existing cidrs.';
COMMIT;
