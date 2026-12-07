BEGIN;
ALTER TABLE public.intranet_project
  DROP CONSTRAINT intranet_project_inventory_ports_check,
  ADD CONSTRAINT intranet_project_inventory_ports_check
    CHECK (jsonb_typeof(inventory_ports) = 'array' AND jsonb_array_length(inventory_ports) BETWEEN 1 AND 65535);
COMMIT;
