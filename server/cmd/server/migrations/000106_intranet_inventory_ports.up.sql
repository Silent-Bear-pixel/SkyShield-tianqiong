ALTER TABLE public.intranet_project
  ADD COLUMN inventory_ports jsonb
  CHECK (jsonb_typeof(inventory_ports) = 'array' AND jsonb_array_length(inventory_ports) BETWEEN 1 AND 2257);

COMMENT ON COLUMN public.intranet_project.inventory_ports IS
  'Optional port scope for operator-initiated service discovery. A NULL value uses the existing project ports.';
