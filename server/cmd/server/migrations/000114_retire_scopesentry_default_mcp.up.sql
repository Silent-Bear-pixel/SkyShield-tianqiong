BEGIN;

-- Retire only the original, untouched placeholder. A matching seed timestamp
-- proves that the row was created by the same bootstrap transaction, rather
-- than an administrator creating a server with the same name before seeding.
-- Preserve configured servers and keep the seed marker to prevent resurrection
-- if the previous server binary is started again.
DELETE FROM public.ai_mcp_server AS server
USING public.ai_runtime_seed AS seed
WHERE server.tenant_id = seed.tenant_id
  AND seed.seed_key = 'mcp_default_v1/ScopeSentry'
  AND server.name = 'ScopeSentry'
  AND server.created_at = seed.created_at
  AND server.updated_at = server.created_at
  AND server.transport = 'http'
  AND server.endpoint = ''
  AND server.command = ''
  AND server.args = '[]'::jsonb
  AND NOT server.enabled
  AND NOT server.insecure
  AND COALESCE(octet_length(server.encrypted_headers), 0) = 0
  AND COALESCE(octet_length(server.encrypted_env), 0) = 0
  AND server.tools_cache = '[]'::jsonb
  AND NOT EXISTS (
    SELECT 1 FROM public.ai_mcp_server_agent AS binding
    WHERE binding.tenant_id = server.tenant_id AND binding.server_id = server.id
  );

COMMIT;
