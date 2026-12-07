-- DESTRUCTIVE TEST TEARDOWN ONLY.
-- Do not recreate an intentionally retired MCP placeholder or discard its
-- seed marker. Recovery of deleted configuration uses the deployment backup.
SELECT 1;
