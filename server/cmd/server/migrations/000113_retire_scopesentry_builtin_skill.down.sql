-- DESTRUCTIVE TEST TEARDOWN ONLY.
-- Do not recreate the retired built-in package during schema teardown.
-- Recovery of removed package content requires the deployment backup.
SELECT 1;
