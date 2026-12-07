BEGIN;

-- Retire the shipped package, including its files and Agent bindings through
-- their existing ON DELETE CASCADE foreign keys. User-created packages with
-- the same name have no builtin_key and remain administrator-managed.
DELETE FROM public.ai_skill WHERE builtin_key = 'scopesentry';

COMMIT;
