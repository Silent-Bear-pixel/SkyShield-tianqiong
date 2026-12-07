-- DESTRUCTIVE TEST TEARDOWN ONLY. Restore a verified backup for production recovery.
BEGIN;
DELETE FROM public.space_search_snapshot WHERE provider <> 'fofa' OR page > 1000;
DELETE FROM public.space_search_setting WHERE provider <> 'fofa';
ALTER TABLE public.space_search_import RENAME TO fofa_import;
ALTER TABLE public.space_search_snapshot DROP CONSTRAINT space_search_page_check;
ALTER TABLE public.space_search_snapshot ADD CONSTRAINT fofa_search_page_check CHECK (page BETWEEN 1 AND 1000);
ALTER TABLE public.space_search_snapshot DROP COLUMN provider;
ALTER TABLE public.space_search_snapshot RENAME TO fofa_search;
ALTER TABLE public.space_search_setting DROP CONSTRAINT space_search_setting_pkey;
ALTER TABLE public.space_search_setting DROP COLUMN provider;
ALTER TABLE public.space_search_setting ADD CONSTRAINT fofa_setting_pkey PRIMARY KEY (tenant_id);
ALTER TABLE public.space_search_setting RENAME TO fofa_setting;
COMMIT;
