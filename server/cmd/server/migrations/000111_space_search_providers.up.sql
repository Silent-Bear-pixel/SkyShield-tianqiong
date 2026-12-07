BEGIN;
ALTER TABLE public.fofa_setting RENAME TO space_search_setting;
ALTER TABLE public.space_search_setting ADD COLUMN provider TEXT NOT NULL DEFAULT 'fofa' CHECK (provider IN ('fofa','hunter','shodan'));
ALTER TABLE public.space_search_setting DROP CONSTRAINT fofa_setting_pkey;
ALTER TABLE public.space_search_setting ADD PRIMARY KEY (tenant_id,provider);

ALTER TABLE public.fofa_search RENAME TO space_search_snapshot;
ALTER TABLE public.space_search_snapshot ADD COLUMN provider TEXT NOT NULL DEFAULT 'fofa' CHECK (provider IN ('fofa','hunter','shodan'));
ALTER TABLE public.space_search_snapshot DROP CONSTRAINT fofa_search_page_check;
ALTER TABLE public.space_search_snapshot ADD CONSTRAINT space_search_page_check CHECK (page >= 1);
ALTER TABLE public.fofa_import RENAME TO space_search_import;
COMMIT;
