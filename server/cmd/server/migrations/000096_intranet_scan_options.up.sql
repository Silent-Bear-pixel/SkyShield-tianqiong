ALTER TABLE intranet_scan ADD COLUMN options JSONB NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(options) = 'object');
COMMENT ON COLUMN intranet_scan.options IS 'Immutable per-scan service selection and AI-requested assessment capabilities';
