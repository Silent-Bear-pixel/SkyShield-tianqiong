package main

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
)

func TestRetireScreenRecordingPreservesEvidenceAndOtherTools(t *testing.T) {
	dsn := os.Getenv(emptyPostgresMigrationTestDSNEnv)
	if dsn == "" {
		t.Skip("isolated PostgreSQL DSN not configured")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	var name string
	if err = db.QueryRowContext(ctx, "SELECT current_database()").Scan(&name); err != nil || !strings.HasPrefix(name, "lunafox_migration_test_") {
		t.Fatalf("refusing non-test database %q: %v", name, err)
	}
	if countPublicTables(t, ctx, db, false) != 0 {
		t.Fatal("isolated database must start empty")
	}
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".up.sql") || entry.Name() >= "000104" {
			continue
		}
		body, err := migrationsFS.ReadFile("migrations/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		exec(string(body))
	}
	var user int
	if err = db.QueryRowContext(ctx, `INSERT INTO auth_user(username,password,is_superuser) VALUES('retirement-fixture','unused',TRUE) RETURNING id`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	tenant := assets.DefaultTenantID
	exec(`INSERT INTO ai_tool_catalog(tenant_id,key,system,description,agents) VALUES
 ($1,'recording_evidence',TRUE,'old screen recorder','["firmware_audit","pentest"]'),
 ($1,'report_finding',TRUE,'keep description','["worker"]')`, tenant)
	exec(`INSERT INTO ai_tool_catalog(tenant_id,key,system,kind,description,exec) VALUES
 ($1,'custom_probe',FALSE,'script','keep custom configuration','{"script":"fixture"}')`, tenant)
	exec(`INSERT INTO evidence_recording(id,tenant_id,owner_user_id,source_kind,source_id,scope_id,request_id,request_hash,title,snapshot,capture,status,sha256)
 VALUES('10400000-0000-4000-8000-000000000001',$1,$2,'firmware','historical-finding','historical-run',gen_random_uuid(),'fixture-hash','historical recording','{"report":"saved report","evidence":"original packet"}','import','ready','saved-file-hash')`, tenant, user)
	exec(`INSERT INTO evidence_recording_mark(id,recording_id,source_kind,source_id,offset_ms,label)
 VALUES(gen_random_uuid(),'10400000-0000-4000-8000-000000000001','firmware','historical-finding',250,'saved mark')`)
	exec(`INSERT INTO evidence_recording_chunk(recording_id,ordinal,size,sha256)
 VALUES('10400000-0000-4000-8000-000000000001',0,123,'saved-chunk-hash')`)
	queries := []string{
		`SELECT jsonb_agg(to_jsonb(t) ORDER BY key)::text FROM ai_tool_catalog t WHERE key<>'recording_evidence'`,
		`SELECT to_jsonb(t)::text FROM evidence_recording t`,
		`SELECT to_jsonb(t)::text FROM evidence_recording_mark t`,
		`SELECT to_jsonb(t)::text FROM evidence_recording_chunk t`,
	}
	snapshot := func(query string) string {
		t.Helper()
		var value string
		if err := db.QueryRowContext(ctx, query).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := make([]string, len(queries))
	for i, query := range queries {
		before[i] = snapshot(query)
	}
	body, err := migrationsFS.ReadFile("migrations/000104_retire_screen_recording.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	exec(string(body))
	if got := snapshot(`SELECT count(*)::text FROM ai_tool_catalog WHERE key='recording_evidence'`); got != "0" {
		t.Fatal("retired builtin tool remains visible")
	}
	for i, query := range queries {
		if snapshot(query) != before[i] {
			t.Fatalf("retirement changed unrelated settings or historical evidence: %s", query)
		}
	}
	// A user-owned tool with the same key is outside this retirement's scope.
	exec(`INSERT INTO ai_tool_catalog(tenant_id,key,system,kind,description) VALUES($1,'recording_evidence',FALSE,'script','user-owned')`, tenant)
	exec(string(body))
	if got := snapshot(`SELECT description FROM ai_tool_catalog WHERE key='recording_evidence'`); got != "user-owned" {
		t.Fatal("retirement changed a user-owned tool")
	}
}
