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

func TestAIUnlimitedExecutionMigrationPostgres(t *testing.T) {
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
		if !strings.HasSuffix(entry.Name(), ".up.sql") || entry.Name() >= "000099" {
			continue
		}
		body, err := migrationsFS.ReadFile("migrations/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		exec(string(body))
	}
	var user int
	if err = db.QueryRowContext(ctx, `INSERT INTO auth_user(username,password,is_superuser) VALUES('unlimited-admin','unused',TRUE) RETURNING id`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	tenant := assets.DefaultTenantID
	exec(`INSERT INTO tenant_membership(tenant_id,user_id,role) VALUES($1,$2,'admin') ON CONFLICT DO NOTHING`, tenant, user)
	for _, status := range []string{"created", "paused", "timeout"} {
		exec(`WITH e AS (INSERT INTO tianqiong_ai.explorations(goal) VALUES('saved audit evidence') RETURNING id)
		INSERT INTO ai_task(tenant_id,owner_user_id,name,goal,exploration_id,status,queued,max_turns,timeout_seconds,active_run,first_run_at,deadline_at,budget_paused_at,error_message)
		SELECT $1,$2,$3,'audit',e.id,$3,FALSE,80,3600,gen_random_uuid(),now()-interval '1 hour',now(),now(),'original outcome' FROM e`, tenant, user, status)
	}
	exec(`INSERT INTO ai_agent_setting(tenant_id,agent_key,enabled,max_turns,run_seconds,additional_prompt,updated_by) VALUES($1,'worker',FALSE,80,1200,'keep prompt',$2)`, tenant, user)
	exec(`INSERT INTO ai_builtin_agent_config(tenant_id,agent_key,enabled,max_turns,run_seconds,prompt_template,updated_by) VALUES($1,'planner',FALSE,80,1200,'keep prompt',$2)`, tenant, user)
	exec(`INSERT INTO ai_custom_agent(tenant_id,agent_key,display_name,description,system_prompt,enabled,max_turns,run_seconds,created_by,updated_by) VALUES($1,'custom_fixture','custom','fixture','keep prompt',FALSE,80,2400,$2,$2)`, tenant, user)
	exec(`INSERT INTO ai_agent_wrapup_config(tenant_id,agent_key,wrapup_prompt,wrapup_max_turns,task_timeout_max_turns,updated_by) VALUES($1,'worker','keep prompt',10,10,$2)`, tenant, user)
	body, err := migrationsFS.ReadFile("migrations/000099_ai_unlimited_execution.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	exec(string(body))
	var tasks int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM ai_task WHERE max_turns=0 AND timeout_seconds=0 AND deadline_at IS NULL AND budget_paused_at IS NULL AND NOT queued AND name=status AND error_message='original outcome'`).Scan(&tasks); err != nil || tasks != 3 {
		t.Fatalf("lost task state or retained deadline: %d %v", tasks, err)
	}
	for _, query := range []string{
		`SELECT NOT enabled AND max_turns=0 AND run_seconds=0 AND additional_prompt='keep prompt' FROM ai_agent_setting WHERE agent_key='worker'`,
		`SELECT NOT enabled AND max_turns=0 AND run_seconds=0 AND prompt_template='keep prompt' FROM ai_builtin_agent_config WHERE agent_key='planner'`,
		`SELECT NOT enabled AND max_turns=0 AND run_seconds=0 AND system_prompt='keep prompt' FROM ai_custom_agent WHERE agent_key='custom_fixture'`,
		`SELECT wrapup_max_turns=0 AND task_timeout_max_turns=0 AND wrapup_prompt='keep prompt' FROM ai_agent_wrapup_config WHERE agent_key='worker'`,
	} {
		var ok bool
		if err = db.QueryRowContext(ctx, query).Scan(&ok); err != nil || !ok {
			t.Fatalf("limits or unrelated settings changed: %v %v", ok, err)
		}
	}
}
