package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	settingsrepo "github.com/yyhuni/lunafox/server/internal/modules/aisettings/repository"
	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
)

func TestRetireScopeSentryBuiltinSkillPostgres(t *testing.T) {
	db, _ := openIntranetTestDB(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var admin int
	must(db.Raw(`INSERT INTO auth_user(username,password,is_superuser,is_active) VALUES(?,'unused',true,true) RETURNING id`, uuid.NewString()).Row().Scan(&admin))
	builtinID, customID := uuid.NewString(), uuid.NewString()
	must(db.Exec(`INSERT INTO ai_skill(id,tenant_id,name,description,instructions,enabled,created_by,builtin_key)
VALUES(?,?,'renamed-scopesentry','shipped','shipped content',true,?,'scopesentry'),
      (?,?,'scopesentry','custom','administrator content',true,?,NULL)`,
		builtinID, assets.DefaultTenantID, admin, customID, assets.DefaultTenantID, admin).Error)
	must(db.Exec(`INSERT INTO ai_skill_file(tenant_id,skill_id,path,content) VALUES(?,?,'SKILL.md',?)`, assets.DefaultTenantID, builtinID, []byte("shipped content")).Error)
	must(db.Exec(`INSERT INTO ai_skill_agent(tenant_id,skill_id,agent_key) VALUES(?,?,'auto')`, assets.DefaultTenantID, builtinID).Error)
	migration, err := migrationsFS.ReadFile("migrations/000113_retire_scopesentry_builtin_skill.up.sql")
	must(err)
	for range 2 {
		must(db.Exec(string(migration)).Error)
	}
	for _, table := range []string{"ai_skill", "ai_skill_file", "ai_skill_agent"} {
		column := "skill_id"
		if table == "ai_skill" {
			column = "id"
		}
		var count int
		must(db.Raw("SELECT count(*) FROM "+table+" WHERE "+column+"=?", builtinID).Row().Scan(&count))
		if count != 0 {
			t.Fatalf("retired built-in rows remain in %s: %d", table, count)
		}
	}
	var instructions string
	must(db.Raw(`SELECT instructions FROM ai_skill WHERE id=? AND builtin_key IS NULL`, customID).Row().Scan(&instructions))
	if instructions != "administrator content" {
		t.Fatal("custom skill with the same name was changed")
	}
	source, err := filepath.Abs("../../../resources/skills")
	must(err)
	store := settingsrepo.NewSkillStore(db, source)
	for range 2 {
		must(store.SeedBuiltinSkills(ctx))
	}
	var count int
	must(db.Raw(`SELECT count(*) FROM ai_skill WHERE builtin_key='scopesentry'`).Row().Scan(&count))
	if count != 0 {
		t.Fatal("startup recreated retired ScopeSentry")
	}
	must(db.Raw(`SELECT count(*) FROM ai_skill WHERE builtin_key IN ('api-recon','playwright-cli','info-gath')`).Row().Scan(&count))
	if count != 3 {
		t.Fatalf("other built-in skills were not seeded: %d", count)
	}
}
