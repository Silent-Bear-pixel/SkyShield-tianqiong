package main

import (
	"context"
	"testing"

	"github.com/google/uuid"
	settingsrepo "github.com/yyhuni/lunafox/server/internal/modules/aisettings/repository"
	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
)

func TestRetireScopeSentryDefaultMCPPostgres(t *testing.T) {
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
	must(db.Exec(`INSERT INTO tenant_membership(tenant_id,user_id,role) VALUES(?,?,'admin') ON CONFLICT DO NOTHING`, assets.DefaultTenantID, admin).Error)
	store := settingsrepo.NewMCPStore(db)
	assertDefaults := func() {
		t.Helper()
		for range 2 {
			must(store.SeedMCPDefaults(ctx))
		}
		items, err := store.ListMCP(ctx, admin)
		must(err)
		browserFound := false
		for _, item := range items {
			if item.Name == "ScopeSentry" {
				t.Fatal("startup recreated retired ScopeSentry MCP")
			}
			if item.Name == "browser" {
				browserFound = item.Transport == "stdio" && item.Command == "npx" && !item.Enabled
			}
		}
		if !browserFound {
			t.Fatal("browser default MCP is missing or changed")
		}
	}
	// A new installation must not seed the retired entry even without a marker.
	assertDefaults()
	migration, err := migrationsFS.ReadFile("migrations/000114_retire_scopesentry_default_mcp.up.sql")
	must(err)
	must(db.Exec(`INSERT INTO ai_runtime_seed(tenant_id,seed_key) VALUES(?,'mcp_default_v1/ScopeSentry')`, assets.DefaultTenantID).Error)
	for _, tc := range []struct {
		name, change string
		preserve     bool
	}{
		{name: "original disabled placeholder"},
		{name: "configured endpoint", change: `UPDATE ai_mcp_server SET endpoint='https://mcp.example.invalid/' WHERE id=?`, preserve: true},
		{name: "saved credentials", change: `UPDATE ai_mcp_server SET encrypted_headers=decode('aabb','hex') WHERE id=?`, preserve: true},
		{name: "enabled server", change: `UPDATE ai_mcp_server SET enabled=true WHERE id=?`, preserve: true},
		{name: "edited placeholder", change: `UPDATE ai_mcp_server SET updated_at=created_at+interval '1 second' WHERE id=?`, preserve: true},
		{name: "independent empty draft", change: `UPDATE ai_mcp_server SET created_at=created_at-interval '1 day',updated_at=updated_at-interval '1 day' WHERE id=?`, preserve: true},
		{name: "bound to an agent", change: `INSERT INTO ai_mcp_server_agent(tenant_id,server_id,agent_key) SELECT tenant_id,id,'pentest' FROM ai_mcp_server WHERE id=?`, preserve: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := uuid.NewString()
			// Reproduce the old seed transaction's shared creation timestamp.
			must(db.Exec(`INSERT INTO ai_mcp_server(id,tenant_id,name,endpoint,enabled,created_by,transport,command,args,created_at,updated_at)
SELECT ?,tenant_id,'ScopeSentry','',false,?,'http','','[]'::jsonb,created_at,created_at
FROM ai_runtime_seed WHERE tenant_id=? AND seed_key='mcp_default_v1/ScopeSentry'`, id, admin, assets.DefaultTenantID).Error)
			if tc.change != "" {
				must(db.Exec(tc.change, id).Error)
			}
			var before, after string
			must(db.Raw(`SELECT row_to_json(s)::text FROM ai_mcp_server s WHERE id=?`, id).Row().Scan(&before))
			for range 2 {
				must(db.Exec(string(migration)).Error)
			}
			var count int
			must(db.Raw(`SELECT count(*) FROM ai_mcp_server WHERE id=?`, id).Row().Scan(&count))
			if tc.preserve {
				if count != 1 {
					t.Fatal("migration removed an administrator-managed MCP")
				}
				must(db.Raw(`SELECT row_to_json(s)::text FROM ai_mcp_server s WHERE id=?`, id).Row().Scan(&after))
				if before != after {
					t.Fatal("migration changed administrator-managed MCP configuration")
				}
				must(store.DeleteMCP(ctx, admin, id))
			} else if count != 0 {
				t.Fatal("original ScopeSentry placeholder survived migration")
			}
		})
	}
	var markerCount int
	must(db.Raw(`SELECT count(*) FROM ai_runtime_seed WHERE tenant_id=? AND seed_key='mcp_default_v1/ScopeSentry'`, assets.DefaultTenantID).Row().Scan(&markerCount))
	if markerCount != 1 {
		t.Fatal("retirement removed the marker that prevents old binaries reseeding")
	}
	assertDefaults()
}
