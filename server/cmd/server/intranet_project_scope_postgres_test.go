package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/auth"
	wiring "github.com/yyhuni/lunafox/server/internal/bootstrap/wiring/intranet"
	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
	"github.com/yyhuni/lunafox/server/internal/modules/intranet/handler"
	"github.com/yyhuni/lunafox/server/internal/modules/intranet/router"
)

func TestIntranetProjectScopePostgres(t *testing.T) {
	db, _ := openIntranetTestDB(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var owner, other, org int
	must(db.Raw(`INSERT INTO auth_user(username,password) VALUES(?,'unused') RETURNING id`, uuid.NewString()).Row().Scan(&owner))
	must(db.Raw(`INSERT INTO auth_user(username,password) VALUES(?,'unused') RETURNING id`, uuid.NewString()).Row().Scan(&other))
	must(db.Raw(`INSERT INTO organization(name) VALUES(?) RETURNING id`, uuid.NewString()).Row().Scan(&org))
	ctx := context.Background()
	store := wiring.NewIntranetStoreAdapter(db)
	facade := &app.Facade{Store: store, Scanner: intranetTestScanner{}}
	p, err := facade.CreateProject(ctx, owner, app.CreateProject{DisplayName: "项目范围", OrganizationID: org, CIDRs: []string{"192.0.2.1"}, Ports: []int{80}})
	must(err)

	actor := owner
	engine := gin.New()
	group := engine.Group("/v1", func(c *gin.Context) { c.Set("userClaims", &auth.Claims{UserID: actor}) })
	router.RegisterIntranetRoutes(group, &handler.Handler{App: facade})
	save := func(change app.UpdateProjectScope, want int) {
		t.Helper()
		body, err := json.Marshal(change)
		must(err)
		req := httptest.NewRequest(http.MethodPut, "/v1/intranetProjects/"+p.ID+"/scope", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		engine.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("save scope: got %d, want %d: %s", res.Code, want, res.Body.String())
		}
	}
	change := app.UpdateProjectScope{Previous: p.Scope(), ProjectScope: app.ProjectScope{
		CIDRs: []string{"192.0.2.6/30", "192.0.2.10"}, Ports: []int{443, 80, 80},
	}}
	actor = other
	save(change, http.StatusNotFound)
	actor = owner
	var role string
	must(db.Raw(`SELECT role FROM tenant_membership WHERE user_id=?`, owner).Row().Scan(&role))
	must(db.Exec(`UPDATE tenant_membership SET role='viewer' WHERE user_id=?`, owner).Error)
	view, err := store.GetProject(ctx, owner, p.ID, false)
	must(err)
	if view.CanEditScope {
		t.Fatal("read-only member advertised as a scope editor")
	}
	save(change, http.StatusNotFound)
	must(db.Exec(`UPDATE tenant_membership SET role=? WHERE user_id=?`, role, owner).Error)
	save(app.UpdateProjectScope{Previous: p.Scope(), ProjectScope: app.ProjectScope{CIDRs: []string{"bad address"}, Ports: []int{80}}}, http.StatusBadRequest)
	save(app.UpdateProjectScope{Previous: p.Scope(), ProjectScope: app.ProjectScope{CIDRs: p.Networks()}}, http.StatusBadRequest)

	scan, err := facade.CreateScan(ctx, owner, p.ID, app.CreateScan{RequestID: uuid.NewString(), Mode: "discovery"})
	must(err)
	save(change, http.StatusConflict)
	_, err = store.CancelScan(ctx, owner, p.ID, scan.ID)
	must(err)
	save(change, http.StatusOK)
	save(change, http.StatusOK) // retry of an acknowledged save
	stale := change
	stale.Ports = []int{8443}
	save(stale, http.StatusConflict)

	projects, _, err := store.ListProjects(ctx, owner, org, 1, 20)
	must(err)
	want := app.ProjectScope{CIDRs: []string{"192.0.2.10/32", "192.0.2.4/30"}, Ports: []int{80, 443}}
	if len(projects) != 1 || !projects[0].CanEditScope || !want.Equal(projects[0].Scope()) {
		t.Fatalf("saved scope missing from project list: %+v", projects)
	}
	// Simulate a save between request validation and acquiring the scan enqueue lock.
	_, err = store.CreateScan(ctx, owner, *p, app.CreateScan{RequestID: uuid.NewString(), Mode: "discovery", Targets: []string{"192.0.2.1"}, Ports: []int{80}})
	if !errors.Is(err, app.ErrScopeChanged) {
		t.Fatalf("queued work with a stale scope: %v", err)
	}
	previousScan, err := store.GetScan(ctx, owner, p.ID, scan.ID)
	must(err)
	var targets []string
	must(json.Unmarshal(previousScan.Targets, &targets))
	if !slices.Equal(targets, []string{"192.0.2.1"}) || previousScan.Status != "cancelled" {
		t.Fatalf("historical scan changed: %+v", previousScan)
	}
	next, err := facade.CreateScan(ctx, owner, p.ID, app.CreateScan{RequestID: uuid.NewString(), Mode: "discovery"})
	must(err)
	must(json.Unmarshal(next.Targets, &targets))
	var ports []int
	must(json.Unmarshal(next.Ports, &ports))
	if !slices.Equal(targets, []string{"192.0.2.10", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7"}) || !slices.Equal(ports, want.Ports) {
		t.Fatalf("new request used the wrong scope: %v %v", targets, ports)
	}
	_, err = store.CancelScan(ctx, owner, p.ID, next.ID)
	must(err)

	// Both connections can serve the same SID. A cache from one must never appear under the other.
	const tenant = "00000000-0000-0000-0000-000000000001"
	const sid = "S-1-5-21-7-8-9"
	first, second := uuid.NewString(), uuid.NewString()
	for _, id := range []string{first, second} {
		must(db.Exec(`INSERT INTO ai_mcp_server(id,tenant_id,name,endpoint,enabled,created_by) VALUES(?,?,?,'https://example.invalid',true,?)`, id, tenant, id, owner).Error)
		must(db.Exec(`INSERT INTO ai_mcp_server_agent(tenant_id,server_id,agent_key) VALUES(?,?,'internal_pentest')`, tenant, id).Error)
	}
	facade.Scanner = intranetTestScanner{connections: []app.BloodhoundConnection{{ID: first}, {ID: second}}}
	settingsChange := func(base *app.Project, settings app.ProjectSettings) app.UpdateProjectScope {
		previous := base.Settings()
		return app.UpdateProjectScope{Previous: base.Scope(), ProjectScope: base.Scope(), Settings: &settings, PreviousSettings: &previous}
	}
	reload := func() *app.Project {
		current, err := store.GetProject(ctx, owner, p.ID, false)
		must(err)
		return current
	}
	graphSize := func(want int) {
		t.Helper()
		graph, err := store.Directory(ctx, owner, p.ID)
		must(err)
		if len(graph.Nodes) != want {
			t.Fatalf("expected %d nodes for the current binding, got %d", want, len(graph.Nodes))
		}
	}
	base := reload()
	original := app.ProjectSettings{Description: "原始备注", BloodhoundMCPID: first, DomainSID: sid}
	save(settingsChange(base, app.ProjectSettings{BloodhoundMCPID: first}), http.StatusBadRequest)
	save(settingsChange(base, app.ProjectSettings{BloodhoundMCPID: uuid.NewString(), DomainSID: sid}), http.StatusConflict)
	save(settingsChange(base, original), http.StatusOK)
	bound := reload()
	if bound.Settings() != original {
		t.Fatalf("saved project settings differ: %+v", bound.Settings())
	}
	save(settingsChange(base, app.ProjectSettings{Description: "过期编辑"}), http.StatusConflict)
	legacy := app.UpdateProjectScope{Previous: bound.Scope(), ProjectScope: bound.Scope()}
	legacy.Ports = []int{443, 8000, 8001}
	save(legacy, http.StatusOK)
	bound = reload()
	if bound.Settings() != original || !slices.Equal(bound.PortNumbers(), legacy.Ports) {
		t.Fatal("legacy scope-only edit lost settings")
	}
	_, err = facade.CreateProject(ctx, owner, app.CreateProject{DisplayName: "重复域", OrganizationID: org, CIDRs: []string{"192.0.2.1"}, BloodhoundMCPID: first, DomainSID: sid})
	if !errors.Is(err, app.ErrDomainBound) {
		t.Fatalf("expected binding uniqueness conflict, got %v", err)
	}
	must(db.Exec(`INSERT INTO intranet_directory_snapshot(project_id,scan_id,domain_sid,graph) VALUES(?,?,?,?::jsonb)`, p.ID, scan.ID, sid, `{"nodes":[{"id":"fixture"}],"edges":[]}`).Error)
	graphSize(1)
	pending, err := facade.CreateScan(ctx, owner, p.ID, app.CreateScan{RequestID: uuid.NewString(), Mode: "bloodhound"})
	must(err)
	otherBinding := app.ProjectSettings{Description: "修改的备注", BloodhoundMCPID: second, DomainSID: sid}
	save(settingsChange(bound, otherBinding), http.StatusConflict)
	newNotes := original
	newNotes.Description = strings.Repeat("测", 4000)
	save(settingsChange(bound, newNotes), http.StatusOK)
	longNotes := newNotes
	longNotes.Description = strings.Repeat("试", 4000)
	save(settingsChange(reload(), longNotes), http.StatusOK)
	longNotes.Description += "超"
	save(settingsChange(reload(), longNotes), http.StatusBadRequest)
	_, err = store.CancelScan(ctx, owner, p.ID, pending.ID)
	must(err)
	rebind := settingsChange(reload(), otherBinding)
	save(rebind, http.StatusOK)
	save(rebind, http.StatusOK)
	graphSize(0)
	_, err = store.CreateScan(ctx, owner, *bound, app.CreateScan{RequestID: uuid.NewString(), Mode: "bloodhound"})
	if !errors.Is(err, app.ErrScopeChanged) {
		t.Fatalf("stale directory binding accepted: %v", err)
	}
	save(settingsChange(reload(), original), http.StatusOK)
	graphSize(1)
	save(settingsChange(reload(), app.ProjectSettings{}), http.StatusOK)
	graphSize(0)
	if got := reload().Settings(); got != (app.ProjectSettings{}) {
		t.Fatalf("cleared settings not persisted: %+v", got)
	}
}
