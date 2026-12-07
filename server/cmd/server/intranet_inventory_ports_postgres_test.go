package main

import (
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

func TestIntranetProjectScopePostgresInventoryDefaults(t *testing.T) {
	db, _ := openIntranetTestDB(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var owner, org int
	must(db.Raw(`INSERT INTO auth_user(username,password) VALUES(?,'unused') RETURNING id`, uuid.NewString()).Row().Scan(&owner))
	must(db.Raw(`INSERT INTO organization(name) VALUES(?) RETURNING id`, uuid.NewString()).Row().Scan(&org))
	store := wiring.NewIntranetStoreAdapter(db)
	f := &app.Facade{Store: store, Scanner: intranetTestScanner{}}
	engine := gin.New()
	group := engine.Group("/v1", func(c *gin.Context) { c.Set("userClaims", &auth.Claims{UserID: owner}) })
	router.RegisterIntranetRoutes(group, &handler.Handler{App: f})
	input := app.CreateProject{DisplayName: "默认盘点", OrganizationID: org, CIDRs: []string{"192.0.2.1"}}
	body, err := json.Marshal(input)
	must(err)
	req := httptest.NewRequest(http.MethodPost, "/v1/intranetProjects", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, req)
	if response.Code != http.StatusCreated {
		t.Fatalf("project creation returned %d: %s", response.Code, response.Body.String())
	}
	var created app.Project
	must(json.Unmarshal(response.Body.Bytes(), &created))
	defaults, err := app.NormalizePorts(nil)
	must(err)
	if len(defaults) != 2029 || !slices.Equal(created.PortNumbers(), defaults) {
		t.Fatal("blank ports did not return the complete default inventory")
	}
	project, err := store.GetProject(ctx, owner, created.ID, false)
	must(err)
	if !slices.Equal(project.PortNumbers(), defaults) || !slices.Equal(project.ForTask().PortNumbers(), app.DefaultTaskPorts()) {
		t.Fatal("incorrect persisted discovery or task scope")
	}
	for _, tc := range []struct {
		mode string
		want []int
	}{{"discovery", defaults}, {"assessment", app.DefaultTaskPorts()}} {
		scan, err := f.CreateScan(ctx, owner, created.ID, app.CreateScan{RequestID: uuid.NewString(), Mode: tc.mode})
		must(err)
		var stored []int
		must(json.Unmarshal(scan.Ports, &stored))
		if !slices.Equal(stored, tc.want) {
			t.Fatalf("%s queued with the wrong ports: %d", tc.mode, len(stored))
		}
		_, err = store.CancelScan(ctx, owner, created.ID, scan.ID)
		must(err)
	}
	taskID := int64(1)
	for _, tc := range []app.CreateScan{
		{Mode: "discovery", TaskID: &taskID}, {Mode: "assessment", TaskID: &taskID}, {Mode: "assessment"},
	} {
		tc.Ports, tc.RequestID = []int{9001}, uuid.NewString()
		if _, err := f.CreateScan(ctx, owner, created.ID, tc); !errors.Is(err, app.ErrInvalid) {
			t.Fatalf("an inventory-only port was accepted by %s (task %v): %v", tc.Mode, tc.TaskID, err)
		}
	}
	savePorts := func(p *app.Project, ports []int) *app.Project {
		t.Helper()
		updated, err := f.UpdateProjectScope(ctx, owner, p.ID, app.UpdateProjectScope{
			Previous: p.Scope(), ProjectScope: app.ProjectScope{CIDRs: p.Networks(), Ports: ports},
		})
		must(err)
		return updated
	}
	narrowed := savePorts(project, []int{9001})
	if !slices.Equal(narrowed.PortNumbers(), []int{9001}) || len(narrowed.ForTask().PortNumbers()) != 0 {
		t.Fatal("narrowing a dedicated inventory granted a task port")
	}
	_, err = f.CreateScan(ctx, owner, created.ID, app.CreateScan{RequestID: uuid.NewString(), Mode: "assessment"})
	if !errors.Is(err, app.ErrInvalid) {
		t.Fatal("empty assessment scope acquired default ports", err)
	}

	input.Ports = []int{7999}
	legacy, err := f.CreateProject(ctx, owner, input)
	must(err)
	if !slices.Equal(legacy.PortNumbers(), input.Ports) || len(legacy.BasePorts) != 0 {
		t.Fatal("an explicit small project scope was expanded")
	}
	wide := savePorts(legacy, append(slices.Clone(defaults), 7999))
	if len(wide.PortNumbers()) != 2030 || !slices.Equal(wide.ForTask().PortNumbers(), input.Ports) {
		t.Fatal("extending the inventory changed the original explicit grant")
	}

	// Exercise the HTTP body limits with the complete port range, including
	// both copies sent by the edit form for optimistic concurrency checking.
	request := func(method, path string, input any, status int) []byte {
		t.Helper()
		body, err := json.Marshal(input)
		must(err)
		req := httptest.NewRequest(method, path, strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, req)
		if response.Code != status {
			t.Fatalf("%s %s returned %d: %s", method, path, response.Code, response.Body.String())
		}
		return response.Body.Bytes()
	}
	allPorts := make([]int, 65535)
	for i := range allPorts {
		allPorts[i] = i + 1
	}
	input.Ports = allPorts
	var full app.Project
	must(json.Unmarshal(request(http.MethodPost, "/v1/intranetProjects", input, http.StatusCreated), &full))
	if !slices.Equal(full.PortNumbers(), allPorts) {
		t.Fatal("creating a full-port project lost ports")
	}
	previousSettings := full.Settings()
	settings := previousSettings
	settings.Description = "全端口范围备注"
	change := app.UpdateProjectScope{
		Previous: full.Scope(), ProjectScope: full.Scope(), PreviousSettings: &previousSettings, Settings: &settings,
	}
	scopeURL := "/v1/intranetProjects/" + full.ID + "/scope"
	request(http.MethodPut, scopeURL, change, http.StatusOK)
	request(http.MethodPut, scopeURL, change, http.StatusOK)
	reloaded, err := store.GetProject(ctx, owner, full.ID, false)
	must(err)
	if !slices.Equal(reloaded.PortNumbers(), allPorts) || reloaded.Description != settings.Description {
		t.Fatal("editing a full-port project lost its scope or settings")
	}
	var fullScan app.Scan
	scanURL := "/v1/intranetProjects/" + full.ID + "/scans"
	scanInput := app.CreateScan{RequestID: uuid.NewString(), Mode: "discovery", Ports: allPorts}
	must(json.Unmarshal(request(http.MethodPost, scanURL, scanInput, http.StatusCreated), &fullScan))
	var queuedPorts []int
	must(json.Unmarshal(fullScan.Ports, &queuedPorts))
	if !slices.Equal(queuedPorts, allPorts) {
		t.Fatal("queued discovery lost ports from its snapshot")
	}
	_, err = store.CancelScan(ctx, owner, full.ID, fullScan.ID)
	must(err)
	change.Previous, change.Ports = reloaded.Scope(), []int{65535}
	change.PreviousSettings = &settings
	request(http.MethodPut, scopeURL, change, http.StatusOK)
	reloaded, err = store.GetProject(ctx, owner, full.ID, false)
	must(err)
	if !slices.Equal(reloaded.PortNumbers(), []int{65535}) {
		t.Fatal("narrowing a full-port project did not save")
	}
	change.Previous, change.Ports = reloaded.Scope(), allPorts
	request(http.MethodPut, scopeURL, change, http.StatusOK)
	reloaded, err = store.GetProject(ctx, owner, full.ID, false)
	must(err)
	if !slices.Equal(reloaded.PortNumbers(), allPorts) {
		t.Fatal("expanding a project to all ports did not save")
	}
}
