package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/auth"
	wiring "github.com/yyhuni/lunafox/server/internal/bootstrap/wiring/intranet"
	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
	"github.com/yyhuni/lunafox/server/internal/modules/intranet/handler"
	"github.com/yyhuni/lunafox/server/internal/modules/intranet/router"
)

func TestIntranetProjectScopePostgresTargetInputs(t *testing.T) {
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
	dnsCalls := 0
	dnsUnavailable := false
	f := &app.Facade{Store: store, Scanner: intranetTestScanner{}, LookupNetIP: func(context.Context, string, string) ([]netip.Addr, error) {
		dnsCalls++
		if dnsUnavailable {
			return nil, errors.New("fixture DNS unavailable")
		}
		addresses := make([]netip.Addr, 40)
		for i := range addresses {
			addresses[i] = netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 20)})
		}
		return addresses, nil
	}}
	engine := gin.New()
	group := engine.Group("/v1", func(c *gin.Context) { c.Set("userClaims", &auth.Claims{UserID: owner}) })
	router.RegisterIntranetRoutes(group, &handler.Handler{App: f})
	request := func(method, path string, input any, status int) []byte {
		t.Helper()
		body, err := json.Marshal(input)
		must(err)
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, req)
		if response.Code != status {
			t.Fatalf("%s %s returned %d: %s", method, path, response.Code, response.Body.String())
		}
		return response.Body.Bytes()
	}
	input := app.CreateProject{DisplayName: "逐行目标", OrganizationID: org, TargetInputs: []string{"192.0.2.1", "192.0.2.4/30", "APP.EXAMPLE.INTERNAL.", "", "app.example.internal"}, Ports: []int{80, 443}}
	var p app.Project
	must(json.Unmarshal(request(http.MethodPost, "/v1/intranetProjects", input, http.StatusCreated), &p))
	wantTargets := []string{"192.0.2.1", "192.0.2.4/30", "app.example.internal"}
	if !slices.Equal(p.ConfiguredTargets(), wantTargets) || len(p.Networks()) != 42 || dnsCalls != 1 {
		t.Fatalf("targets or their resolved addresses were lost: %v, %d networks, %d queries", p.ConfiguredTargets(), len(p.Networks()), dnsCalls)
	}
	projectURL := "/v1/intranetProjects/" + p.ID
	scopeURL := projectURL + "/scope"
	var reloaded app.Project
	must(json.Unmarshal(request(http.MethodGet, projectURL, nil, http.StatusOK), &reloaded))
	if !slices.Equal(reloaded.ConfiguredTargets(), wantTargets) {
		t.Fatal("saved domains did not survive reloading")
	}
	scan, err := f.CreateScan(ctx, owner, p.ID, app.CreateScan{RequestID: uuid.NewString(), Mode: "discovery"})
	must(err)
	var frozenTargets []string
	must(json.Unmarshal(scan.Targets, &frozenTargets))
	if len(frozenTargets) != 45 || !slices.Contains(frozenTargets, "192.0.2.20") || dnsCalls != 1 {
		t.Fatal("discovery did not use the saved IP scope")
	}
	_, err = store.CancelScan(ctx, owner, p.ID, scan.ID)
	must(err)
	dnsUnavailable = true
	settings, previousSettings := p.Settings(), p.Settings()
	settings.Description = "修改备注时继续使用已保存的解析结果"
	change := app.UpdateProjectScope{ProjectScope: p.Scope(), Previous: p.Scope(), TargetInputs: wantTargets, PreviousTargetInputs: wantTargets, Settings: &settings, PreviousSettings: &previousSettings}
	request(http.MethodPut, scopeURL, change, http.StatusOK)
	request(http.MethodPut, scopeURL, change, http.StatusOK)
	if dnsCalls != 1 {
		t.Fatal("unchanged target inputs were resolved again")
	}
	pointer, err := store.GetProject(ctx, owner, p.ID, false)
	must(err)
	change = app.UpdateProjectScope{ProjectScope: pointer.Scope(), Previous: pointer.Scope(), TargetInputs: []string{"new.example.internal"}, PreviousTargetInputs: wantTargets}
	request(http.MethodPut, scopeURL, change, http.StatusBadRequest)
	afterFailure, err := store.GetProject(ctx, owner, p.ID, false)
	must(err)
	if !afterFailure.Scope().Equal(pointer.Scope()) || !slices.Equal(afterFailure.ConfiguredTargets(), wantTargets) {
		t.Fatal("failed DNS resolution partially changed the project")
	}
	dnsUnavailable = false
	change.TargetInputs = []string{"192.0.2.1", "192.0.2.4/30", "new.example.internal"}
	request(http.MethodPut, scopeURL, change, http.StatusOK)
	request(http.MethodPut, scopeURL, change, http.StatusOK)
	// Renaming a DNS target may resolve to the same IP scope. Its original
	// target list must still participate in concurrent-edit detection.
	change.TargetInputs = []string{"stale.example.internal"}
	request(http.MethodPut, scopeURL, change, http.StatusConflict)
	updated, err := store.GetProject(ctx, owner, p.ID, false)
	must(err)
	legacyEdit := app.UpdateProjectScope{Previous: updated.Scope(), ProjectScope: updated.Scope()}
	legacyEdit.Ports = []int{443}
	request(http.MethodPut, scopeURL, legacyEdit, http.StatusOK)
	updated, err = store.GetProject(ctx, owner, p.ID, false)
	must(err)
	if !slices.Contains(updated.ConfiguredTargets(), "new.example.internal") {
		t.Fatal("a legacy client port edit lost the configured domain")
	}
	change = app.UpdateProjectScope{ProjectScope: updated.Scope(), Previous: updated.Scope(), TargetInputs: []string{"192.0.2.100"}, PreviousTargetInputs: updated.ConfiguredTargets()}
	request(http.MethodPut, scopeURL, change, http.StatusOK)
	updated, err = store.GetProject(ctx, owner, p.ID, false)
	must(err)
	if !slices.Equal(updated.ConfiguredTargets(), []string{"192.0.2.100"}) || !slices.Equal(updated.Networks(), []string{"192.0.2.100/32"}) {
		t.Fatal("target replacement did not remove the old domain addresses")
	}

	input.TargetInputs = make([]string, 5000)
	for i := range input.TargetInputs {
		input.TargetInputs[i] = netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}).String()
	}
	var large app.Project
	must(json.Unmarshal(request(http.MethodPost, "/v1/intranetProjects", input, http.StatusCreated), &large))
	if len(large.ConfiguredTargets()) != 5000 || len(large.Networks()) != 5000 {
		t.Fatal("a large target list was truncated")
	}
	largeChange := app.UpdateProjectScope{ProjectScope: large.Scope(), Previous: large.Scope(), TargetInputs: []string{"198.18.0.0/16"}, PreviousTargetInputs: large.ConfiguredTargets()}
	must(json.Unmarshal(request(http.MethodPut, "/v1/intranetProjects/"+large.ID+"/scope", largeChange, http.StatusOK), &large))
	if !slices.Equal(large.Networks(), []string{"198.18.0.0/16"}) {
		t.Fatal("editing the target list into a large CIDR failed")
	}
	var largeScan app.Scan
	must(json.Unmarshal(request(http.MethodPost, "/v1/intranetProjects/"+large.ID+"/scans", app.CreateScan{Mode: "discovery", RequestID: uuid.NewString()}, http.StatusCreated), &largeScan))
	var queued []string
	must(json.Unmarshal(largeScan.Targets, &queued))
	if !slices.Equal(queued, []string{"198.18.0.0/16"}) {
		t.Fatal("a large CIDR was eagerly expanded while enqueueing")
	}
	claimed, _, err := store.ClaimScan(ctx)
	must(err)
	if claimed == nil || claimed.ID != largeScan.ID {
		t.Fatal("could not claim the large-scope fixture")
	}
	must(store.FinishScan(ctx, *claimed, app.ScanOutput{Observations: []app.Observation{{IP: "198.18.255.254", Port: 80, Kind: "PORT", Status: "open", Details: json.RawMessage(`{"fixture":true}`)}}}, nil))
	rows, total, err := store.Observations(ctx, owner, large.ID, largeScan.ID, 1, 20)
	must(err)
	if total != 1 || len(rows) != 1 || rows[0].IP != "198.18.255.254" {
		t.Fatal("a result inside the selected CIDR was not persisted")
	}
}
