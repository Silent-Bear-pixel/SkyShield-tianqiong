package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/auth"
	wiring "github.com/yyhuni/lunafox/server/internal/bootstrap/wiring/intranet"
	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
	"github.com/yyhuni/lunafox/server/internal/modules/intranet/handler"
)

func TestIntranetOverviewPostgres(t *testing.T) {
	db, _ := openIntranetTestDB(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	user := func() int {
		var id int
		must(db.Raw(`INSERT INTO auth_user(username,password) VALUES(?,'unused') RETURNING id`, uuid.NewString()).Row().Scan(&id))
		return id
	}
	organization := func() int {
		var id int
		must(db.Raw(`INSERT INTO organization(name) VALUES(?) RETURNING id`, uuid.NewString()).Row().Scan(&id))
		return id
	}
	owner, other := user(), user()
	orgA, orgB, deletedOrg := organization(), organization(), organization()
	store := wiring.NewIntranetStoreAdapter(db)
	facade := &app.Facade{Store: store, Scanner: intranetTestScanner{}}
	type finding struct{ severity, class string }
	seed := func(user, org int, findings []finding) *app.Project {
		t.Helper()
		project, err := facade.CreateProject(ctx, user, app.CreateProject{OrganizationID: org, DisplayName: "overview fixture", CIDRs: []string{"192.0.2.1"}, Ports: []int{80}})
		must(err)
		if len(findings) == 0 {
			return project
		}
		scan, err := facade.CreateScan(ctx, user, project.ID, app.CreateScan{RequestID: uuid.NewString(), Mode: "discovery"})
		must(err)
		claimed, _, err := store.ClaimScan(ctx)
		must(err)
		if claimed == nil || claimed.ID != scan.ID {
			t.Fatal("fixture scan was not claimed")
		}
		must(store.FinishScan(ctx, *claimed, app.ScanOutput{EngineVersion: "fixture", Observations: []app.Observation{{IP: "192.0.2.1", Port: 80, Kind: "PORT", Status: "open", Details: json.RawMessage(`{}`)}}}, nil))
		var observation string
		must(db.Raw(`SELECT id::text FROM intranet_observation WHERE scan_id=?`, scan.ID).Row().Scan(&observation))
		for index, item := range findings {
			// Repeated observations of the same project fingerprint count once.
			for repeat := 0; repeat < 2; repeat++ {
				must(db.Exec(`SELECT tq_save_intranet_finding(?,?,?,?,?,?,?,?,NULL)`, project.ID, observation, fmt.Sprintf("fixture-%d", index), item.severity, item.class, "fixture proof", "fixture fix", "fscan").Error)
			}
		}
		return project
	}
	primary := seed(owner, orgA, []finding{{"critical", "RCE"}, {"high", "RCE"}, {"high", " RCE "}, {"medium", "弱口令"}, {"low", "弱口令"}, {"info", ""}, {"info", " "}})
	seed(owner, orgA, []finding{{"high", "RCE"}})
	seed(owner, orgB, []finding{{"low", "弱口令"}})
	empty := seed(owner, orgA, nil)
	foreign := seed(other, orgA, []finding{{"critical", "foreign-only"}})
	removed := seed(owner, orgA, []finding{{"critical", "deleted-project-only"}})
	seed(owner, deletedOrg, []finding{{"critical", "deleted-organization-only"}})
	must(store.DeleteProject(ctx, owner, removed.ID))
	must(db.Exec(`UPDATE organization SET deleted_at=clock_timestamp() WHERE id=?`, deletedOrg).Error)

	all, err := store.Overview(ctx, owner, 0, "")
	must(err)
	if all.ProjectCount != 4 || all.HostCount != 3 || all.ServiceCount != 3 || all.FindingCount != 9 || all.TypeCount != 3 || all.CompletedScans != 3 {
		t.Fatalf("wrong scoped totals: %+v", all)
	}
	if all.Critical != 1 || all.High != 3 || all.Medium != 1 || all.Low != 2 || all.Info != 2 || all.Unknown != 0 {
		t.Fatalf("wrong severity distribution: %+v", all)
	}
	if !reflect.DeepEqual(all.Types, []app.FindingTypeCount{{Vulnclass: "RCE", Count: 4}, {Vulnclass: "弱口令", Count: 3}, {Vulnclass: "未分类", Count: 2}}) {
		t.Fatalf("wrong type normalization/order: %+v", all.Types)
	}
	for _, scope := range []struct {
		org                int
		project            string
		projects, findings int64
	}{
		{orgA, "", 3, 8}, {orgB, "", 1, 1}, {0, primary.ID, 1, 7}, {orgB, primary.ID, 0, 0}, {0, empty.ID, 1, 0}, {deletedOrg, "", 0, 0},
	} {
		result, err := store.Overview(ctx, owner, scope.org, scope.project)
		must(err)
		var typesTotal int64
		for _, item := range result.Types {
			typesTotal += item.Count
		}
		severityTotal := result.Critical + result.High + result.Medium + result.Low + result.Info + result.Unknown
		if result.ProjectCount != scope.projects || result.FindingCount != scope.findings || typesTotal != result.FindingCount || severityTotal != result.FindingCount || result.Types == nil {
			t.Fatalf("summary/distributions disagree for %+v: %+v", scope, result)
		}
	}
	if _, err := store.Overview(ctx, owner, 0, foreign.ID); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("foreign project was readable", err)
	}
	if _, err := store.Overview(ctx, owner, 0, removed.ID); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("deleted project was readable", err)
	}

	engine := gin.New()
	engine.GET("/v1/intranetOverview", func(c *gin.Context) { c.Set("userClaims", &auth.Claims{UserID: owner}) }, (&handler.Handler{App: facade}).Overview)
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/intranetOverview?projectId="+empty.ID, nil))
	var body map[string]json.RawMessage
	must(json.Unmarshal(response.Body.Bytes(), &body))
	if response.Code != http.StatusOK || string(body["types"]) != "[]" || string(body["info"]) != "0" || string(body["unknown"]) != "0" || string(body["typeCount"]) != "0" {
		t.Fatalf("empty overview DTO: %d %s", response.Code, response.Body.String())
	}
}
