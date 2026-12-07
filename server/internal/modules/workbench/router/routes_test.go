package router_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/yyhuni/lunafox/server/internal/auth"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	"github.com/yyhuni/lunafox/server/internal/modules/workbench/handler"
	"github.com/yyhuni/lunafox/server/internal/modules/workbench/router"
)

const projectID = "252a53bd-a47c-441d-9f7c-b00e915a8746"

type projectStore struct{ app.Store }

func (*projectStore) ProjectOverview(_ context.Context, user int, id string, page, size int) (app.ProjectOverview, error) {
	if user != 42 || (id != "" && id != projectID) {
		return app.ProjectOverview{}, app.ErrNotFound
	}
	return app.ProjectOverview{ProjectCount: 2, FindingCount: 7, Page: page, PageSize: size, Types: []app.FindingTypeCount{}, Projects: []app.ProjectMetrics{}}, nil
}

func (*projectStore) GetProject(_ context.Context, user int, id string, _ bool) (*app.Project, error) {
	if user != 42 || id != projectID {
		return nil, app.ErrNotFound
	}
	return &app.Project{ID: projectID, DisplayName: "订单服务", Kind: app.CodeAudit, AssetID: 9007199254740993, OrganizationID: 7}, nil
}

func TestOverviewRoutesScopeValidateAndDisableCaching(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		path         string
		user, status int
	}{
		{"/workbenchOverview", 0, http.StatusUnauthorized},
		{"/workbenchOverview?projectId=bad", 42, http.StatusBadRequest},
		{"/workbenchOverview?pageSize=101", 42, http.StatusBadRequest},
		{"/workbenchOverview?page=0", 42, http.StatusBadRequest},
		{"/workbenchOverview?projectId=" + projectID, 43, http.StatusNotFound},
		{"/workbenchOverview?page=2&pageSize=1&projectId=" + projectID, 42, http.StatusOK},
	} {
		r := gin.New()
		group := r.Group("/v1", func(c *gin.Context) {
			if tc.user > 0 {
				c.Set("userClaims", &auth.Claims{UserID: tc.user})
			}
		})
		router.RegisterWorkbenchRoutes(group, &handler.Handler{App: &app.Facade{Store: &projectStore{}}})
		response := httptest.NewRecorder()
		r.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1"+tc.path, nil))
		if response.Code != tc.status {
			t.Fatalf("%s: %d %s", tc.path, response.Code, response.Body)
		}
		if tc.status == http.StatusOK {
			var body app.ProjectOverview
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.ProjectCount != 2 || body.FindingCount != 7 || body.Page != 2 || body.PageSize != 1 || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("overview contract: %+v", body)
			}
		}
	}
}

func TestRoutesBindAuthenticatedClaimsAndResourceIdentity(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name, path string
		user, want int
	}{
		{"anonymous", "/workbenchProjects/" + projectID, 0, http.StatusUnauthorized},
		{"another owner", "/workbenchProjects/" + projectID, 43, http.StatusNotFound},
		{"authenticated owner", "/workbenchProjects/" + projectID, 42, http.StatusOK},
		{"malformed identity", "/workbenchProjects/not-a-uuid", 42, http.StatusBadRequest},
		{"unbounded list", "/workbenchProjects?pageSize=101", 42, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := gin.New()
			group := r.Group("/v1", func(c *gin.Context) {
				if tc.user > 0 {
					c.Set("userClaims", &auth.Claims{UserID: tc.user})
				}
			})
			router.RegisterWorkbenchRoutes(group, &handler.Handler{App: &app.Facade{Store: &projectStore{}}})
			response := httptest.NewRecorder()
			r.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1"+tc.path, nil))
			if response.Code != tc.want {
				t.Fatalf("status=%d body=%s", response.Code, response.Body)
			}
			if tc.want == http.StatusOK {
				var payload map[string]any
				if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
					t.Fatal(err)
				}
				if payload["name"] != "workbenchProjects/"+projectID || payload["displayName"] != "订单服务" || payload["assetId"] != "9007199254740993" {
					t.Fatalf("resource identity or bigint contract changed: %v", payload)
				}
			}
		})
	}
}
