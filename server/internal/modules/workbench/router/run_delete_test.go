package router_test

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/yyhuni/lunafox/server/internal/auth"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
	"github.com/yyhuni/lunafox/server/internal/modules/workbench/handler"
	"github.com/yyhuni/lunafox/server/internal/modules/workbench/router"
)

type runDeleteStore struct {
	app.Store
	called bool
	err    error
}

func (s *runDeleteStore) DeleteRun(_ context.Context, user int, project, run string) (app.RunDeletion, error) {
	s.called = true
	if user != 42 {
		return app.RunDeletion{}, app.ErrNotFound
	}
	return app.RunDeletion{ID: run, Findings: 2}, s.err
}

func TestRunDeleteRouteAuthorizationAndConflict(t *testing.T) {
	gin.SetMode(gin.TestMode)
	project := "00000000-0000-0000-0000-000000000001"
	run := "00000000-0000-0000-0000-000000000002"
	for _, tc := range []struct {
		user   int
		run    string
		err    error
		status int
		called bool
	}{{0, run, nil, 401, false}, {42, "bad", nil, 400, false}, {43, run, nil, 404, true}, {42, run, app.ErrRunBusy, 409, true}, {42, run, nil, 200, true}} {
		store := &runDeleteStore{err: tc.err}
		r := gin.New()
		g := r.Group("/v1", func(c *gin.Context) {
			if tc.user > 0 {
				c.Set("userClaims", &auth.Claims{UserID: tc.user})
			}
		})
		router.RegisterWorkbenchRoutes(g, &handler.Handler{App: &app.Facade{Store: store}})
		out := httptest.NewRecorder()
		r.ServeHTTP(out, httptest.NewRequest("DELETE", "/v1/workbenchProjects/"+project+"/runs/"+tc.run, nil))
		if out.Code != tc.status || store.called != tc.called {
			t.Fatalf("user=%d run=%s: status=%d called=%v body=%s", tc.user, tc.run, out.Code, store.called, out.Body.String())
		}
	}
}
