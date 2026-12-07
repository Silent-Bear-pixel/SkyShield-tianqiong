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

type conversationStore struct {
	app.Store
	deleted bool
	before  int64
}

func (s *conversationStore) ListAuditConversations(_ context.Context, user int, before int64) ([]app.AuditConversation, error) {
	s.before = before
	items := []app.AuditConversation{}
	for id := int64(100); id >= 50; id-- {
		items = append(items, app.AuditConversation{ID: id, DisplayName: "代码对话"})
	}
	return items, nil
}
func (s *conversationStore) GetAuditConversation(_ context.Context, user int, id int64) (*app.AuditConversation, error) {
	if user != 42 || id != 10 || s.deleted {
		return nil, app.ErrNotFound
	}
	return &app.AuditConversation{ID: id, DisplayName: "代码对话"}, nil
}
func (s *conversationStore) DeleteAuditConversation(ctx context.Context, user int, id int64) error {
	if user != 42 || id != 10 {
		return app.ErrNotFound
	}
	s.deleted = true
	return nil
}

func TestConversationRoutesDeletionScopeAndPagination(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		method, path string
		user, status int
	}{
		{"GET", "/workbenchConversations", 0, 401},
		{"GET", "/workbenchConversations?before=-1", 42, 400},
		{"GET", "/workbenchConversations?before=bad", 42, 400},
		{"GET", "/workbenchConversations?before=200", 42, 200},
		{"GET", "/workbenchConversations/10", 43, 404},
		{"GET", "/workbenchConversations/10", 42, 200},
		{"DELETE", "/workbenchConversations/10", 43, 404},
		{"DELETE", "/workbenchConversations/10", 42, 204},
		{"DELETE", "/workbenchConversations/bad", 42, 400},
	} {
		store := &conversationStore{}
		r := gin.New()
		group := r.Group("/v1", func(c *gin.Context) {
			if tc.user > 0 {
				c.Set("userClaims", &auth.Claims{UserID: tc.user})
			}
		})
		router.RegisterWorkbenchRoutes(group, &handler.Handler{App: &app.Facade{Store: store}})
		response := httptest.NewRecorder()
		r.ServeHTTP(response, httptest.NewRequest(tc.method, "/v1"+tc.path, nil))
		if response.Code != tc.status {
			t.Fatalf("%s %s: %d %s", tc.method, tc.path, response.Code, response.Body)
		}
		if tc.status == http.StatusNoContent && !store.deleted {
			t.Fatal("delete handler did not remove conversation")
		}
		if tc.status == http.StatusOK && store.before == 200 {
			var page struct {
				Conversations []struct {
					Name string
					ID   string
				}
				NextBefore string
			}
			if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
				t.Fatal(err)
			}
			if len(page.Conversations) != 50 || page.NextBefore != "51" || page.Conversations[0].Name != "workbenchConversations/100" || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("pagination contract: %+v", page)
			}
		}
	}
}
