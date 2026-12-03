package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/gin-gonic/gin"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	"github.com/yyhuni/lunafox/server/internal/auth"
	"github.com/yyhuni/lunafox/server/internal/middleware"
	settings "github.com/yyhuni/lunafox/server/internal/modules/aisettings/application"
	handler "github.com/yyhuni/lunafox/server/internal/modules/aisettings/handler"
	infra "github.com/yyhuni/lunafox/server/internal/modules/aisettings/infrastructure"
	repository "github.com/yyhuni/lunafox/server/internal/modules/aisettings/repository"
	router "github.com/yyhuni/lunafox/server/internal/modules/aisettings/router"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func verifyLLMProfileEditing(ctx context.Context, t *testing.T, db *sql.DB, admin, analyst int) {
	t.Helper()
	orm, err := gorm.Open(postgres.New(postgres.Config{Conn: db}), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	store := repository.NewLLMProfileStore(orm)
	box := airuntime.SecretBox{}
	facade := settings.NewLLMProfileFacade(store, box)
	type expectedCall struct{ Key, Model, Path string }
	var expected atomic.Value
	expected.Store(expectedCall{"fixture-old-key", "old-model", "/chat/completions"})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := expected.Load().(expectedCall)
		var request struct{ Model string }
		if json.NewDecoder(r.Body).Decode(&request) != nil || r.Header.Get("Authorization") != "Bearer "+want.Key || request.Model != want.Model || r.URL.Path != want.Path {
			http.Error(w, "fixture request mismatch", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"OK\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":1}}")
	}))
	defer upstream.Close()
	stream := false
	options := settings.DefaultLLMOptions()
	options.Streaming = &stream
	input := settings.ProfileInput{Name: "editable active profile", Provider: "openai", Model: "old-model", BaseURL: upstream.URL, APIKey: "fixture-old-key", IsDefault: true, Options: &options}
	profile, err := facade.Save(ctx, admin, "", input)
	if err != nil {
		t.Fatal(err)
	}
	resolver := infra.NewLLMResolver(store, box)
	previous, _, _, err := resolver.ResolveProfile(ctx, admin, profile.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = previous.Complete(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("fixture")}}); err != nil {
		t.Fatal(err)
	}

	jwt := auth.NewJWTManager("fixture-profile-jwt", time.Minute, time.Hour)
	adminToken, _, err := jwt.GenerateAccessToken(admin, "registry-admin", 0)
	if err != nil {
		t.Fatal(err)
	}
	analystToken, _, err := jwt.GenerateAccessToken(analyst, "ai-other", 0)
	if err != nil {
		t.Fatal(err)
	}
	engine := gin.New()
	group := engine.Group("/v1")
	group.Use(middleware.AuthMiddleware(jwt, fixtureTokenVersions{}))
	router.RegisterAISettingsRoutes(group, handler.NewLLMProfileHandler(facade))
	save := func(token string, payload settings.ProfileInput) *httptest.ResponseRecorder {
		t.Helper()
		raw, _ := json.Marshal(payload)
		request := httptest.NewRequest(http.MethodPut, "/v1/aiLlmProfiles/"+profile.ID, bytes.NewReader(raw))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, request)
		return response
	}
	options.ContextWindowK, options.MaxTokens = 512, 2048
	input.Model, input.APIKey, input.BaseURL = "updated-model", "fixture-rotated-key", upstream.URL+"/v1"
	input.IsDefault, input.PreserveDefault = false, true
	if response := save(analystToken, input); response.Code != http.StatusForbidden {
		t.Fatal("non-admin updated credentials")
	}
	response := save(adminToken, input)
	if response.Code != http.StatusOK {
		t.Fatalf("update existing key/model/window failed: status=%d body=%s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), input.APIKey) {
		t.Fatal("response disclosed API key")
	}
	current, err := store.GetForAdmin(ctx, admin, profile.ID)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := box.Open("00000000-0000-0000-0000-000000000001/"+profile.ID, current.EncryptedKey)
	if err != nil || plain != input.APIKey || bytes.Contains(current.EncryptedKey, []byte(input.APIKey)) {
		t.Fatal("replacement key not encrypted and readable")
	}
	if !current.IsDefault || current.ID != profile.ID || !current.CreatedAt.Equal(profile.CreatedAt) || current.Model != input.Model || current.BaseURL != input.BaseURL || current.Options.ContextWindowK != 512 || current.Options.MaxTokens != 2048 {
		t.Fatal("profile update changed identity/activation or dropped settings")
	}
	encrypted := append([]byte(nil), current.EncryptedKey...)
	expected.Store(expectedCall{input.APIKey, input.Model, "/v1/chat/completions"})
	next, model, configured, err := resolver.ResolveProfile(ctx, admin, profile.ID)
	if err != nil || !configured || model != input.Model || next == previous || airuntime.ModelOptions(next).ContextWindow != 512000 {
		t.Fatal("runtime retained the old profile")
	}
	if _, _, _, err = next.Complete(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("fixture")}}); err != nil {
		t.Fatalf("updated credentials did not reach model: %v", err)
	}
	input.APIKey = ""
	options.ContextWindowK = 384
	if response := save(adminToken, input); response.Code != http.StatusOK {
		t.Fatalf("settings-only save: %d", response.Code)
	}
	current, err = store.GetForAdmin(ctx, admin, profile.ID)
	if err != nil || !bytes.Equal(encrypted, current.EncryptedKey) || !current.IsDefault || current.Options.ContextWindowK != 384 {
		t.Fatal("blank key update lost credentials, activation or window")
	}

	options.Proxy = "http://fixture-user:fixture-proxy-secret@127.0.0.1:9999"
	if response := save(adminToken, input); response.Code != http.StatusOK {
		t.Fatalf("proxy update: %d", response.Code)
	}
	current, err = store.GetForAdmin(ctx, admin, profile.ID)
	if err != nil || len(current.EncryptedProxy) == 0 || bytes.Contains(current.EncryptedProxy, []byte("fixture-proxy-secret")) || strings.Contains(current.OptionsJSON, "fixture-proxy-secret") {
		t.Fatal("proxy credentials not stored separately/encrypted")
	}
	proxyCipher := append([]byte(nil), current.EncryptedProxy...)
	input.Options = nil
	if response := save(adminToken, input); response.Code != http.StatusOK {
		t.Fatalf("save without options: %d", response.Code)
	}
	current, err = store.GetForAdmin(ctx, admin, profile.ID)
	if err != nil || !bytes.Equal(proxyCipher, current.EncryptedProxy) || !bytes.Equal(encrypted, current.EncryptedKey) || current.Options.ContextWindowK != 384 {
		t.Fatal("omitted options overwrote existing settings or credentials")
	}
	options.Proxy = ""
	input.Options = &options
	if response := save(adminToken, input); response.Code != http.StatusOK {
		t.Fatalf("clear proxy: %d", response.Code)
	}
	current, err = store.GetForAdmin(ctx, admin, profile.ID)
	if err != nil || len(current.EncryptedProxy) != 0 || !bytes.Equal(encrypted, current.EncryptedKey) {
		t.Fatal("explicit proxy clear changed API credentials")
	}

	draftInput := settings.ProfileInput{Name: "editable draft", Provider: "openai", Model: "draft-model", BaseURL: upstream.URL}
	draft, err := facade.Save(ctx, admin, "", draftInput)
	if err != nil {
		t.Fatal(err)
	}
	draftInput.APIKey, draftInput.PreserveDefault = "fixture-draft-key", true
	draft, err = facade.Save(ctx, admin, draft.ID, draftInput)
	if err != nil || !draft.HasAPIKey || draft.IsDefault {
		t.Fatalf("draft credential update failed: %v", err)
	}
	conflict := input
	conflict.Name, conflict.APIKey = draft.Name, "fixture-not-to-keep"
	if response := save(adminToken, conflict); response.Code != http.StatusConflict {
		t.Fatalf("duplicate-name save should fail: %d", response.Code)
	}
	current, err = store.GetForAdmin(ctx, admin, profile.ID)
	if err != nil || !current.IsDefault || !bytes.Equal(encrypted, current.EncryptedKey) {
		t.Fatal("failed save partially replaced credentials or activation")
	}

	// A stale edit must not undo a more recent selection of the active profile.
	stale := *current
	stale.PreserveDefault, stale.EncryptedKey = true, nil
	if err = store.ActivateProfile(ctx, admin, draft.ID); err != nil {
		t.Fatal(err)
	}
	saved, err := store.Save(ctx, admin, stale, false)
	if err != nil || saved.IsDefault {
		t.Fatalf("stale edit changed activation: %v", err)
	}
	active, err := store.GetDefault(ctx, admin)
	if err != nil || active.ID != draft.ID {
		t.Fatal("editing another profile changed active selection")
	}

	// Leave the shared isolated-contract fixture with no extra model profiles.
	if err = facade.Delete(ctx, admin, profile.ID); err != nil {
		t.Fatal(err)
	}
	draftInput.APIKey, draftInput.PreserveDefault, draftInput.IsDefault = "", false, false
	if _, err = facade.Save(ctx, admin, draft.ID, draftInput); err != nil {
		t.Fatal(err)
	}
	if err = facade.Delete(ctx, admin, draft.ID); err != nil {
		t.Fatal(err)
	}
}
