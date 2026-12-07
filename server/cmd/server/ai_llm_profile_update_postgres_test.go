package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	"github.com/yyhuni/lunafox/server/internal/auth"
	"github.com/yyhuni/lunafox/server/internal/middleware"
	settings "github.com/yyhuni/lunafox/server/internal/modules/aisettings/application"
	settingshandler "github.com/yyhuni/lunafox/server/internal/modules/aisettings/handler"
	settingsinfra "github.com/yyhuni/lunafox/server/internal/modules/aisettings/infrastructure"
	settingsrepo "github.com/yyhuni/lunafox/server/internal/modules/aisettings/repository"
	settingsrouter "github.com/yyhuni/lunafox/server/internal/modules/aisettings/router"
	assets "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
)

func TestAILLMProfileEditingPostgres(t *testing.T) {
	db, _ := openIntranetTestDB(t)
	ctx := context.Background()
	t.Setenv("TIANQIONG_AI_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("e"), 32)))
	var admin int
	if err := db.Raw(`INSERT INTO auth_user(username,password,is_superuser,is_active) VALUES(?,'unused',true,true) RETURNING id`, uuid.NewString()).Row().Scan(&admin); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO tenant_membership(tenant_id,user_id,role) VALUES(?,?,'admin') ON CONFLICT(tenant_id,user_id) DO UPDATE SET role='admin'`, assets.DefaultTenantID, admin).Error; err != nil {
		t.Fatal(err)
	}
	store := settingsrepo.NewLLMProfileStore(db)
	box := airuntime.SecretBox{}
	facade := settings.NewLLMProfileFacade(store, box)
	resolver := settingsinfra.NewLLMResolver(store, box)
	manager := auth.NewJWTManager("profile-edit-fixture-jwt", time.Minute, time.Hour)
	token, _, err := manager.GenerateAccessToken(admin, "profile-editor", 0)
	if err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	group := engine.Group("/v1", middleware.AuthMiddleware(manager, fixtureTokenVersions{}))
	settingsrouter.RegisterAISettingsRoutes(group, settingshandler.NewLLMProfileHandler(facade))

	for _, active := range []bool{false, true} {
		name := "inactive"
		if active {
			name = "active"
		}
		t.Run(name, func(t *testing.T) {
			write := func(method, path string, input settings.ProfileInput) settings.LLMProfile {
				t.Helper()
				body, err := json.Marshal(input)
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(method, path, bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+token)
				req.Header.Set("Content-Type", "application/json")
				response := httptest.NewRecorder()
				engine.ServeHTTP(response, req)
				want := http.StatusOK
				if method == http.MethodPost {
					want = http.StatusCreated
				}
				if response.Code != want {
					t.Fatalf("%s profile: status=%d body=%s", method, response.Code, response.Body.String())
				}
				if input.APIKey != "" && strings.Contains(response.Body.String(), input.APIKey) {
					t.Fatal("profile response exposed the API key")
				}
				var out struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &out); err != nil {
					t.Fatal(err)
				}
				stored, err := store.GetForAdmin(ctx, admin, out.ID)
				if err != nil {
					t.Fatal(err)
				}
				return *stored
			}
			options := settings.DefaultLLMOptions()
			streaming := false
			options.Streaming, options.ContextWindowK = &streaming, 64
			input := settings.ProfileInput{Name: "Editable " + name, Provider: "anthropic", Model: "original-model", BaseURL: "https://original.example.invalid", APIKey: "original-fixture-key", IsDefault: active, Options: &options}
			original := write(http.MethodPost, "/v1/aiLlmProfiles", input)
			oldProvider, _, configured, err := resolver.ResolveProfile(ctx, admin, original.ID)
			if err != nil || !configured {
				t.Fatalf("original provider: configured=%v err=%v", configured, err)
			}
			rotatedKey := "replacement-fixture-key-" + name
			endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct {
					Model string `json:"model"`
				}
				if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer "+rotatedKey || json.NewDecoder(r.Body).Decode(&request) != nil || request.Model != "updated-model" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"updated OK"},"finish_reason":"stop"}]}`))
			}))
			defer endpoint.Close()
			input.Name, input.Provider, input.Model = "Updated "+name, "openai", "updated-model"
			input.BaseURL, input.APIKey = endpoint.URL+"/v1", rotatedKey
			input.PreserveDefault, input.IsDefault = true, !active
			options.ContextWindowK, options.MaxTokens, options.RatePerMinute = 128, 512, 30
			updated := write(http.MethodPut, "/v1/aiLlmProfiles/"+original.ID, input)
			if updated.ID != original.ID || updated.RuntimeID != original.RuntimeID || updated.IsDefault != active || updated.Name != input.Name || updated.Provider != input.Provider || updated.Model != input.Model || updated.BaseURL != input.BaseURL || updated.Options.ContextWindowK != 128 || updated.Options.MaxTokens != 512 || updated.Options.RatePerMinute != 30 {
				t.Fatal("profile edit did not preserve identity/activation or persist editable fields")
			}
			key, err := box.Open(assets.DefaultTenantID+"/"+original.ID, updated.EncryptedKey)
			if err != nil || key != rotatedKey || bytes.Equal(original.EncryptedKey, updated.EncryptedKey) || bytes.Contains(updated.EncryptedKey, []byte(rotatedKey)) {
				t.Fatalf("rotated credential was not encrypted and recoverable: %v", err)
			}
			provider, model, configured, err := resolver.ResolveProfile(ctx, admin, original.ID)
			if err != nil || !configured || provider == oldProvider || model != "updated-model" || airuntime.ModelOptions(provider).ContextWindow != 128000 {
				t.Fatalf("runtime did not reload edited profile: configured=%v model=%s err=%v", configured, model, err)
			}
			callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			reply, _, _, err := provider.Complete(callCtx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}})
			if err != nil || reply.Text() != "updated OK" {
				t.Fatalf("updated endpoint/model/key were not used: %v", err)
			}

			input.APIKey = ""
			options.ContextWindowK = 192
			options.Proxy = "http://proxy-user:proxy-fixture@127.0.0.1:18080"
			retained := write(http.MethodPut, "/v1/aiLlmProfiles/"+original.ID, input)
			if !bytes.Equal(retained.EncryptedKey, updated.EncryptedKey) || retained.APIKeyHint != updated.APIKeyHint || retained.IsDefault != active || retained.Options.ContextWindowK != 192 {
				t.Fatal("blank key did not preserve credentials/activation while updating options")
			}
			proxy, err := box.Open(assets.DefaultTenantID+"/"+original.ID+"/proxy", retained.EncryptedProxy)
			if err != nil || proxy != options.Proxy || strings.Contains(retained.OptionsJSON, "proxy-fixture") {
				t.Fatalf("updated proxy was not encrypted and recoverable: %v", err)
			}
			input.Options = nil
			input.Name = "Renamed " + name
			unchanged := write(http.MethodPut, "/v1/aiLlmProfiles/"+original.ID, input)
			if !bytes.Equal(unchanged.EncryptedProxy, retained.EncryptedProxy) || unchanged.Options.ContextWindowK != 192 {
				t.Fatal("omitted options changed the existing proxy or model settings")
			}
			options.Proxy, input.Options = "", &options
			cleared := write(http.MethodPut, "/v1/aiLlmProfiles/"+original.ID, input)
			if len(cleared.EncryptedProxy) != 0 || !bytes.Equal(cleared.EncryptedKey, updated.EncryptedKey) {
				t.Fatal("clearing proxy changed the API key or retained the proxy")
			}
		})
	}
}
