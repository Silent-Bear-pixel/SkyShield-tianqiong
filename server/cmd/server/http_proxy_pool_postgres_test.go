package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	"github.com/yyhuni/lunafox/server/internal/auth"
	"github.com/yyhuni/lunafox/server/internal/httpoutbound"
	app "github.com/yyhuni/lunafox/server/internal/modules/system/application"
	"github.com/yyhuni/lunafox/server/internal/modules/system/domain"
	"github.com/yyhuni/lunafox/server/internal/modules/system/dto"
	"github.com/yyhuni/lunafox/server/internal/modules/system/handler"
	"github.com/yyhuni/lunafox/server/internal/modules/system/repository"
)

func TestHTTPProxyPoolPostgres(t *testing.T) {
	db, _ := openIntranetTestDB(t)
	t.Setenv("TIANQIONG_AI_ENCRYPTION_KEY_FILE", "")
	t.Setenv("TIANQIONG_AI_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var admin, ordinary int
	must(db.Raw(`INSERT INTO auth_user(username,password,is_superuser,is_active) VALUES(?,'unused',true,true) RETURNING id`, uuid.NewString()).Row().Scan(&admin))
	must(db.Raw(`INSERT INTO auth_user(username,password,is_superuser,is_active) VALUES(?,'unused',false,true) RETURNING id`, uuid.NewString()).Row().Scan(&ordinary))
	store := repository.NewHTTPProxySettingsRepository(db)
	codec := airuntime.SecretBox{}
	legacy := "http://old-user:old-secret@proxy-one.example:8080"
	encrypted, err := codec.Seal("tianqiong/system/http-proxy/v1", legacy)
	must(err)
	must(store.SaveHTTPProxySettings(context.Background(), domain.HTTPProxySettings{Enabled: false, EncryptedProxyURL: encrypted}, admin))
	controller := httpoutbound.NewProxyController()
	defer controller.Close()
	service := app.NewHTTPProxySettingsService(store, repository.NewActiveSystemSuperuserRepository(db), codec, controller)
	must(service.Initialize(context.Background()))
	api := handler.NewHTTPProxySettingsHandler(service)
	gin.SetMode(gin.TestMode)
	request := func(method, body string, user int) *httptest.ResponseRecorder {
		t.Helper()
		router := gin.New()
		router.Use(func(c *gin.Context) { c.Set("userClaims", &auth.Claims{UserID: user}); c.Next() })
		router.GET("/v1/admin/system/httpProxy/current", api.Get)
		router.PUT("/v1/admin/system/httpProxy/current", api.Update)
		router.DELETE("/v1/admin/system/httpProxy/current", api.Clear)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/v1/admin/system/httpProxy/current", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
		return rec
	}
	read := func() dto.HTTPProxySettingsResponse {
		t.Helper()
		response := request("GET", "", admin)
		if response.Code != 200 {
			t.Fatalf("get %d: %s", response.Code, response.Body.String())
		}
		var value dto.HTTPProxySettingsResponse
		must(json.Unmarshal(response.Body.Bytes(), &value))
		return value
	}
	initial := read()
	if len(initial.Proxies) != 1 || initial.Proxies[0].Address != "http://proxy-one.example:8080" || bytes.Contains(request("GET", "", admin).Body.Bytes(), []byte("old-secret")) {
		t.Fatalf("legacy pool/redaction failed: %+v", initial)
	}
	if response := request("GET", "", ordinary); response.Code != 403 {
		t.Fatalf("ordinary user received %d", response.Code)
	}
	response := request("PUT", `{"enabled":true,"proxyUrls":["http://new-user:new-secret@proxy-two.example:8080","http://new-user:new-secret@proxy-two.example:8080"]}`, admin)
	if response.Code != 200 {
		t.Fatalf("save %d: %s", response.Code, response.Body.String())
	}
	saved := read()
	if len(saved.Proxies) != 2 || !saved.Enabled {
		t.Fatalf("bulk add/dedup failed: %+v", saved)
	}
	persisted, err := store.GetHTTPProxySettings(context.Background())
	must(err)
	if bytes.Contains(persisted.EncryptedProxyURL, []byte("secret")) {
		t.Fatal("credentials stored in plaintext")
	}
	plain, err := codec.Open("tianqiong/system/http-proxy/v1", persisted.EncryptedProxyURL)
	must(err)
	if !strings.Contains(plain, legacy) || !strings.Contains(plain, "new-secret") {
		t.Fatal("did not preserve encrypted credentials")
	}
	before := append([]byte(nil), persisted.EncryptedProxyURL...)
	response = request("PUT", `{"enabled":true,"proxyUrls":["http://leak:secret@proxy-three.example:8080/invalid"]}`, admin)
	if response.Code != 400 || strings.Contains(response.Body.String(), "leak") {
		t.Fatal("invalid batch was accepted or exposed credentials")
	}
	persisted, err = store.GetHTTPProxySettings(context.Background())
	must(err)
	if !bytes.Equal(before, persisted.EncryptedProxyURL) {
		t.Fatal("invalid update changed durable pool")
	}
	body, err := json.Marshal(map[string]any{"enabled": true, "proxyUrls": []string{}, "retainProxyIds": []string{saved.Proxies[1].ID}})
	must(err)
	response = request("PUT", string(body), admin)
	if response.Code != 200 {
		t.Fatalf("remove failed: %s", response.Body.String())
	}
	saved = read()
	if len(saved.Proxies) != 1 || saved.Proxies[0].Address != "http://proxy-two.example:8080" {
		t.Fatal("selective removal failed")
	}
	response = request("PUT", `{"enabled":true,"proxyUrls":[],"retainProxyIds":[]}`, admin)
	if response.Code != 400 || len(read().Proxies) != 1 {
		t.Fatal("enabled empty pool accepted")
	}
	response = request("DELETE", "", admin)
	if response.Code != 200 {
		t.Fatal("clear failed")
	}
	saved = read()
	if saved.Enabled || saved.Configured || saved.Proxies == nil || len(saved.Proxies) != 0 {
		t.Fatalf("clear result: %+v", saved)
	}
	persisted, err = store.GetHTTPProxySettings(context.Background())
	must(err)
	if len(persisted.EncryptedProxyURL) != 0 {
		t.Fatal("clear retained credentials")
	}
}
