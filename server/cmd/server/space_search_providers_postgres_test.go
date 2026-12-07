package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	"github.com/yyhuni/lunafox/server/internal/auth"
	assetwiring "github.com/yyhuni/lunafox/server/internal/bootstrap/wiring/asset"
	catalogwiring "github.com/yyhuni/lunafox/server/internal/bootstrap/wiring/catalog"
	spacewiring "github.com/yyhuni/lunafox/server/internal/bootstrap/wiring/spacesearch"
	"github.com/yyhuni/lunafox/server/internal/middleware"
	assetapp "github.com/yyhuni/lunafox/server/internal/modules/asset/application"
	assetrepo "github.com/yyhuni/lunafox/server/internal/modules/asset/repository"
	registryapp "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/application"
	registryrepo "github.com/yyhuni/lunafox/server/internal/modules/assetregistry/repository"
	catalogapp "github.com/yyhuni/lunafox/server/internal/modules/catalog/application"
	catalogrepo "github.com/yyhuni/lunafox/server/internal/modules/catalog/repository"
	identityrepo "github.com/yyhuni/lunafox/server/internal/modules/identity/repository"
	app "github.com/yyhuni/lunafox/server/internal/modules/spacesearch/application"
	handler "github.com/yyhuni/lunafox/server/internal/modules/spacesearch/handler"
	infra "github.com/yyhuni/lunafox/server/internal/modules/spacesearch/infrastructure"
	repo "github.com/yyhuni/lunafox/server/internal/modules/spacesearch/repository"
	router "github.com/yyhuni/lunafox/server/internal/modules/spacesearch/router"
)

func TestSpaceSearchProvidersPostgres(t *testing.T) {
	db, _ := openIntranetTestDB(t)
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	verifyFofaPostgresContract(t, ctx, sqlDB)
	t.Setenv("TIANQIONG_AI_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("h", 32))))
	t.Setenv("TIANQIONG_AI_ENCRYPTION_KEY_FILE", "")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	seedUser := func(name, role string, super bool) int {
		var id int
		must(db.Raw(`INSERT INTO auth_user(username,password,is_active,is_superuser,is_staff) VALUES(?,'fixture',TRUE,?,?) RETURNING id`, name, super, super).Row().Scan(&id))
		must(db.Exec(`INSERT INTO tenant_membership(tenant_id,user_id,role) VALUES(?,?,?) ON CONFLICT(tenant_id,user_id) DO UPDATE SET role=EXCLUDED.role`, registryapp.DefaultTenantID, id, role).Error)
		return id
	}
	admin := seedUser("providers-admin", "admin", true)
	analyst := seedUser("providers-analyst", "analyst", false)
	other := seedUser("providers-other", "analyst", false)
	viewer := seedUser("providers-viewer", "viewer", false)
	var organization int
	must(db.Raw(`INSERT INTO organization(name) VALUES('Provider fixture organization') RETURNING id`).Row().Scan(&organization))
	targetRepo := catalogrepo.NewTargetRepository(db)
	targets := catalogapp.NewTargetFacade(catalogapp.NewTargetQueryService(catalogwiring.NewCatalogTargetQueryStoreAdapter(targetRepo)), catalogapp.NewTargetCommandService(catalogwiring.NewCatalogTargetCommandStoreAdapter(targetRepo), catalogwiring.NewCatalogOrganizationTargetBindingStoreAdapter(identityrepo.NewOrganizationRepository(db)), catalogwiring.NewCatalogTransactionCoordinator(db)))
	hostPorts := assetapp.NewHostPortFacade(nil, assetapp.NewHostPortCommandService(assetwiring.NewAssetHostPortStoreAdapter(assetrepo.NewHostPortRepository(db)), assetwiring.NewAssetTargetLookupAdapter(targetRepo)))
	registry := registryapp.NewRegistrationFacade(registryrepo.NewAssetRegistrationStore(db, assetRegistrationCreators(db)), airuntime.SecretBox{})
	importer := spacewiring.NewSpacesearchAssetImporterAdapter(targets, targetRepo, hostPorts, registry)
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch r.URL.Path {
		case "/openApi/search":
			if q.Get("api-key") != "hunter-fixture-secret" {
				t.Error("Wrong Hunter credential")
			}
			fmt.Fprint(w, `{"code":200,"data":{"total":3,"arr":[{"ip":"192.0.2.30","port":8443,"url":"https://api.providers-fixture.example:8443","protocol":"https","base_protocol":"tcp","web_title":"Shared fixture","header_server":"nginx"},{"ip":"192.0.2.31","port":22,"protocol":"ssh","base_protocol":"tcp"},{"ip":"invalid","port":80,"protocol":"http"}]}}`)
		case "/shodan/host/search":
			if q.Get("key") != "shodan-fixture-secret" {
				t.Error("Wrong Shodan credential")
			}
			fmt.Fprint(w, `{"total":3,"matches":[{"ip_str":"192.0.2.30","port":8443,"transport":"tcp","ssl":{"versions":["TLSv1.3"]},"http":{"host":"api.providers-fixture.example","title":"Shared fixture","server":"nginx"}},{"ip_str":"192.0.2.31","port":22,"transport":"tcp","_shodan":{"module":"ssh"}},{"ip_str":"invalid","port":80,"transport":"tcp"}]}`)
		default:
			t.Error("unexpected provider endpoint")
		}
	}))
	defer fixture.Close()
	facades := map[app.ProviderID]*app.SearchFacade{}
	stores := map[app.ProviderID]*repo.SearchStore{}
	for _, kind := range []app.ProviderID{app.FOFA, app.Hunter, app.Shodan} {
		stores[kind] = repo.NewSearchStore(db, kind)
		var provider app.Provider = infra.NewFofaClient(fixture.URL, fixture.Client())
		if kind == app.Hunter {
			provider = infra.NewHunterClient(fixture.URL, fixture.Client())
		}
		if kind == app.Shodan {
			provider = infra.NewShodanClient(fixture.URL, fixture.Client())
		}
		facades[kind] = app.NewSearchFacade(kind, stores[kind], provider, airuntime.SecretBox{}, importer)
		email := ""
		if kind == app.FOFA {
			email = "ops@fixture.example"
		}
		_, err := facades[kind].Save(ctx, admin, email, string(kind)+"-fixture-secret")
		must(err)
	}
	for _, kind := range []app.ProviderID{app.Hunter, app.Shodan} {
		t.Run(string(kind), func(t *testing.T) {
			facade := facades[kind]
			if _, err := facade.Save(ctx, analyst, "", "replace"); !errors.Is(err, app.ErrForbidden) {
				t.Fatal("analyst replaced credential", err)
			}
			_, err := facade.Save(ctx, admin, "", "")
			must(err)
			settings, err := stores[kind].GetSettings(ctx, admin)
			must(err)
			if strings.Contains(string(settings.EncryptedKey), string(kind)+"-fixture-secret") {
				t.Fatal("unencrypted API key")
			}
			if _, err = (airuntime.SecretBox{}).Open(app.FOFA.CredentialScope(), settings.EncryptedKey); err == nil {
				t.Fatal("credential decrypted under another provider scope")
			}
			if _, err := facade.Search(ctx, viewer, app.SearchInput{Query: "fixture"}); !errors.Is(err, app.ErrForbidden) {
				t.Fatal("viewer searched", err)
			}
			page, err := facade.Search(ctx, analyst, app.SearchInput{Query: "fixture"})
			must(err)
			if page.Provider != kind || len(page.Results) != 3 || page.Results[2].Importable {
				t.Fatalf("bad normalized page: %+v", page)
			}
			input := app.ImportInput{UserID: analyst, SearchID: page.ID, Rows: []int{0, 1, 2}, OrganizationID: organization}
			cross := app.Hunter
			if kind == app.Hunter {
				cross = app.Shodan
			}
			if _, err := facades[cross].Import(ctx, input); !errors.Is(err, app.ErrSearchNotFound) {
				t.Fatal("cross-provider snapshot import", err)
			}
			foreign := input
			foreign.UserID = other
			if _, err := facade.Import(ctx, foreign); !errors.Is(err, app.ErrSearchNotFound) {
				t.Fatal("cross-user snapshot import", err)
			}
			result, err := facade.Import(ctx, input)
			must(err)
			if result.ImportedRows != 2 || result.FailedRows != 1 || result.AssetCount != 5 {
				t.Fatalf("partial import: %+v", result)
			}
			for _, query := range []string{
				`SELECT count(*) FROM organization_target WHERE organization_id=? AND target_id=` + fmt.Sprint(result.Results[0].TargetID),
				`SELECT count(*) FROM target WHERE name='providers-fixture.example' AND deleted_at IS NULL AND id=` + fmt.Sprint(result.Results[0].TargetID),
			} {
				var count int
				if strings.Contains(query, "?") {
					must(db.Raw(query, organization).Row().Scan(&count))
				} else {
					must(db.Raw(query).Row().Scan(&count))
				}
				if count != 1 {
					t.Fatal("destination was not linked to matching root target")
				}
			}
			var observations int
			must(db.Raw(`SELECT count(*) FROM asset_observation WHERE payload->'extra'->>'searchId'=? AND payload->'extra'->>'provider'=?`, page.ID, string(kind)).Row().Scan(&observations))
			if observations != 5 {
				t.Fatalf("wrong provider provenance: %d", observations)
			}
			repeat, err := facade.Import(ctx, input)
			must(err)
			if !repeat.Results[0].Reused || !repeat.Results[1].Reused {
				t.Fatal("import was not idempotent")
			}
			must(db.Exec(`UPDATE space_search_snapshot SET expires_at=now()-interval '1 second' WHERE id=?`, page.ID).Error)
			if _, err := facade.Import(ctx, input); !errors.Is(err, app.ErrSearchNotFound) {
				t.Fatal("expired snapshot accepted", err)
			}
		})
	}
	var count int
	must(db.Raw(`SELECT count(*) FROM website WHERE url='https://api.providers-fixture.example:8443'`).Row().Scan(&count))
	if count != 1 {
		t.Fatal("shared result duplicated across providers")
	}

	manager := auth.NewJWTManager("providers-fixture-jwt", time.Minute, time.Hour)
	token, _, err := manager.GenerateAccessToken(admin, "fixture", 0)
	must(err)
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	group := engine.Group("/v1")
	group.Use(middleware.AuthMiddleware(manager, fixtureTokenVersions{}))
	for kind, facade := range facades {
		router.RegisterSpaceSearchRoutes(group, handler.NewSearchHandler(kind, facade))
	}
	for _, kind := range []app.ProviderID{app.FOFA, app.Hunter, app.Shodan} {
		req := httptest.NewRequest(http.MethodGet, "/v1/"+string(kind)+"Settings/current", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, req)
		var settings map[string]any
		must(json.Unmarshal(response.Body.Bytes(), &settings))
		if response.Code != 200 || settings["name"] != string(kind)+"Settings/current" || settings["configured"] != true || strings.Contains(response.Body.String(), "fixture-secret") {
			t.Fatalf("provider settings route: %d %s", response.Code, response.Body.String())
		}
	}
	must(facades[app.Hunter].Clear(ctx, admin))
	for _, kind := range []app.ProviderID{app.FOFA, app.Shodan} {
		view, err := facades[kind].Status(ctx, admin)
		must(err)
		if !view.Configured {
			t.Fatal("clearing Hunter changed another provider")
		}
	}

	// Recreate the legacy schema only in this disposable database, then verify
	// the forward migration retains credentials, snapshots and import receipts.
	fofaBefore, err := stores[app.FOFA].GetSettings(ctx, admin)
	must(err)
	var snapshotsBefore, receiptsBefore int
	must(db.Raw(`SELECT count(*) FROM space_search_snapshot WHERE provider='fofa'`).Row().Scan(&snapshotsBefore))
	must(db.Raw(`SELECT count(*) FROM space_search_import i JOIN space_search_snapshot s ON s.id=i.search_id WHERE s.provider='fofa'`).Row().Scan(&receiptsBefore))
	for _, direction := range []string{"down", "up"} {
		body, err := migrationsFS.ReadFile("migrations/000111_space_search_providers." + direction + ".sql")
		must(err)
		_, err = sqlDB.ExecContext(ctx, string(body))
		must(err)
	}
	fofaAfter, err := stores[app.FOFA].GetSettings(ctx, admin)
	must(err)
	if fofaAfter.Email != fofaBefore.Email || string(fofaAfter.EncryptedKey) != string(fofaBefore.EncryptedKey) {
		t.Fatal("forward migration changed existing FOFA credentials")
	}
	key, err := (airuntime.SecretBox{}).Open(app.FOFA.CredentialScope(), fofaAfter.EncryptedKey)
	must(err)
	if key != "fofa-fixture-secret" {
		t.Fatal("migrated FOFA credential cannot be read")
	}
	var snapshotsAfter, receiptsAfter int
	must(db.Raw(`SELECT count(*) FROM space_search_snapshot WHERE provider='fofa'`).Row().Scan(&snapshotsAfter))
	must(db.Raw(`SELECT count(*) FROM space_search_import`).Row().Scan(&receiptsAfter))
	if snapshotsAfter != snapshotsBefore || receiptsAfter != receiptsBefore {
		t.Fatal("forward migration lost FOFA snapshots or import receipts")
	}
}
