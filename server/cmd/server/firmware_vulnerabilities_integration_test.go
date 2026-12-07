package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/auth"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	"github.com/yyhuni/lunafox/server/internal/modules/firmware/handler"
	"github.com/yyhuni/lunafox/server/internal/modules/firmware/router"
	"gorm.io/gorm"
)

// Reuse the real graph-backed overview fixtures: three image-scoped risks,
// including a repeated finding whose newest severity changed from high to low.
func verifyFirmwareVulnerabilities(t *testing.T, db *gorm.DB, f *app.Facade, owner, other int, project string) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	q := app.VulnerabilityFilter{ProjectID: project, Page: 1, PageSize: 1}
	// Exercise both fresh-install projection and an upgrade with saved findings.
	var projected int
	must(db.Raw(`SELECT count(*) FROM firmware_vulnerability v JOIN firmware_image i ON i.id=v.image_id WHERE i.project_id=?`, project).Row().Scan(&projected))
	if projected != 3 {
		t.Fatal("insert projection did not deduplicate immutable images", projected)
	}
	for _, suffix := range []string{"down", "up"} {
		body, err := migrationsFS.ReadFile("migrations/000105_firmware_vulnerability_management." + suffix + ".sql")
		must(err)
		must(db.Exec(string(body)).Error)
	}
	list, err := f.Vulnerabilities(ctx, owner, q)
	must(err)
	if list.TotalSize != 3 || len(list.Vulnerabilities) != 1 || list.Summary.Critical != 1 || list.Summary.High != 0 || list.Summary.Low != 1 {
		t.Fatalf("dedup or page totals: %+v", list)
	}
	q.PageSize = 20
	list, err = f.Vulnerabilities(ctx, owner, q)
	must(err)
	var repeated app.Vulnerability
	for _, v := range list.Vulnerabilities {
		if v.OccurrenceCount == 2 {
			repeated = v
		}
	}
	if repeated.ID == "" || repeated.Severity != "low" {
		t.Fatal("repeated image finding missing", list)
	}
	filtered := q
	filtered.Severity = "high"
	high, err := f.Vulnerabilities(ctx, owner, filtered)
	must(err)
	if high.TotalSize != 0 {
		t.Fatal("old severity leaked into filter")
	}
	filtered = q
	filtered.Query = "%"
	literal, err := f.Vulnerabilities(ctx, owner, filtered)
	must(err)
	if literal.TotalSize != 0 {
		t.Fatal("search wildcard was not treated literally")
	}
	history, total, err := f.VulnerabilityOccurrences(ctx, owner, repeated.ID, 1, 1)
	must(err)
	if total != 2 || len(history) != 1 || history[0].Severity != "low" {
		t.Fatal("history pagination lost latest evidence", history, total)
	}
	older, _, err := f.VulnerabilityOccurrences(ctx, owner, repeated.ID, 2, 1)
	must(err)
	detail, err := f.Vulnerability(ctx, owner, repeated.ID, older[0].FindingID)
	must(err)
	if detail.Finding.Severity != "high" || len(detail.Evidence) != 1 || detail.Source.FindingID != older[0].FindingID {
		t.Fatal("historical detail/evidence mismatch", detail)
	}
	if _, err = f.Vulnerability(ctx, owner, list.Vulnerabilities[0].ID, older[0].FindingID); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("cross-vulnerability evidence admitted", err)
	}
	if _, err = f.Vulnerabilities(ctx, other, q); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("cross-owner collection read", err)
	}
	if _, err = f.Vulnerability(ctx, other, repeated.ID, ""); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("cross-owner detail read", err)
	}
	if _, _, err = f.VulnerabilityOccurrences(ctx, other, repeated.ID, 1, 10); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("cross-owner history read", err)
	}
	if _, err = f.ExportVulnerabilities(ctx, other, q); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("cross-owner export", err)
	}
	stateBefore := func() string {
		var hash string
		must(db.Raw(`SELECT md5(jsonb_agg(to_jsonb(f) ORDER BY f.id)::text) FROM firmware_finding f JOIN firmware_run r ON r.id=f.run_id WHERE r.project_id=?`, project).Row().Scan(&hash))
		return hash
	}()
	yes := true
	if err = f.ChangeVulnerabilities(ctx, other, []string{repeated.ID}, &yes); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("cross-owner mutation", err)
	}
	if err = f.ChangeVulnerabilities(ctx, owner, []string{repeated.ID, uuid.NewString()}, &yes); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("missing batch member accepted", err)
	}
	detail, err = f.Vulnerability(ctx, owner, repeated.ID, "")
	must(err)
	if detail.Reviewed {
		t.Fatal("failed batch partially committed")
	}
	must(f.ChangeVulnerabilities(ctx, owner, []string{repeated.ID}, &yes))
	reproject := func() {
		// Replay an existing source insert to exercise the real projection trigger.
		must(db.Exec(`WITH saved AS (DELETE FROM firmware_finding WHERE id=? RETURNING *)
 INSERT INTO firmware_finding(id,run_id,graph_finding_id,fingerprint,data,created_at)
 SELECT id,run_id,graph_finding_id,fingerprint,data,created_at FROM saved`, history[0].FindingID).Error)
	}
	reproject()
	detail, err = f.Vulnerability(ctx, owner, repeated.ID, "")
	must(err)
	if !detail.Reviewed {
		t.Fatal("repeated finding reset human review")
	}
	filtered = q
	filtered.Review = "reviewed"
	filtered.PageSize = 1
	reviewed, err := f.Vulnerabilities(ctx, owner, filtered)
	must(err)
	if reviewed.TotalSize != 1 || reviewed.Summary.Total != 3 || reviewed.Summary.Pending != 2 {
		t.Fatal("review filters changed totals", reviewed)
	}
	exportFilter := q
	exportFilter.PageSize = 1
	data, err := f.ExportVulnerabilities(ctx, owner, exportFilter)
	must(err)
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(data), "\ufeff"))).ReadAll()
	must(err)
	if len(rows) != 4 {
		t.Fatal("export was limited to current page", len(rows))
	}
	// The viewer can inspect findings but cannot change management state.
	var role string
	must(db.Raw(`SELECT role FROM tenant_membership WHERE user_id=?`, owner).Row().Scan(&role))
	must(db.Exec(`UPDATE tenant_membership SET role='viewer' WHERE user_id=?`, owner).Error)
	_, err = f.Vulnerability(ctx, owner, repeated.ID, "")
	must(err)
	if err = f.ChangeVulnerabilities(ctx, owner, []string{repeated.ID}, nil); !errors.Is(err, app.ErrForbidden) {
		t.Fatal("viewer could delete", err)
	}
	must(db.Exec(`UPDATE tenant_membership SET role=? WHERE user_id=?`, role, owner).Error)
	current := owner
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if current > 0 {
			c.Set("userClaims", &auth.Claims{UserID: current})
		}
		c.Next()
	})
	router.RegisterFirmwareRoutes(r.Group("/v1"), &handler.Handler{App: f})
	request := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w
	}
	res := request("GET", "/v1/firmwareVulnerabilities?projectId="+project, "")
	var wire struct {
		Vulnerabilities []struct {
			Name string `json:"name"`
		} `json:"vulnerabilities"`
	}
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &wire) != nil || !strings.HasPrefix(wire.Vulnerabilities[0].Name, "firmwareVulnerabilities/") {
		t.Fatal("list HTTP contract", res.Code, res.Body)
	}
	res = request("GET", "/v1/firmwareVulnerabilities:export?projectId="+project, "")
	if res.Code != 200 || !strings.Contains(res.Header().Get("Content-Type"), "text/csv") || res.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("CSV HTTP contract", res.Code, res.Body)
	}
	for _, body := range []string{`{"ids":["` + repeated.ID + `"]}`, `{"ids":["` + repeated.ID + `"],"reviewed":true,"unexpected":1}`} {
		if res = request("POST", "/v1/firmwareVulnerabilities:batchReview", body); res.Code != 400 {
			t.Fatal("invalid review payload admitted", res.Code)
		}
	}
	res = request("POST", "/v1/firmwareVulnerabilities:batchReview", `{"ids":["`+repeated.ID+`"],"reviewed":false}`)
	if res.Code != 200 {
		t.Fatal("review HTTP", res.Code, res.Body)
	}
	current = other
	if res = request("GET", "/v1/firmwareVulnerabilities/"+repeated.ID, ""); res.Code != 404 {
		t.Fatal("HTTP owner boundary", res.Code)
	}
	current = 0
	if res = request("GET", "/v1/firmwareVulnerabilities", ""); res.Code != 401 {
		t.Fatal("anonymous list", res.Code)
	}
	current = owner
	res = request("POST", "/v1/firmwareVulnerabilities:batchDelete", `{"ids":["`+repeated.ID+`"]}`)
	if res.Code != 200 {
		t.Fatal("delete HTTP", res.Code, res.Body)
	}
	if _, err = f.Vulnerability(ctx, owner, repeated.ID, ""); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("deleted management record visible")
	}
	reproject()
	if _, err = f.Vulnerability(ctx, owner, repeated.ID, ""); !errors.Is(err, app.ErrNotFound) {
		t.Fatal("repeated projection resurrected deleted vulnerability")
	}
	list, err = f.Vulnerabilities(ctx, owner, q)
	must(err)
	if list.TotalSize != 2 {
		t.Fatal("deleted entry still listed", list)
	}
	var after string
	must(db.Raw(`SELECT md5(jsonb_agg(to_jsonb(f) ORDER BY f.id)::text) FROM firmware_finding f JOIN firmware_run r ON r.id=f.run_id WHERE r.project_id=?`, project).Row().Scan(&after))
	if after != stateBefore {
		t.Fatal("management mutated original findings")
	}
}
