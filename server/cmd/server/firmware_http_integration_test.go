package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/yyhuni/lunafox/server/internal/auth"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	"github.com/yyhuni/lunafox/server/internal/modules/firmware/handler"
	"github.com/yyhuni/lunafox/server/internal/modules/firmware/router"
)

func verifyFirmwareHTTP(t *testing.T, f *app.Facade, owner, other int, project string) {
	t.Helper()
	currentUser := owner
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if currentUser > 0 {
			c.Set("userClaims", &auth.Claims{UserID: currentUser})
		}
		c.Next()
	})
	router.RegisterFirmwareRoutes(r.Group("/v1"), &handler.Handler{App: f})
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", "uploaded-camera.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = part.Write(bytes.Repeat([]byte{0x41}, 12<<20)); err != nil {
		t.Fatal(err)
	}
	if err = form.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/firmwareProjects/"+project+"/images", &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	res := httptest.NewRecorder()
	r.ServeHTTP(res, req)
	var image app.Image
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &image) != nil || image.Size != 12<<20 || len(image.SHA256) != 64 {
		t.Fatalf("streamed multipart: %d %s", res.Code, res.Body)
	}
	if res.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("private response allowed caching")
	}
	res = httptest.NewRecorder()
	r.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/v1/firmwareOverview?projectId="+project+"&pageSize=1", nil))
	var overview app.Overview
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &overview) != nil || overview.ProjectCount != 1 || len(overview.Projects) != 1 || overview.PageSize != 1 || res.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("firmware overview HTTP contract", res.Code, res.Body)
	}
	for _, query := range []string{"projectId=bad-id", "page=0", "pageSize=101"} {
		res = httptest.NewRecorder()
		r.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/v1/firmwareOverview?"+query, nil))
		if res.Code != http.StatusBadRequest {
			t.Fatal("invalid overview query admitted", query, res.Code)
		}
	}
	for _, user := range []int{other, 0} {
		currentUser = user
		res = httptest.NewRecorder()
		r.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/v1/firmwareProjects/"+project+"/images", nil))
		if res.Code != http.StatusUnauthorized && res.Code != http.StatusNotFound && res.Code != http.StatusForbidden {
			t.Fatalf("unauthorized image HTTP read: %d", res.Code)
		}
		res = httptest.NewRecorder()
		r.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/v1/firmwareOverview?projectId="+project, nil))
		if res.Code != http.StatusUnauthorized && res.Code != http.StatusNotFound && res.Code != http.StatusForbidden {
			t.Fatal("unauthorized overview HTTP read", res.Code)
		}
	}
}

func verifyFirmwareReportHTTP(t *testing.T, f *app.Facade, owner, other int, project, run string, final bool) {
	t.Helper()
	pdf := &firmwareReportPDFProbe{}
	previousPDF := f.PDF
	f.PDF = pdf
	defer func() { f.PDF = previousPDF }()
	currentUser := owner
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("userClaims", &auth.Claims{UserID: currentUser}); c.Next() })
	router.RegisterFirmwareRoutes(r.Group("/v1"), &handler.Handler{App: f})
	url := "/v1/firmwareProjects/" + project + "/runs/" + run + "/report"
	request := func(path string) *httptest.ResponseRecorder {
		res := httptest.NewRecorder()
		r.ServeHTTP(res, httptest.NewRequest(http.MethodGet, path, nil))
		return res
	}
	before, err := f.Store.GetRun(context.Background(), owner, project, run)
	if err != nil {
		t.Fatal(err)
	}
	res := request(url)
	if final && res.Code != http.StatusOK || !final && res.Code != http.StatusConflict {
		t.Fatal("final export state", res.Code)
	}
	res = request(url + "?draft=true")
	var report app.Report
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &report) != nil {
		t.Fatal("report export", res.Code, res.Body)
	}
	if !final && (!strings.Contains(report.Markdown, "未完成审计") || !strings.HasSuffix(report.Filename, "-草稿.md")) {
		t.Fatal("draft mislabeled", report.Filename)
	}
	if strings.Contains(report.Markdown, "内存安全专项覆盖") || strings.Contains(report.Markdown, "组件与候选复核覆盖") || !strings.Contains(report.Markdown, "## 4. 漏洞/风险详情") {
		t.Fatal("export did not apply current report presentation")
	}
	res = request(url + "?draft=true&format=pdf")
	_, disposition, dispositionErr := mime.ParseMediaType(res.Header().Get("Content-Disposition"))
	if res.Code != http.StatusOK || res.Header().Get("Content-Type") != "application/pdf" || dispositionErr != nil || !strings.HasSuffix(disposition["filename"], ".pdf") || !bytes.HasPrefix(res.Body.Bytes(), []byte("%PDF-")) || pdf.calls != 1 {
		t.Fatal("PDF response", res.Code, res.Header(), pdf.calls)
	}
	if pdf.report.Markdown != report.Markdown || strings.Contains(pdf.report.Markdown, "内存安全专项覆盖") {
		t.Fatal("PDF and Markdown diverged")
	}
	if !final && !strings.HasSuffix(disposition["filename"], "-草稿.pdf") {
		t.Fatal("PDF draft mislabeled")
	}
	if res = request(url + "?format=invalid"); res.Code != http.StatusBadRequest {
		t.Fatal("invalid report format admitted", res.Code)
	}
	after, err := f.Store.GetRun(context.Background(), owner, project, run)
	if err != nil || before.Revision != after.Revision || before.Report != after.Report {
		t.Fatal("read-only export modified audit", err)
	}
	currentUser = other
	if res = request(url + "?draft=true"); res.Code != http.StatusNotFound && res.Code != http.StatusForbidden {
		t.Fatal("another owner exported report", res.Code)
	}
	if res = request(url + "?draft=true&format=pdf"); res.Code != http.StatusNotFound && res.Code != http.StatusForbidden {
		t.Fatal("another owner exported PDF", res.Code)
	}
	if pdf.calls != 1 {
		t.Fatal("unauthorized PDF render executed")
	}
}

type firmwareReportPDFProbe struct {
	calls  int
	report app.Report
}

func (p *firmwareReportPDFProbe) Render(_ context.Context, report app.Report) ([]byte, error) {
	p.calls++
	p.report = report
	return []byte("%PDF-1.7\ntransport fixture"), nil
}

func verifyFirmwareDeletionHTTP(t *testing.T, f *app.Facade, owner, other int, project, run string, task int64) {
	t.Helper()
	current := owner
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if current > 0 {
			c.Set("userClaims", &auth.Claims{UserID: current})
		}
		c.Next()
	})
	router.RegisterFirmwareRoutes(r.Group("/v1"), &handler.Handler{App: f})
	request := func(path string) *httptest.ResponseRecorder {
		res := httptest.NewRecorder()
		r.ServeHTTP(res, httptest.NewRequest(http.MethodDelete, path, nil))
		return res
	}
	taskPath := fmt.Sprintf("/v1/firmwareTasks/%d", task)
	for _, test := range []struct {
		user int
		path string
		code int
	}{{0, taskPath, 401}, {other, taskPath, 404}, {owner, "/v1/firmwareTasks/bad", 400}, {owner, "/v1/firmwareProjects/bad", 400}, {owner, "/v1/firmwareProjects/" + project + "/runs/bad", 400}} {
		current = test.user
		res := request(test.path)
		if res.Code != test.code {
			t.Fatal("deletion HTTP scope", res.Code, res.Body)
		}
	}
	current = owner
	for _, path := range []string{taskPath, "/v1/firmwareProjects/" + project + "/runs/" + run, "/v1/firmwareProjects/" + project} {
		res := request(path)
		var receipt app.Deletion
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &receipt) != nil || receipt.ID == "" || receipt.CleanupPending || res.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("deletion receipt HTTP contract", res.Code, res.Body)
		}
	}
}
