package handler

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/yyhuni/lunafox/server/internal/middleware"
	aiapp "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	aihandler "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/handler"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
	"github.com/yyhuni/lunafox/server/internal/modules/httpdto"
)

type Handler struct {
	App      *app.Facade
	Deletion *aiapp.ResourceDeletionService
}

func fail(c *gin.Context, e error) {
	switch {
	case errors.Is(e, app.ErrInvalid), errors.Is(e, aiapp.ErrInvalidInput):
		httpdto.BadRequest(c, e.Error())
	case errors.Is(e, app.ErrNotFound):
		httpdto.NotFound(c, e.Error())
	case errors.Is(e, app.ErrForbidden):
		httpdto.Forbidden(c, e.Error())
	case errors.Is(e, app.ErrDeleted), errors.Is(e, app.ErrBusy), errors.Is(e, app.ErrConflict), errors.Is(e, app.ErrUnavailable):
		httpdto.Conflict(c, e.Error())
	default:
		_ = c.Error(e)
		httpdto.InternalError(c, "固件工作台操作失败")
	}
}
func user(c *gin.Context) (int, bool) {
	id, ok := middleware.GetUserID(c)
	if !ok || id <= 0 {
		httpdto.Unauthorized(c, "Authentication required")
		return 0, false
	}
	c.Header("Cache-Control", "no-store")
	return id, true
}
func page(c *gin.Context) (int, int, bool) {
	p, s := 1, 20
	var e error
	if q := c.Query("page"); q != "" {
		p, e = strconv.Atoi(q)
		if e != nil || p < 1 || p > 100000 {
			httpdto.BadRequest(c, "页码无效")
			return 0, 0, false
		}
	}
	if q := c.Query("pageSize"); q != "" {
		s, e = strconv.Atoi(q)
		if e != nil || s < 1 || s > 100 {
			httpdto.BadRequest(c, "页大小无效")
			return 0, 0, false
		}
	}
	return p, s, true
}
func id(c *gin.Context, key string) (string, bool) {
	v := c.Param(key)
	if !app.ValidID(v) {
		httpdto.BadRequest(c, key+" ID 无效")
		return "", false
	}
	return v, true
}

type projectDTO struct {
	Name string `json:"name"`
	app.Project
}

func dto(p app.Project) projectDTO {
	return projectDTO{Name: httpdto.FirmwareProjectName(p.ID), Project: p}
}
func (h *Handler) Overview(c *gin.Context) {
	u, ok := user(c)
	if !ok {
		return
	}
	page, size, ok := page(c)
	if !ok {
		return
	}
	v, e := h.App.Overview(c.Request.Context(), u, c.Query("projectId"), page, size)
	if e != nil {
		fail(c, e)
		return
	}
	httpdto.Success(c, v)
}
func (h *Handler) Capabilities(c *gin.Context) {
	_, ok := user(c)
	if !ok {
		return
	}
	v, e := h.App.Runner.Capabilities(c.Request.Context())
	if e != nil {
		fail(c, e)
		return
	}
	httpdto.Success(c, gin.H{"tools": v, "maxImageBytes": app.MaxImageBytes, "staticOnly": true})
}
func (h *Handler) Baseline(c *gin.Context) {
	_, ok := user(c)
	if !ok {
		return
	}
	httpdto.Success(c, gin.H{"version": app.BaselineVersion, "checks": app.Baseline})
}
func (h *Handler) Projects(c *gin.Context) {
	u, ok := user(c)
	if !ok {
		return
	}
	if c.Request.Method == http.MethodPost {
		var in app.CreateProject
		if c.ShouldBindJSON(&in) != nil {
			httpdto.BadRequest(c, "项目参数无效")
			return
		}
		v, e := h.App.CreateProject(c.Request.Context(), u, in)
		if e != nil {
			fail(c, e)
			return
		}
		httpdto.Success(c, dto(*v))
		return
	}
	p, s, ok := page(c)
	if !ok {
		return
	}
	rows, total, e := h.App.Store.ListProjects(c.Request.Context(), u, p, s)
	if e != nil {
		fail(c, e)
		return
	}
	out := []projectDTO{}
	for _, v := range rows {
		out = append(out, dto(v))
	}
	httpdto.Success(c, gin.H{"projects": out, "totalSize": total})
}
func (h *Handler) Project(c *gin.Context) {
	u, ok := user(c)
	if !ok {
		return
	}
	p, ok := id(c, "project")
	if !ok {
		return
	}
	if c.Request.Method == http.MethodDelete {
		result, e := h.App.DeleteProject(c.Request.Context(), u, p)
		if e != nil {
			fail(c, e)
			return
		}
		httpdto.Success(c, result)
		return
	}
	v, e := h.App.Store.GetProject(c.Request.Context(), u, p, false)
	if e != nil {
		fail(c, e)
		return
	}
	httpdto.Success(c, dto(*v))
}
func (h *Handler) Images(c *gin.Context) {
	u, ok := user(c)
	if !ok {
		return
	}
	p, ok := id(c, "project")
	if !ok {
		return
	}
	if c.Request.Method == http.MethodPost {
		if _, e := h.App.Store.GetProject(c.Request.Context(), u, p, true); e != nil {
			fail(c, e)
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, app.MaxImageBytes+(1<<20))
		reader, e := c.Request.MultipartReader()
		if e != nil {
			httpdto.BadRequest(c, "需要 multipart 固件文件")
			return
		}
		for {
			part, e := reader.NextPart()
			if e == io.EOF {
				httpdto.BadRequest(c, "缺少 file 文件")
				return
			}
			if e != nil {
				httpdto.BadRequest(c, "上传格式或大小无效")
				return
			}
			if part.FormName() != "file" {
				part.Close()
				continue
			}
			v, e := h.App.Upload(c.Request.Context(), u, p, part.FileName(), part)
			part.Close()
			if e != nil {
				fail(c, e)
				return
			}
			httpdto.Success(c, v)
			return
		}
	}
	pg, s, ok := page(c)
	if !ok {
		return
	}
	v, total, e := h.App.Store.Images(c.Request.Context(), u, p, pg, s)
	if e != nil {
		fail(c, e)
		return
	}
	httpdto.Success(c, gin.H{"images": v, "totalSize": total})
}
func (h *Handler) Runs(c *gin.Context) {
	u, ok := user(c)
	if !ok {
		return
	}
	p, ok := id(c, "project")
	if !ok {
		return
	}
	if c.Request.Method == http.MethodPost {
		var in app.CreateRun
		if c.ShouldBindJSON(&in) != nil {
			httpdto.BadRequest(c, "任务参数无效")
			return
		}
		v, e := h.App.CreateRun(c.Request.Context(), u, p, in)
		if e != nil {
			fail(c, e)
			return
		}
		httpdto.Success(c, v)
		return
	}
	pg, s, ok := page(c)
	if !ok {
		return
	}
	v, total, e := h.App.Store.Runs(c.Request.Context(), u, p, pg, s)
	if e != nil {
		fail(c, e)
		return
	}
	httpdto.Success(c, gin.H{"runs": v, "totalSize": total})
}
func (h *Handler) Run(c *gin.Context) {
	u, ok := user(c)
	if !ok {
		return
	}
	p, ok := id(c, "project")
	if !ok {
		return
	}
	r, ok := id(c, "run")
	if !ok {
		return
	}
	if c.Request.Method == http.MethodDelete {
		result, e := h.App.DeleteRun(c.Request.Context(), u, p, r)
		if e != nil {
			fail(c, e)
			return
		}
		httpdto.Success(c, result)
		return
	}
	v, e := h.App.Store.GetRun(c.Request.Context(), u, p, r)
	if e != nil {
		fail(c, e)
		return
	}
	checks, e := h.App.Store.Checks(c.Request.Context(), u, p, r)
	if e != nil {
		fail(c, e)
		return
	}
	findings, e := h.App.Store.Findings(c.Request.Context(), u, p, r)
	if e != nil {
		fail(c, e)
		return
	}
	httpdto.Success(c, gin.H{"run": v, "checks": checks, "findings": findings})
}
func (h *Handler) Report(c *gin.Context) {
	u, ok := user(c)
	if !ok {
		return
	}
	p, ok := id(c, "project")
	if !ok {
		return
	}
	r, ok := id(c, "run")
	if !ok {
		return
	}
	format := c.Query("format")
	if format != "" && format != "markdown" && format != "pdf" {
		httpdto.BadRequest(c, "报告格式仅支持 markdown 或 pdf")
		return
	}
	report, _, err := h.App.ExportReport(c.Request.Context(), u, p, r, c.Query("draft") == "true")
	if err != nil {
		fail(c, err)
		return
	}
	if format == "pdf" {
		pdf, err := h.App.ReportPDF(c.Request.Context(), report)
		if err != nil {
			fail(c, err)
			return
		}
		filename := strings.TrimSuffix(report.Filename, ".md") + ".pdf"
		c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
		c.Header("X-Content-Type-Options", "nosniff")
		c.Data(http.StatusOK, "application/pdf", pdf)
		return
	}
	httpdto.Success(c, report)
}
func (h *Handler) Evidence(c *gin.Context) {
	u, ok := user(c)
	if !ok {
		return
	}
	p, ok := id(c, "project")
	if !ok {
		return
	}
	r, ok := id(c, "run")
	if !ok {
		return
	}
	if c.Param("evidence") != "" {
		eid, ok := id(c, "evidence")
		if !ok {
			return
		}
		v, e := h.App.Store.Evidence(c.Request.Context(), u, p, r, eid)
		if e != nil {
			fail(c, e)
			return
		}
		httpdto.Success(c, v)
		return
	}
	pg, s, ok := page(c)
	if !ok {
		return
	}
	v, total, e := h.App.Store.EvidenceList(c.Request.Context(), u, p, r, pg, s)
	if e != nil {
		fail(c, e)
		return
	}
	httpdto.Success(c, gin.H{"evidence": v, "totalSize": total})
}

type conversationDTO struct {
	Name string `json:"name"`
	app.Conversation
}

func (h *Handler) Conversations(c *gin.Context) {
	u, ok := user(c)
	if !ok {
		return
	}
	var before int64
	if q := c.Query("before"); q != "" {
		var e error
		before, e = strconv.ParseInt(q, 10, 64)
		if e != nil || before <= 0 {
			httpdto.BadRequest(c, "游标无效")
			return
		}
	}
	rows, e := h.App.Store.Conversations(c.Request.Context(), u, before)
	if e != nil {
		fail(c, e)
		return
	}
	next := ""
	if len(rows) > 50 {
		rows = rows[:50]
		next = strconv.FormatInt(rows[49].ID, 10)
	}
	out := []conversationDTO{}
	for _, r := range rows {
		out = append(out, conversationDTO{Name: httpdto.FirmwareConversationName(r.ID), Conversation: r})
	}
	httpdto.Success(c, gin.H{"conversations": out, "nextBefore": next})
}
func (h *Handler) Conversation(c *gin.Context) {
	u, ok := user(c)
	if !ok {
		return
	}
	n, e := strconv.ParseInt(c.Param("conversation"), 10, 64)
	if e != nil || n <= 0 {
		httpdto.BadRequest(c, "对话 ID 无效")
		return
	}
	if c.Request.Method == http.MethodDelete {
		if h.Deletion != nil {
			aihandler.DeleteAIResource(c, h.Deletion, u, "task_conversation", c.Param("conversation"))
			return
		}
		if e = h.App.Store.DeleteConversation(c.Request.Context(), u, n); e != nil {
			fail(c, e)
			return
		}
		c.Status(http.StatusNoContent)
		return
	}
	v, e := h.App.Store.Conversation(c.Request.Context(), u, n)
	if e != nil {
		fail(c, e)
		return
	}
	httpdto.Success(c, conversationDTO{Name: httpdto.FirmwareConversationName(v.ID), Conversation: *v})
}

func (h *Handler) DeleteTask(c *gin.Context) {
	u, ok := user(c)
	if !ok {
		return
	}
	task, err := strconv.ParseInt(c.Param("task"), 10, 64)
	if err != nil || task <= 0 {
		fail(c, app.ErrInvalid)
		return
	}
	result, err := h.App.DeleteTask(c.Request.Context(), u, task)
	if err != nil {
		fail(c, err)
		return
	}
	httpdto.Success(c, result)
}
