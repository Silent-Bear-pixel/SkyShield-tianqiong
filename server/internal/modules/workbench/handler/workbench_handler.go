package handler

import (
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/yyhuni/lunafox/server/internal/middleware"
	aiapp "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	"github.com/yyhuni/lunafox/server/internal/modules/httpdto"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

type Handler struct {
	Deletion *aiapp.ResourceDeletionService
	App      *app.Facade
}

func fail(c *gin.Context, err error) {
	switch {
	case errors.Is(err, app.ErrInvalid), errors.Is(err, aiapp.ErrInvalidInput):
		httpdto.BadRequest(c, err.Error())
	case errors.Is(err, app.ErrNotFound):
		httpdto.NotFound(c, "工作台资源不存在或无访问权限")
	case errors.Is(err, app.ErrForbidden):
		httpdto.Forbidden(c, "需要分析员或管理员权限")
	case errors.Is(err, app.ErrProjectBusy):
		httpdto.Conflict(c, "项目仍有排队、运行中的任务或对话，请先停止后再删除")
	case errors.Is(err, app.ErrRunBusy):
		httpdto.Conflict(c, "任务仍在排队、执行或处理关联作业，请先停止并等待执行结束后再删除")
	case errors.Is(err, app.ErrRunDeleted):
		httpdto.Conflict(c, "该创建请求对应的任务已删除，请刷新页面后重新创建任务")
	case errors.Is(err, app.ErrConflict):
		httpdto.Conflict(c, "请求编号已用于不同的审计参数")
	default:
		httpdto.InternalError(c, "工作台操作失败")
	}
}
func userID(c *gin.Context) (int, bool) {
	id, ok := middleware.GetUserID(c)
	if !ok || id <= 0 {
		httpdto.Unauthorized(c, "Authentication required")
		return 0, false
	}
	return id, true
}
func projectID(c *gin.Context) (string, bool) {
	id := c.Param("project")
	if !app.ValidID(id) {
		httpdto.BadRequest(c, "Invalid project ID")
		return "", false
	}
	return id, true
}
func pageArgs(c *gin.Context) (int, int, bool) {
	page, size := 1, 20
	var err error
	if raw := c.Query("page"); raw != "" {
		page, err = strconv.Atoi(raw)
		if err != nil || page < 1 || page > 100000 {
			httpdto.BadRequest(c, "Invalid page")
			return 0, 0, false
		}
	}
	if raw := c.Query("pageSize"); raw != "" {
		size, err = strconv.Atoi(raw)
		if err != nil || size < 1 || size > 100 {
			httpdto.BadRequest(c, "Invalid page size")
			return 0, 0, false
		}
	}
	return page, size, true
}
func projectDTO(p app.Project) gin.H {
	return gin.H{"name": httpdto.WorkbenchProjectName(p.ID), "id": p.ID, "displayName": p.DisplayName, "kind": p.Kind, "organizationId": p.OrganizationID, "organizationName": p.OrganizationName, "assetId": strconv.FormatInt(p.AssetID, 10), "description": p.Description, "createdAt": p.CreatedAt}
}

// GET/POST /v1/workbenchProjects
func (h *Handler) Projects(c *gin.Context) {
	user, ok := userID(c)
	if !ok {
		return
	}
	if c.Request.Method == http.MethodPost {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
		var in app.CreateProject
		if !httpdto.BindJSON(c, &in) {
			return
		}
		p, err := h.App.CreateProject(c.Request.Context(), user, in)
		if err != nil {
			fail(c, err)
			return
		}
		httpdto.Created(c, projectDTO(*p))
		return
	}
	page, size, ok := pageArgs(c)
	if !ok {
		return
	}
	items, total, err := h.App.Store.ListProjects(c.Request.Context(), user, page, size)
	if err != nil {
		fail(c, err)
		return
	}
	out := make([]gin.H, 0, len(items))
	for _, p := range items {
		out = append(out, projectDTO(p))
	}
	httpdto.Success(c, gin.H{"projects": out, "totalSize": total})
}

// GET /v1/workbenchProjects/:project
func (h *Handler) Project(c *gin.Context) {
	user, ok := userID(c)
	if !ok {
		return
	}
	id, ok := projectID(c)
	if !ok {
		return
	}
	p, err := h.App.Store.GetProject(c.Request.Context(), user, id, false)
	if err != nil {
		fail(c, err)
		return
	}
	httpdto.Success(c, projectDTO(*p))
}

// GET/POST /v1/workbenchProjects/:project/revisions
func (h *Handler) Revisions(c *gin.Context) {
	user, ok := userID(c)
	if !ok {
		return
	}
	id, ok := projectID(c)
	if !ok {
		return
	}
	if c.Request.Method == http.MethodPost {
		if _, err := h.App.Store.GetProject(c.Request.Context(), user, id, true); err != nil {
			fail(c, err)
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, app.MaxArchiveBytes+(1<<20))
		if err := c.Request.ParseMultipartForm(1 << 20); err != nil {
			httpdto.BadRequest(c, "ZIP 上传无效或超过 32 MiB")
			return
		}
		if c.Request.MultipartForm != nil {
			defer c.Request.MultipartForm.RemoveAll()
		}
		file, header, err := c.Request.FormFile("file")
		if err != nil {
			httpdto.BadRequest(c, "缺少 ZIP 文件")
			return
		}
		defer file.Close()
		raw, err := io.ReadAll(io.LimitReader(file, app.MaxArchiveBytes+1))
		if err != nil {
			httpdto.BadRequest(c, "无法读取 ZIP 文件")
			return
		}
		revision, err := h.App.Upload(c.Request.Context(), user, id, filepath.Base(header.Filename), raw)
		if err != nil {
			fail(c, err)
			return
		}
		httpdto.Created(c, revision)
		return
	}
	page, size, ok := pageArgs(c)
	if !ok {
		return
	}
	items, total, err := h.App.Store.ListRevisions(c.Request.Context(), user, id, page, size)
	if err != nil {
		fail(c, err)
		return
	}
	httpdto.Success(c, gin.H{"revisions": items, "totalSize": total})
}

// GET/POST /v1/workbenchProjects/:project/runs
func (h *Handler) Runs(c *gin.Context) {
	user, ok := userID(c)
	if !ok {
		return
	}
	id, ok := projectID(c)
	if !ok {
		return
	}
	if c.Request.Method == http.MethodPost {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 24<<10)
		var in app.CreateRun
		if !httpdto.BindJSON(c, &in) {
			return
		}
		run, err := h.App.CreateRun(c.Request.Context(), user, id, in)
		if err != nil {
			fail(c, err)
			return
		}
		httpdto.Created(c, run)
		return
	}
	page, size, ok := pageArgs(c)
	if !ok {
		return
	}
	items, total, err := h.App.Store.ListRuns(c.Request.Context(), user, id, page, size)
	if err != nil {
		fail(c, err)
		return
	}
	httpdto.Success(c, gin.H{"runs": items, "totalSize": total})
}

// GET /v1/workbenchProjects/:project/runs/:run/findings
func (h *Handler) Findings(c *gin.Context) {
	user, ok := userID(c)
	if !ok {
		return
	}
	id, ok := projectID(c)
	if !ok {
		return
	}
	if !app.ValidID(c.Param("run")) {
		httpdto.BadRequest(c, "Invalid run ID")
		return
	}
	page, size, ok := pageArgs(c)
	if !ok {
		return
	}
	items, total, err := h.App.Store.ListFindings(c.Request.Context(), user, id, c.Param("run"), page, size)
	if err != nil {
		fail(c, err)
		return
	}
	for i := range items {
		items[i] = app.PresentCodeFinding(items[i])
	}
	httpdto.Success(c, gin.H{"findings": items, "totalSize": total})
}

// DELETE /v1/workbenchProjects/:project
func (h *Handler) DeleteProject(c *gin.Context) {
	user, ok := userID(c)
	if !ok {
		return
	}
	id, ok := projectID(c)
	if !ok {
		return
	}
	out, err := h.App.DeleteProject(c.Request.Context(), user, id)
	if err != nil {
		fail(c, err)
		return
	}
	httpdto.Success(c, out)
}

// GET /v1/workbenchProjects/:project/runs/:run/report
func (h *Handler) Report(c *gin.Context) {
	user, ok := userID(c)
	if !ok {
		return
	}
	id, ok := projectID(c)
	if !ok {
		return
	}
	out, err := h.App.Report(c.Request.Context(), user, id, c.Param("run"))
	if err != nil {
		fail(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	httpdto.Success(c, out)
}

// GET /v1/workbenchOverview
func (h *Handler) Overview(c *gin.Context) {
	user, ok := userID(c)
	if !ok {
		return
	}
	page, size, ok := pageArgs(c)
	if !ok {
		return
	}
	out, err := h.App.Overview(c.Request.Context(), user, c.Query("projectId"), page, size)
	if err != nil {
		fail(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	httpdto.Success(c, out)
}
