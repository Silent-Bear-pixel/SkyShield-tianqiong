package handler

import (
	"github.com/gin-gonic/gin"
	"github.com/yyhuni/lunafox/server/internal/modules/httpdto"
)

// DELETE /v1/workbenchProjects/:project/runs/:run
func (h *Handler) DeleteRun(c *gin.Context) {
	user, ok := userID(c)
	if !ok {
		return
	}
	project, ok := projectID(c)
	if !ok {
		return
	}
	out, err := h.App.DeleteRun(c.Request.Context(), user, project, c.Param("run"))
	if err != nil {
		fail(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	httpdto.Success(c, out)
}
