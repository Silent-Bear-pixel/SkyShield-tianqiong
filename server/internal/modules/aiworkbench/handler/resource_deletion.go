package handler

import (
	"errors"
	"strconv"

	"github.com/gin-gonic/gin"
	app "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/application"
	"github.com/yyhuni/lunafox/server/internal/modules/httpdto"
)

type ResourceDeletionHandler struct{ Service *app.ResourceDeletionService }

func DeleteAIResource(c *gin.Context, s *app.ResourceDeletionService, user int, kind, id string) {
	remove, err := strconv.ParseBool(c.DefaultQuery("deleteVulnerabilities", "false"))
	if err != nil {
		httpdto.BadRequest(c, "删除选项无效")
		return
	}
	result, err := s.Delete(c.Request.Context(), user, kind, id, remove)
	if err != nil {
		if s.Log != nil {
			s.Log("AI resource deletion failed", err)
		}
		deletionError(c, err)
		return
	}
	httpdto.Success(c, gin.H{"items": []app.DeletionResult{result}})
}
func deletionError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, app.ErrInvalidInput):
		httpdto.BadRequest(c, err.Error())
	case errors.Is(err, app.ErrTaskNotFound), errors.Is(err, app.ErrConversationNotFound):
		httpdto.NotFound(c, "记录不存在或无权删除")
	case errors.Is(err, app.ErrDeletionBusy):
		httpdto.Conflict(c, err.Error())
	default:
		httpdto.InternalError(c, "删除失败，请重试")
	}
}
func (h *ResourceDeletionHandler) Task(c *gin.Context) {
	user, ok := conversationUser(c)
	if !ok {
		return
	}
	DeleteAIResource(c, h.Service, user, "task", c.Param("task"))
}
func (h *ResourceDeletionHandler) Batch(kind string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := conversationUser(c)
		if !ok {
			return
		}
		var input struct {
			IDs                   []string `json:"ids"`
			DeleteVulnerabilities bool     `json:"deleteVulnerabilities"`
		}
		if !httpdto.BindJSON(c, &input) {
			return
		}
		items, err := h.Service.Batch(c.Request.Context(), user, kind, input.IDs, input.DeleteVulnerabilities)
		if err != nil {
			deletionError(c, err)
			return
		}
		httpdto.Success(c, gin.H{"items": items})
	}
}
