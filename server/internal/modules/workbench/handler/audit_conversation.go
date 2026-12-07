package handler

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	aihandler "github.com/yyhuni/lunafox/server/internal/modules/aiworkbench/handler"
	"github.com/yyhuni/lunafox/server/internal/modules/httpdto"
	app "github.com/yyhuni/lunafox/server/internal/modules/workbench/application"
)

type conversationResponse struct {
	Name string `json:"name"`
	app.AuditConversation
}

func conversationDTO(item app.AuditConversation) conversationResponse {
	return conversationResponse{Name: httpdto.WorkbenchConversationName(item.ID), AuditConversation: item}
}

// GET /v1/workbenchConversations
func (h *Handler) Conversations(c *gin.Context) {
	user, ok := userID(c)
	if !ok {
		return
	}
	var before int64
	if raw := c.Query("before"); raw != "" {
		value, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || value <= 0 {
			httpdto.BadRequest(c, "Invalid conversation cursor")
			return
		}
		before = value
	}
	items, err := h.App.Conversations(c.Request.Context(), user, before)
	if err != nil {
		fail(c, err)
		return
	}
	next := ""
	if len(items) > 50 {
		items = items[:50]
		next = strconv.FormatInt(items[49].ID, 10)
	}
	out := make([]conversationResponse, 0, len(items))
	for _, item := range items {
		out = append(out, conversationDTO(item))
	}
	c.Header("Cache-Control", "no-store")
	httpdto.Success(c, gin.H{"conversations": out, "nextBefore": next})
}

// GET /v1/workbenchConversations/:conversation
// DELETE /v1/workbenchConversations/:conversation
func (h *Handler) Conversation(c *gin.Context) {
	user, ok := userID(c)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(c.Param("conversation"), 10, 64)
	if err != nil || id <= 0 {
		httpdto.BadRequest(c, "Invalid conversation ID")
		return
	}
	if c.Request.Method == http.MethodDelete {
		if h.Deletion != nil {
			aihandler.DeleteAIResource(c, h.Deletion, user, "task_conversation", c.Param("conversation"))
			return
		}
		if err = h.App.DeleteConversation(c.Request.Context(), user, id); err != nil {
			fail(c, err)
			return
		}
		c.Status(http.StatusNoContent)
		return
	}
	item, err := h.App.Conversation(c.Request.Context(), user, id)
	if err != nil {
		fail(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	httpdto.Success(c, conversationDTO(*item))
}
