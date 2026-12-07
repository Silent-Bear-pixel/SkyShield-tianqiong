package router

import (
	"github.com/gin-gonic/gin"
	"github.com/yyhuni/lunafox/server/internal/modules/workbench/handler"
)

func RegisterWorkbenchRoutes(protected *gin.RouterGroup, h *handler.Handler) {
	protected.GET("/workbenchConversations", h.Conversations)
	protected.GET("/workbenchConversations/:conversation", h.Conversation)
	protected.DELETE("/workbenchConversations/:conversation", h.Conversation)
	protected.GET("/workbenchOverview", h.Overview)
	protected.GET("/workbenchProjects", h.Projects)
	protected.POST("/workbenchProjects", h.Projects)
	protected.GET("/workbenchProjects/:project", h.Project)
	protected.DELETE("/workbenchProjects/:project", h.DeleteProject)
	protected.GET("/workbenchProjects/:project/revisions", h.Revisions)
	protected.POST("/workbenchProjects/:project/revisions", h.Revisions)
	protected.GET("/workbenchProjects/:project/runs", h.Runs)
	protected.POST("/workbenchProjects/:project/runs", h.Runs)
	protected.DELETE("/workbenchProjects/:project/runs/:run", h.DeleteRun)
	protected.GET("/workbenchProjects/:project/runs/:run/findings", h.Findings)
	protected.GET("/workbenchProjects/:project/runs/:run/report", h.Report)
}
