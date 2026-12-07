package router

import (
	"github.com/gin-gonic/gin"
	"github.com/yyhuni/lunafox/server/internal/modules/firmware/handler"
	"github.com/yyhuni/lunafox/server/internal/modules/httpdto"
)

func RegisterFirmwareRoutes(g *gin.RouterGroup, h *handler.Handler) {
	g.GET("/firmwareVulnerabilities", h.Vulnerabilities)
	g.GET("/firmwareVulnerabilities/:vulnerability", h.Vulnerability)
	g.GET("/firmwareVulnerabilities/:vulnerability/occurrences", h.VulnerabilityOccurrences)
	g.GET("/firmwareVulnerabilities:method", func(c *gin.Context) {
		httpdto.DispatchCustomMethod(c, "method", map[string]gin.HandlerFunc{"export": h.ExportVulnerabilities})
	})
	g.POST("/firmwareVulnerabilities:method", func(c *gin.Context) {
		httpdto.DispatchCustomMethod(c, "method", map[string]gin.HandlerFunc{"batchReview": h.ReviewVulnerabilities, "batchDelete": h.DeleteVulnerabilities})
	})
	g.DELETE("/firmwareTasks/:task", h.DeleteTask)
	g.DELETE("/firmwareProjects/:project/runs/:run", h.Run)
	g.GET("/firmwareOverview", h.Overview)
	g.GET("/firmwareCapabilities", h.Capabilities)
	g.GET("/firmwareBaseline", h.Baseline)
	g.GET("/firmwareProjects", h.Projects)
	g.POST("/firmwareProjects", h.Projects)
	g.GET("/firmwareProjects/:project", h.Project)
	g.DELETE("/firmwareProjects/:project", h.Project)
	g.GET("/firmwareProjects/:project/images", h.Images)
	g.POST("/firmwareProjects/:project/images", h.Images)
	g.GET("/firmwareProjects/:project/runs", h.Runs)
	g.POST("/firmwareProjects/:project/runs", h.Runs)
	g.GET("/firmwareProjects/:project/runs/:run", h.Run)
	g.GET("/firmwareProjects/:project/runs/:run/report", h.Report)
	g.GET("/firmwareProjects/:project/runs/:run/evidence", h.Evidence)
	g.GET("/firmwareProjects/:project/runs/:run/evidence/:evidence", h.Evidence)
	g.GET("/firmwareConversations", h.Conversations)
	g.GET("/firmwareConversations/:conversation", h.Conversation)
	g.DELETE("/firmwareConversations/:conversation", h.Conversation)
}
