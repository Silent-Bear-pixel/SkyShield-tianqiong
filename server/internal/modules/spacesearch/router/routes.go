package router

import (
	"github.com/gin-gonic/gin"
	"github.com/yyhuni/lunafox/server/internal/modules/spacesearch/handler"
)

func RegisterSpaceSearchRoutes(protected *gin.RouterGroup, handlers ...*handler.SearchHandler) {
	for _, h := range handlers {
		protected.GET("/"+string(h.Provider)+"Settings/current", h.Status)
		protected.PUT("/"+string(h.Provider)+"Settings/current", h.Save)
		protected.DELETE("/"+string(h.Provider)+"Settings/current", h.Clear)
		protected.POST("/"+string(h.Provider)+"Settings/current/test", h.Test)
		protected.POST("/"+string(h.Provider)+"Searches", h.Search)
		protected.POST("/"+string(h.Provider)+"Searches/:search/import", h.Import)
	}
}
