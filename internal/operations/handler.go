package operations

import (
	"errors"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	mw "intelligence-platform/pkg/middleware"
	"os"
	"path/filepath"
)

type Handler struct{ s *Service }

func NewHandler(s *Service) *Handler { return &Handler{s} }
func respond(c *gin.Context, v any, err error) {
	if err == nil {
		c.JSON(200, gin.H{"success": true, "data": v})
		return
	}
	status, message := 500, "Operations service unavailable"
	switch {
	case errors.Is(err, ErrInvalid):
		status = 400
		message = err.Error()
	case errors.Is(err, ErrDisabled):
		status = 409
		message = err.Error()
	case errors.Is(err, ErrIntegrity):
		status = 409
		message = err.Error()
	case errors.Is(err, mongo.ErrNoDocuments):
		status = 404
		message = "Record not found"
	}
	c.JSON(status, gin.H{"success": false, "error": gin.H{"message": message}})
}
func (h *Handler) Register(r *gin.RouterGroup, admin gin.HandlerFunc) {
	g := r.Group("/operations", admin)
	g.GET("/settings", h.Settings)
	g.PUT("/settings", h.SaveSettings)
	g.GET("/backups", h.Jobs)
	g.POST("/backups", h.Backup)
	g.POST("/backups/:id/verify", h.Verify)
	g.GET("/backups/:id/download", h.Download)
	g.GET("/traces", h.Traces)
	g.GET("/sources", h.Sources)
	g.GET("/service-level", h.ServiceLevel)
	g.POST("/ai-evaluation", h.EvaluateAI)
	g.GET("/ai-evaluation", h.LastEvaluation)
	g.GET("/readiness", h.Readiness)
}
func (h *Handler) Settings(c *gin.Context) {
	v, e := h.s.Settings(c.Request.Context())
	respond(c, v, e)
}
func (h *Handler) SaveSettings(c *gin.Context) {
	var in Settings
	if c.ShouldBindJSON(&in) != nil {
		respond(c, nil, ErrInvalid)
		return
	}
	v, e := h.s.SaveSettings(c.Request.Context(), in)
	respond(c, v, e)
}
func (h *Handler) Jobs(c *gin.Context) { v, e := h.s.Jobs(c.Request.Context()); respond(c, v, e) }
func (h *Handler) Backup(c *gin.Context) {
	v, e := h.s.Submit(c.Request.Context(), mw.GetUserID(c), "backup", "")
	respond(c, v, e)
}
func (h *Handler) Verify(c *gin.Context) {
	v, e := h.s.Submit(c.Request.Context(), mw.GetUserID(c), "verify", c.Param("id"))
	respond(c, v, e)
}
func (h *Handler) Traces(c *gin.Context) {
	v, e := h.s.Traces(c.Request.Context(), c.Query("request_id"))
	respond(c, v, e)
}
func (h *Handler) Sources(c *gin.Context) {
	v, e := h.s.SourceHealth(c.Request.Context())
	respond(c, v, e)
}
func (h *Handler) ServiceLevel(c *gin.Context) {
	v, e := h.s.ServiceLevel(c.Request.Context())
	respond(c, v, e)
}
func (h *Handler) Download(c *gin.Context) {
	id := c.Param("id")
	if !validBackupID(id) {
		respond(c, nil, ErrInvalid)
		return
	}
	var j Job
	if err := h.s.db.Collection("operational_jobs").FindOne(c.Request.Context(), bson.M{"_id": id, "kind": "backup", "status": "completed"}).Decode(&j); err != nil {
		respond(c, nil, err)
		return
	}
	path := filepath.Join(h.s.root, id+".kzb")
	if _, err := os.Stat(path); err != nil {
		respond(c, nil, mongo.ErrNoDocuments)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.FileAttachment(path, "koz-backup-"+id+".kzb")
}
