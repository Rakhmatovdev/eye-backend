package jobs

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/mongo"
	mw "intelligence-platform/pkg/middleware"
)

type Handler struct{ s *Service }

func NewHandler(s *Service) *Handler { return &Handler{s} }
func fail(c *gin.Context, err error) {
	status := http.StatusInternalServerError
	message := "Job service is unavailable"
	switch {
	case errors.Is(err, ErrInvalid):
		status = 400
		message = err.Error()
	case errors.Is(err, ErrConflict):
		status = 409
		message = err.Error()
	case errors.Is(err, ErrForbidden):
		status = 403
		message = err.Error()
	case errors.Is(err, ErrExpired):
		status = 410
		message = err.Error()
	case errors.Is(err, mongo.ErrNoDocuments):
		status = 404
		message = "Job not found"
	}
	c.JSON(status, gin.H{"error": gin.H{"message": message}})
}
func (h *Handler) SubmitImport(c *gin.Context) {
	var req ImportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, ErrInvalid)
		return
	}
	j, err := h.s.SubmitImportKey(c.Request.Context(), mw.GetUserID(c), req, c.GetHeader("Idempotency-Key"))
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(202, gin.H{"data": j})
}
func (h *Handler) SubmitExport(c *gin.Context) {
	var req ExportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, ErrInvalid)
		return
	}
	j, err := h.s.SubmitExportKey(c.Request.Context(), mw.GetUserID(c), req, c.GetHeader("Idempotency-Key"))
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(202, gin.H{"data": j})
}
func (h *Handler) Get(c *gin.Context) {
	j, err := h.s.Get(c.Request.Context(), c.Param("id"), mw.GetUserID(c), strings.EqualFold(mw.GetUserRole(c), "admin"))
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(200, gin.H{"data": j})
}
func (h *Handler) List(c *gin.Context) {
	items, err := h.s.List(c.Request.Context(), mw.GetUserID(c))
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(200, gin.H{"data": items})
}
func (h *Handler) Cancel(c *gin.Context) {
	if err := h.s.Cancel(c.Request.Context(), c.Param("id"), mw.GetUserID(c), strings.EqualFold(mw.GetUserRole(c), "admin")); err != nil {
		fail(c, err)
		return
	}
	c.Status(204)
}
func (h *Handler) Download(c *gin.Context) {
	_, stream, err := h.s.Download(c.Request.Context(), c.Param("id"), mw.GetUserID(c), strings.EqualFold(mw.GetUserRole(c), "admin"))
	if err != nil {
		fail(c, err)
		return
	}
	defer stream.Close()
	c.Header("Content-Disposition", "attachment; filename=entities.csv")
	c.Header("Cache-Control", "no-store")
	c.DataFromReader(200, stream.GetFile().Length, "text/csv; charset=utf-8", stream, nil)
}
