package field

import (
	"net/http"

	"intelligence-platform/pkg/errors"

	"github.com/gin-gonic/gin"
)

type Handler struct {
	svc *FieldOfficerService
}

func NewHandler(svc *FieldOfficerService) *Handler {
	return &Handler{svc: svc}
}

// FastCheck handles POST /api/v1/field/fast-check
func (h *Handler) FastCheck(c *gin.Context) {
	var req FastCheckRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	res, err := h.svc.FastCheck(c.Request.Context(), req)
	if err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": res})
}

// SyncBundle handles GET /api/v1/field/sync-bundle
func (h *Handler) SyncBundle(c *gin.Context) {
	bundle, err := h.svc.GenerateOfflineBundle(c.Request.Context())
	if err != nil {
		errors.FailMsg(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"bundle": bundle})
}
