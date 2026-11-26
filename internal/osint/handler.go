package osint

import (
	"net/http"

	"intelligence-platform/pkg/errors"

	"github.com/gin-gonic/gin"
)

type Handler struct {
	svc *OSINTService
}

func NewHandler(svc *OSINTService) *Handler {
	return &Handler{svc: svc}
}

// Profile handles POST /api/v1/osint/profile
func (h *Handler) Profile(c *gin.Context) {
	var req struct {
		Query string `json:"query"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	fp, err := h.svc.BuildDigitalFootprint(c.Request.Context(), req.Query)
	if err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": fp})
}
