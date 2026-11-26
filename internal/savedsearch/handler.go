package savedsearch

import (
	stderrors "errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/mongo"
	apperrors "intelligence-platform/pkg/errors"
	"intelligence-platform/pkg/middleware"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) List(c *gin.Context) {
	items, err := h.svc.List(c.Request.Context(), middleware.GetUserID(c))
	if err != nil {
		apperrors.Internal(c, err)
		return
	}
	apperrors.OK(c, items)
}

func (h *Handler) Create(c *gin.Context) {
	var req SaveRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	item, err := h.svc.Create(c.Request.Context(), middleware.GetUserID(c), req)
	if err != nil {
		switch {
		case stderrors.Is(err, ErrInvalid):
			apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		case stderrors.Is(err, ErrDuplicate):
			apperrors.Fail(c, apperrors.ErrConflict)
		case stderrors.Is(err, ErrLimit):
			apperrors.FailMsg(c, http.StatusConflict, err.Error())
		default:
			apperrors.Internal(c, err)
		}
		return
	}
	apperrors.Created(c, item)
}

func (h *Handler) Delete(c *gin.Context) {
	err := h.svc.Delete(c.Request.Context(), middleware.GetUserID(c), c.Param("id"))
	if err != nil {
		if stderrors.Is(err, mongo.ErrNoDocuments) {
			apperrors.Fail(c, apperrors.ErrNotFound)
		} else {
			apperrors.Internal(c, err)
		}
		return
	}
	apperrors.OK(c, gin.H{"message": "saved search deleted"})
}

func (h *Handler) SetAlerts(c *gin.Context) {
	var in struct {
		Enabled *bool `json:"alerts_enabled" binding:"required"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, "alerts_enabled is required")
		return
	}
	item, err := h.svc.SetAlerts(c.Request.Context(), middleware.GetUserID(c), c.Param("id"), *in.Enabled)
	if stderrors.Is(err, mongo.ErrNoDocuments) {
		apperrors.Fail(c, apperrors.ErrNotFound)
		return
	}
	if err != nil {
		apperrors.Internal(c, err)
		return
	}
	apperrors.OK(c, item)
}
