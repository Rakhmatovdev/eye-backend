package workflow

import (
	"errors"
	"net/http"
	"strings"

	apperrors "intelligence-platform/pkg/errors"
	mw "intelligence-platform/pkg/middleware"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/mongo"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) List(c *gin.Context) {
	items, err := h.svc.List(c.Request.Context(), c.Param("id"), mw.GetUserID(c), mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"))
	if err != nil {
		workflowError(c, err)
		return
	}
	apperrors.OK(c, items)
}

func (h *Handler) Create(c *gin.Context) {
	var req CreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	item, err := h.svc.Create(c.Request.Context(), c.Param("id"), mw.GetUserID(c), mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"), req)
	if err != nil {
		workflowError(c, err)
		return
	}
	apperrors.Created(c, item)
}

func (h *Handler) Update(c *gin.Context) {
	var req UpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	item, err := h.svc.Update(c.Request.Context(), c.Param("id"), c.Param("taskId"), mw.GetUserID(c), mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"), req)
	if err != nil {
		workflowError(c, err)
		return
	}
	apperrors.OK(c, item)
}

func (h *Handler) Transition(c *gin.Context) {
	var req TransitionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	item, err := h.svc.Transition(c.Request.Context(), c.Param("id"), c.Param("taskId"), mw.GetUserID(c), mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"), req)
	if err != nil {
		workflowError(c, err)
		return
	}
	apperrors.OK(c, item)
}

func workflowError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrForbidden):
		apperrors.FailMsg(c, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrInvalidWorkItem):
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrInvalidTransition):
		apperrors.FailMsg(c, http.StatusConflict, err.Error())
	case errors.Is(err, mongo.ErrNoDocuments):
		apperrors.Fail(c, apperrors.ErrNotFound)
	default:
		apperrors.Internal(c, err)
	}
}
