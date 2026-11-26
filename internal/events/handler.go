package events

import (
	stderrors "errors"
	"net/http"

	"intelligence-platform/pkg/errors"
	mw "intelligence-platform/pkg/middleware"
	"intelligence-platform/pkg/pagination"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/mongo"
)

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

// List godoc - GET /api/v1/timeline?type=&entity_id=&page=&limit=
func (h *Handler) List(c *gin.Context) {
	pg, ok := pagination.Parse(c.Query("page"), c.Query("limit"))
	var pgPtr *pagination.Params
	if ok {
		pgPtr = &pg
	}

	list, total, err := h.svc.ListAccessible(c.Request.Context(), c.Query("type"), c.Query("entity_id"), mw.GetClearanceLevel(c), mw.GetUserRole(c) == "admin", pgPtr)
	if err != nil {
		errors.Internal(c, err)
		return
	}

	if ok {
		errors.OKWithMeta(c, list, pg.ToMeta(total))
		return
	}
	errors.OK(c, list)
}

// Create godoc - POST /api/v1/timeline
func (h *Handler) Create(c *gin.Context) {
	var req CreateEventRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	e, err := h.svc.CreateAccessible(c.Request.Context(), req, mw.GetClearanceLevel(c), mw.GetUserRole(c) == "admin")
	if err != nil {
		if stderrors.Is(err, ErrEventEntityForbidden) {
			errors.FailMsg(c, http.StatusForbidden, err.Error())
			return
		}
		if stderrors.Is(err, ErrEventEntityRequired) {
			errors.FailMsg(c, http.StatusBadRequest, err.Error())
			return
		}
		if stderrors.Is(err, mongo.ErrNoDocuments) {
			errors.Fail(c, errors.ErrNotFound)
			return
		}
		errors.Internal(c, err)
		return
	}
	errors.Created(c, e)
}
