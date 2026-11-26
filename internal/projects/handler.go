package projects

import (
	stderrors "errors"
	"net/http"
	"strings"

	"intelligence-platform/pkg/errors"
	mw "intelligence-platform/pkg/middleware"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/mongo"
)

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

func actor(c *gin.Context) (string, bool) {
	id := mw.GetUserID(c)
	return id, strings.EqualFold(mw.GetUserRole(c), "admin")
}

func handleProjectError(c *gin.Context, err error) {
	switch {
	case stderrors.Is(err, ErrForbidden):
		errors.FailMsg(c, http.StatusForbidden, "project access denied")
	case stderrors.Is(err, mongo.ErrNoDocuments):
		errors.Fail(c, errors.ErrNotFound)
	case stderrors.Is(err, ErrInvalidTitle):
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
	case stderrors.Is(err, ErrInvalidMembershipRole):
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
	default:
		errors.Internal(c, err)
	}
}

func (h *Handler) Create(c *gin.Context) {
	var req CreateProjectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}

	userID := mw.GetUserID(c)
	res, err := h.svc.Create(c.Request.Context(), userID, req)
	if err != nil {
		if stderrors.Is(err, ErrInvalidTitle) {
			errors.FailMsg(c, http.StatusBadRequest, err.Error())
			return
		}
		errors.Internal(c, err)
		return
	}

	errors.Created(c, res)
}

func (h *Handler) List(c *gin.Context) {
	userID, admin := actor(c)
	list, err := h.svc.List(c.Request.Context(), userID, admin)
	if err != nil {
		errors.Internal(c, err)
		return
	}

	errors.OK(c, list)
}

func (h *Handler) Get(c *gin.Context) {
	id := c.Param("id")
	userID, admin := actor(c)
	res, err := h.svc.Get(c.Request.Context(), id, userID, admin)
	if err != nil {
		handleProjectError(c, err)
		return
	}

	errors.OK(c, res)
}

// Update godoc - PATCH /api/v1/projects/:id {title?,description?,status?}
func (h *Handler) Update(c *gin.Context) {
	id := c.Param("id")
	var req UpdateProjectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}

	userID, admin := actor(c)
	res, err := h.svc.Update(c.Request.Context(), id, userID, admin, req)
	if err != nil {
		handleProjectError(c, err)
		return
	}

	errors.OK(c, res)
}

// Delete godoc - DELETE /api/v1/projects/:id
func (h *Handler) Delete(c *gin.Context) {
	id := c.Param("id")
	userID, admin := actor(c)
	if err := h.svc.Delete(c.Request.Context(), id, userID, admin); err != nil {
		handleProjectError(c, err)
		return
	}

	errors.OK(c, gin.H{"message": "project deleted"})
}

func (h *Handler) GetCases(c *gin.Context) {
	id := c.Param("id")
	userID, admin := actor(c)
	list, err := h.svc.GetCases(c.Request.Context(), id, userID, mw.GetClearanceLevel(c), admin)
	if err != nil {
		handleProjectError(c, err)
		return
	}

	errors.OK(c, list)
}

// AddCase godoc - POST /api/v1/projects/:id/cases {case_id}
func (h *Handler) AddCase(c *gin.Context) {
	id := c.Param("id")
	var req AddCaseRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}

	userID, admin := actor(c)
	if err := h.svc.AddCase(c.Request.Context(), id, req.CaseID, userID, mw.GetClearanceLevel(c), admin); err != nil {
		handleProjectError(c, err)
		return
	}

	errors.OK(c, gin.H{"message": "case added to project"})
}

// RemoveCase godoc - DELETE /api/v1/projects/:id/cases/:case_id
func (h *Handler) RemoveCase(c *gin.Context) {
	id := c.Param("id")
	caseID := c.Param("case_id")
	userID, admin := actor(c)
	if err := h.svc.RemoveCase(c.Request.Context(), id, caseID, userID, admin); err != nil {
		handleProjectError(c, err)
		return
	}

	errors.OK(c, gin.H{"message": "case removed from project"})
}

func (h *Handler) ListMembers(c *gin.Context) {
	userID, admin := actor(c)
	list, err := h.svc.ListMembers(c.Request.Context(), c.Param("id"), userID, admin)
	if err != nil {
		handleProjectError(c, err)
		return
	}
	errors.OK(c, list)
}

func (h *Handler) AddMember(c *gin.Context) {
	var req AddMemberRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	userID, admin := actor(c)
	member, err := h.svc.AddMember(c.Request.Context(), c.Param("id"), userID, admin, req)
	if err != nil {
		handleProjectError(c, err)
		return
	}
	errors.Created(c, member)
}

func (h *Handler) RemoveMember(c *gin.Context) {
	userID, admin := actor(c)
	if err := h.svc.RemoveMember(c.Request.Context(), c.Param("id"), c.Param("user_id"), userID, admin); err != nil {
		handleProjectError(c, err)
		return
	}
	errors.OK(c, gin.H{"message": "project member removed"})
}

func (h *Handler) ListMemberCandidates(c *gin.Context) {
	userID, admin := actor(c)
	list, err := h.svc.SearchCandidates(c.Request.Context(), c.Param("id"), userID, admin, c.Query("q"))
	if err != nil {
		handleProjectError(c, err)
		return
	}
	errors.OK(c, list)
}

