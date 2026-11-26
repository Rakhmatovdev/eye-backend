package ai

import (
	stderrors "errors"
	"net/http"
	"strconv"
	"strings"

	"intelligence-platform/pkg/errors"
	mw "intelligence-platform/pkg/middleware"

	"github.com/gin-gonic/gin"
)

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

// Chat godoc - POST /api/v1/ai/chat
// Every successful exchange is saved to the `ai_chats` collection
// (best-effort — a persistence failure never fails the chat response).
func (h *Handler) Chat(c *gin.Context) {
	var req ChatRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}

	if len(req.Message) > 8000 || len(req.Context) > 2000 || len(req.History) > 20 || len(req.EntityIDs) > 20 {
		errors.FailMsg(c, http.StatusBadRequest, "chat input exceeds allowed limits")
		return
	}
	for _, turn := range req.History {
		if len(turn.Content) > 8000 {
			errors.FailMsg(c, http.StatusBadRequest, "history turn too large")
			return
		}
	}
	resp, err := h.svc.Chat(c.Request.Context(), req, Scope{Clearance: mw.GetClearanceLevel(c), Admin: strings.EqualFold(mw.GetUserRole(c), "admin")})
	if err != nil {
		errors.FailMsg(c, http.StatusServiceUnavailable, "Authorized evidence could not be loaded")
		return
	}
	h.svc.SaveChat(c.Request.Context(), mw.GetUserID(c), req.Message, resp)

	errors.OK(c, resp)
}

// History godoc - GET /api/v1/ai/history?limit=50 (auth)
// Returns the current user's most recent chat exchanges, oldest-first.
func (h *Handler) History(c *gin.Context) {
	userID := mw.GetUserID(c)
	if userID == "" {
		errors.Abort(c, errors.ErrUnauthorized)
		return
	}

	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	list, err := h.svc.History(c.Request.Context(), userID, limit, Scope{Clearance: mw.GetClearanceLevel(c), Admin: strings.EqualFold(mw.GetUserRole(c), "admin")})
	if err != nil {
		errors.Internal(c, err)
		return
	}

	errors.OK(c, list)
}

type RunAgentRequest struct {
	AgentType string `json:"agent_type" binding:"required"`
}

type ReviewProposalRequest struct {
	Decision string `json:"decision" binding:"required"` // "approved" or "rejected"
	Notes    string `json:"notes"`
}

// RunSpecialistAgent godoc - POST /api/v1/cases/:id/ai/agents/run
func (h *Handler) RunSpecialistAgent(c *gin.Context) {
	caseID := c.Param("id")
	var req RunAgentRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	scope := Scope{Clearance: mw.GetClearanceLevel(c), Admin: strings.EqualFold(mw.GetUserRole(c), "admin")}
	res, err := h.svc.RunSpecialistAgent(c.Request.Context(), caseID, req.AgentType, scope, mw.GetUserID(c))
	if err != nil {
		if stderrors.Is(err, ErrUnknownAgent) {
			errors.FailMsg(c, http.StatusBadRequest, err.Error())
			return
		}
		errors.Internal(c, err)
		return
	}
	errors.OK(c, res)
}

// ListProposals godoc - GET /api/v1/cases/:id/ai/proposals?status=pending
func (h *Handler) ListProposals(c *gin.Context) {
	caseID := c.Param("id")
	status := c.Query("status")
	list, err := h.svc.ListCaseProposals(c.Request.Context(), caseID, status)
	if err != nil {
		errors.Internal(c, err)
		return
	}
	errors.OK(c, list)
}

// ReviewProposal godoc - POST /api/v1/ai/proposals/:proposalId/decision
func (h *Handler) ReviewProposal(c *gin.Context) {
	proposalID := c.Param("proposalId")
	var req ReviewProposalRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := h.svc.ReviewProposal(c.Request.Context(), proposalID, req.Decision, req.Notes, mw.GetUserID(c))
	if err != nil {
		if stderrors.Is(err, ErrProposalNotFound) {
			errors.Fail(c, errors.ErrNotFound)
			return
		}
		if stderrors.Is(err, ErrProposalFinalized) {
			errors.FailMsg(c, http.StatusConflict, err.Error())
			return
		}
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	errors.OK(c, updated)
}
