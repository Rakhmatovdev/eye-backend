package collaboration

import (
	"net/http"

	"intelligence-platform/pkg/errors"

	"github.com/gin-gonic/gin"
)

type Handler struct {
	svc *WarRoomService
}

func NewHandler(svc *WarRoomService) *Handler {
	return &Handler{svc: svc}
}

// GetBoard handles GET /api/v1/cases/:id/warroom/board
func (h *Handler) GetBoard(c *gin.Context) {
	caseID := c.Param("id")
	board, err := h.svc.GetBoard(c.Request.Context(), caseID)
	if err != nil {
		errors.FailMsg(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": board})
}

// SaveBoard handles PUT /api/v1/cases/:id/warroom/board
func (h *Handler) SaveBoard(c *gin.Context) {
	caseID := c.Param("id")
	var board WarRoomBoard
	if err := c.ShouldBindJSON(&board); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	board.CaseID = caseID
	if err := h.svc.UpdateBoard(c.Request.Context(), &board); err != nil {
		errors.FailMsg(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "saved", "version": board.Version})
}

// Presence handles GET & POST /api/v1/cases/:id/warroom/presence
func (h *Handler) GetPresence(c *gin.Context) {
	caseID := c.Param("id")
	users := h.svc.GetLivePresence(caseID)
	c.JSON(http.StatusOK, gin.H{"active_users": users})
}

func (h *Handler) UpdatePresence(c *gin.Context) {
	caseID := c.Param("id")
	var p UserPresence
	if err := c.ShouldBindJSON(&p); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	h.svc.UpdatePresence(caseID, p)
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}
