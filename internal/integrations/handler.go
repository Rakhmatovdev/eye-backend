package integrations

import (
	"errors"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/mongo"
	"intelligence-platform/internal/jobs"
	apperrors "intelligence-platform/pkg/errors"
	mw "intelligence-platform/pkg/middleware"
	"io"
	"strings"
)

type Handler struct{ s *Service }

func NewHandler(s *Service) *Handler { return &Handler{s} }
func result(c *gin.Context, v any, e error) {
	if e == nil {
		apperrors.OK(c, v)
		return
	}
	switch {
	case errors.Is(e, ErrInvalid), errors.Is(e, jobs.ErrInvalid):
		apperrors.FailMsg(c, 400, e.Error())
	case errors.Is(e, ErrForbidden), errors.Is(e, jobs.ErrForbidden):
		apperrors.FailMsg(c, 403, "integration access denied")
	case errors.Is(e, ErrConflict), errors.Is(e, jobs.ErrConflict):
		apperrors.FailMsg(c, 409, e.Error())
	case errors.Is(e, mongo.ErrNoDocuments):
		apperrors.FailMsg(c, 404, "integration not found")
	default:
		apperrors.Internal(c, e)
	}
}
func (h *Handler) List(c *gin.Context) {
	v, e := h.s.List(c.Request.Context(), mw.GetUserID(c))
	result(c, v, e)
}
func (h *Handler) Create(c *gin.Context) {
	var in ConnectorInput
	if e := c.ShouldBindJSON(&in); e != nil {
		result(c, nil, ErrInvalid)
		return
	}
	v, token, e := h.s.Create(c.Request.Context(), mw.GetUserID(c), in)
	result(c, gin.H{"connector": v, "webhook_token": token}, e)
}
func (h *Handler) Enabled(c *gin.Context) {
	var in struct {
		Enabled *bool `json:"enabled" binding:"required"`
	}
	if c.ShouldBindJSON(&in) != nil {
		result(c, nil, ErrInvalid)
		return
	}
	v, e := h.s.SetEnabled(c.Request.Context(), c.Param("id"), mw.GetUserID(c), *in.Enabled)
	result(c, v, e)
}
func (h *Handler) Rotate(c *gin.Context) {
	v, e := h.s.RotateToken(c.Request.Context(), c.Param("id"), mw.GetUserID(c))
	result(c, gin.H{"webhook_token": v}, e)
}
func (h *Handler) Runs(c *gin.Context) {
	v, e := h.s.Runs(c.Request.Context(), c.Param("id"), mw.GetUserID(c))
	result(c, v, e)
}
func (h *Handler) Pull(c *gin.Context) {
	v, e := h.s.Pull(c.Request.Context(), c.Param("id"), mw.GetUserID(c), c.GetHeader("Idempotency-Key"))
	result(c, v, e)
}
func (h *Handler) ListGateways(c *gin.Context) {
	result(c, ListGatewayTemplates(), nil)
}
func (h *Handler) PreviewGateway(c *gin.Context) {
	var in struct {
		GatewayID string                 `json:"gateway_id" binding:"required"`
		Query     string                 `json:"query"`
		RawRecord map[string]interface{} `json:"raw_record,omitempty"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		result(c, nil, ErrInvalid)
		return
	}
	if len(in.RawRecord) > 0 {
		rows, rels, norm, err := transformGatewayBatch(in.GatewayID, in.RawRecord)
		if err != nil {
			result(c, nil, err)
			return
		}
		tmpl, _ := findGatewayTemplate(in.GatewayID)
		result(c, &GatewayTransformResult{
			GatewayID:             tmpl.ID,
			Agency:                tmpl.Agency,
			Mode:                  "payload_transform",
			Entities:              rows,
			Relationships:         rels,
			NormalizedIdentifiers: norm,
		}, nil)
		return
	}
	res, err := SimulateGatewayQuery(in.GatewayID, in.Query)
	result(c, res, err)
}
func (h *Handler) Webhook(c *gin.Context) {
	b, e := io.ReadAll(io.LimitReader(c.Request.Body, 1<<20+1))
	if e != nil || len(b) > 1<<20 {
		result(c, nil, ErrInvalid)
		return
	}
	token := strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer ")
	v, e := h.s.Webhook(c.Request.Context(), c.Param("id"), token, c.GetHeader("X-Event-ID"), b)
	if e != nil {
		result(c, nil, e)
		return
	}
	result(c, gin.H{"job_id": v.JobID, "status": v.Status}, nil)
}
