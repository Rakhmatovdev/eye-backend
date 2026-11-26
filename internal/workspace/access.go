package workspace

import (
	"context"

	"intelligence-platform/internal/accesscontrol"

	"github.com/gin-gonic/gin"
)

type CaseAccess struct {
	Classification string        `json:"classification"`
	ProjectID      *string       `json:"project_id,omitempty"`
	CanRead        bool          `json:"can_read"`
	CanWrite       bool          `json:"can_write"`
	CanReview      bool          `json:"can_review"`
	CanExport      bool          `json:"can_export"`
	Clearance      int           `json:"clearance"`
	Participants   []Participant `json:"participants"`
}

func (s *Service) Access(ctx context.Context, id string, a Actor) (*CaseAccess, error) {
	c, err := s.access(ctx, id, a, false)
	if err != nil {
		return nil, err
	}
	workspace, err := s.Context(ctx, id, a)
	if err != nil {
		return nil, err
	}
	read, write := true, true
	if !a.Admin {
		rbac := accesscontrol.NewRBACService(s.db, s.log)
		read, err = rbac.HasPermission(ctx, a.ID, "cases", "read")
		if err != nil {
			return nil, err
		}
		write, err = rbac.HasPermission(ctx, a.ID, "cases", "write")
		if err != nil {
			return nil, err
		}
	}
	return &CaseAccess{Classification: c.Classification, ProjectID: c.ProjectID, CanRead: read, CanWrite: write && workspace.CanWrite, CanReview: write && workspace.CanReview, CanExport: read, Clearance: a.Clearance, Participants: workspace.Participants}, nil
}
func (h *Handler) Access(c *gin.Context) {
	v, err := h.svc.Access(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, err)
}
