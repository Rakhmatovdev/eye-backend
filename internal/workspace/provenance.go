package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
)

// A content checksum detects edits to the persisted snapshot. It is not a
// digital signature; original file integrity has its own verification action.
func evidenceChecksum(e Evidence) string {
	e.SnapshotSHA256 = ""
	e.CreatedAt = e.CreatedAt.UTC().Truncate(time.Millisecond)
	b, _ := json.Marshal(e)
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:])
}

// Review metadata is mutable; the report's source content is immutable.
func reportChecksum(r Report) (string, error) {
	b, err := json.Marshal(struct {
		Title          string     `json:"title"`
		Summary        string     `json:"summary"`
		Classification string     `json:"classification"`
		Evidence       []Evidence `json:"evidence"`
	}{r.Title, r.Summary, r.Classification, r.Evidence})
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

type EvidenceVerification struct {
	ID             string `json:"id"`
	Status         string `json:"status"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	ActualSHA256   string `json:"actual_sha256"`
}

func (s *Service) VerifyEvidence(ctx context.Context, caseID, evidenceID string, a Actor) (*EvidenceVerification, error) {
	if _, err := s.access(ctx, caseID, a, false); err != nil {
		return nil, err
	}
	f := scoped(caseID, a)
	f["_id"] = evidenceID
	var evidence Evidence
	if err := s.db.Collection("case_evidence").FindOne(ctx, bson.M(f)).Decode(&evidence); err != nil {
		return nil, err
	}
	out := &EvidenceVerification{ID: evidenceID, Status: "unrecorded", ExpectedSHA256: evidence.SnapshotSHA256, ActualSHA256: evidenceChecksum(evidence)}
	if evidence.SnapshotSHA256 != "" {
		out.Status = "mismatch"
		if out.ExpectedSHA256 == out.ActualSHA256 {
			out.Status = "verified"
		}
	}
	return out, nil
}
func (h *Handler) VerifyEvidence(c *gin.Context) {
	v, err := h.svc.VerifyEvidence(c.Request.Context(), c.Param("id"), c.Param("evidenceId"), actor(c))
	result(c, v, err)
}
