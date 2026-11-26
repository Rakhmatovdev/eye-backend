package operations

import (
	"context"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/ai"
	"time"
)

type Readiness struct {
	Version          string     `json:"version"`
	SchemaVersion    int        `json:"schema_version"`
	BackupConfigured bool       `json:"backup_configured"`
	LastVerified     *time.Time `json:"last_verified,omitempty"`
	ContractPassed   bool       `json:"contract_passed"`
	Ready            bool       `json:"ready"`
}

func (s *Service) Readiness(ctx context.Context) (Readiness, error) {
	out := Readiness{Version: s.version, BackupConfigured: len(s.key) >= 32, ContractPassed: ai.ContractEvaluation().Passed}
	if out.Version == "" {
		out.Version = "development"
	}
	if err := s.db.Client().Ping(ctx, nil); err != nil {
		return out, err
	}
	var migration struct {
		Version int `bson:"_id"`
	}
	if s.db.Collection("schema_migrations").FindOne(ctx, bson.M{}, options.FindOne().SetSort(bson.D{{Key: "_id", Value: -1}})).Decode(&migration) == nil {
		out.SchemaVersion = migration.Version
	}
	var backup Job
	if s.db.Collection("operational_jobs").FindOne(ctx, bson.M{"kind": "backup", "status": "completed", "verified_at": bson.M{"$gte": time.Now().UTC().Add(-14 * 24 * time.Hour)}}, options.FindOne().SetSort(bson.D{{Key: "verified_at", Value: -1}})).Decode(&backup) == nil {
		out.LastVerified = backup.VerifiedAt
	}
	out.Ready = out.SchemaVersion >= 1 && out.BackupConfigured && out.LastVerified != nil && out.ContractPassed
	return out, nil
}
func (h *Handler) Readiness(c *gin.Context) {
	v, e := h.s.Readiness(c.Request.Context())
	respond(c, v, e)
}
