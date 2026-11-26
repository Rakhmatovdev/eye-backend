package security

import (
	"context"
	"errors"
	"testing"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"
	"go.uber.org/zap"
)

func TestMissingSecurityTargetsAreNotReportedAsUpdated(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	operations := []struct {
		name string
		run  func(*Service) error
	}{
		{name: "incident status", run: func(s *Service) error { return s.UpdateIncidentStatus(context.Background(), "missing", "resolved") }},
		{name: "incident assignment", run: func(s *Service) error { return s.AssignIncident(context.Background(), "missing", "analyst") }},
		{name: "blocklist removal", run: func(s *Service) error { return s.RemoveFromBlocklist(context.Background(), "missing") }},
	}
	for _, operation := range operations {
		operation := operation
		mt.Run(operation.name, func(mt *mtest.T) {
			svc := NewService(mt.DB, zap.NewNop())
			mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 0}, bson.E{Key: "nModified", Value: 0}))
			if err := operation.run(svc); !errors.Is(err, mongo.ErrNoDocuments) {
				mt.Fatalf("expected mongo.ErrNoDocuments, got %v", err)
			}
		})
	}
}
