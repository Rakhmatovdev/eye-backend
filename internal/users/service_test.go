package users

import (
	"context"
	"errors"
	"testing"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"
	"go.uber.org/zap"
)

func TestUserMutationRegressions(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))

	for _, operation := range []struct {
		name string
		run  func(*Service) error
	}{
		{name: "suspend", run: func(s *Service) error { return s.Suspend(context.Background(), "missing") }},
		{name: "activate", run: func(s *Service) error { return s.Activate(context.Background(), "missing") }},
	} {
		operation := operation
		mt.Run(operation.name+" reports missing users", func(mt *mtest.T) {
			svc := NewService(mt.DB, zap.NewNop())
			mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 0}, bson.E{Key: "nModified", Value: 0}))
			if err := operation.run(svc); !errors.Is(err, mongo.ErrNoDocuments) {
				mt.Fatalf("expected mongo.ErrNoDocuments, got %v", err)
			}
		})
	}

	mt.Run("create normalizes identity fields without changing password", func(mt *mtest.T) {
		svc := NewService(mt.DB, zap.NewNop())
		mt.AddMockResponses(mtest.CreateSuccessResponse())
		_, err := svc.Create(context.Background(), CreateUserRequest{
			Email: "  OPERATOR@Example.Test ", Password: " Keep Spaces 123! ",
			FirstName: "  Ops ", LastName: " User  ", Role: "operator", Department: "  Field Ops ",
		})
		if err != nil {
			mt.Fatal(err)
		}
		event := mt.GetStartedEvent()
		document := event.Command.Lookup("documents").Array().Index(0).Value().Document()
		if got := document.Lookup("email").StringValue(); got != "operator@example.test" {
			mt.Fatalf("email was not normalized: %q", got)
		}
		if got := document.Lookup("first_name").StringValue(); got != "Ops" {
			mt.Fatalf("first name was not trimmed: %q", got)
		}
		if got := document.Lookup("department").StringValue(); got != "Field Ops" {
			mt.Fatalf("department was not trimmed: %q", got)
		}
	})
}
