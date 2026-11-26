package cases

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"
	"go.uber.org/zap"
)

func TestCaseTitleValidationBeforeDatabase(t *testing.T) {
	s := NewService(nil, zap.NewNop())
	for _, title := range []string{"", " \t\n", strings.Repeat("x", 201)} {
		if _, err := s.Create(context.Background(), "u", CreateCaseRequest{Title: title}); !errors.Is(err, ErrInvalidTitle) {
			t.Fatalf("invalid create title accepted: %q, %v", title, err)
		}
		if _, err := s.Update(context.Background(), "c", UpdateCaseRequest{Title: &title}); !errors.Is(err, ErrInvalidTitle) {
			t.Fatalf("invalid update title accepted: %q, %v", title, err)
		}
	}
	if title, err := validateTitle("  Tahlil  "); err != nil || title != "Tahlil" {
		t.Fatalf("title=%q err=%v", title, err)
	}
	if _, err := validateTitle(strings.Repeat("ў", 200)); err != nil {
		t.Fatal("length must count characters rather than bytes")
	}
}

func TestCaseEntityReferences(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("missing case does not create a relation", func(mt *mtest.T) {
		s := NewService(mt.DB, zap.NewNop())
		mt.AddMockResponses(mtest.CreateCursorResponse(0, mt.DB.Name()+".cases", mtest.FirstBatch))
		if err := s.AddEntity(context.Background(), "missing", "e", "u"); !errors.Is(err, mongo.ErrNoDocuments) {
			mt.Fatal(err)
		}
		if len(mt.GetAllStartedEvents()) != 1 {
			mt.Fatal("unexpected write")
		}
	})
	mt.Run("missing entity does not create a relation", func(mt *mtest.T) {
		s := NewService(mt.DB, zap.NewNop())
		mt.AddMockResponses(
			mtest.CreateCursorResponse(0, mt.DB.Name()+".cases", mtest.FirstBatch, bson.D{{Key: "_id", Value: "c"}}),
			mtest.CreateCursorResponse(0, mt.DB.Name()+".entities", mtest.FirstBatch),
		)
		if err := s.AddEntity(context.Background(), "c", "missing", "u"); !errors.Is(err, mongo.ErrNoDocuments) {
			mt.Fatal(err)
		}
		if len(mt.GetAllStartedEvents()) != 2 {
			mt.Fatal("unexpected write")
		}
	})
	mt.Run("missing case is not an empty entity list", func(mt *mtest.T) {
		s := NewService(mt.DB, zap.NewNop())
		mt.AddMockResponses(mtest.CreateCursorResponse(0, mt.DB.Name()+".cases", mtest.FirstBatch))
		if _, err := s.GetEntities(context.Background(), "missing"); !errors.Is(err, mongo.ErrNoDocuments) {
			mt.Fatal(err)
		}
	})
}

func TestCaseAccessHidesSecretFromLowerClearance(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("classification gate precedes project membership lookup", func(mt *mtest.T) {
		s := NewService(mt.DB, zap.NewNop())
		mt.AddMockResponses(mtest.CreateCursorResponse(0, mt.DB.Name()+".cases", mtest.FirstBatch, bson.D{{Key: "_id", Value: "c-secret"}, {Key: "owner_id", Value: "u1"}, {Key: "classification", Value: "secret"}}))
		if err := s.CanRead(context.Background(), "c-secret", "u1", 3, false); !errors.Is(err, mongo.ErrNoDocuments) {
			mt.Fatalf("got %v, want hidden/not found", err)
		}
		if len(mt.GetAllStartedEvents()) != 1 {
			mt.Fatal("classified case must be rejected before related data is queried")
		}
	})
}

func TestProjectMemberCanReadCaseWithinClearance(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("viewer can read an internal case in a shared project", func(mt *mtest.T) {
		s := NewService(mt.DB, zap.NewNop())
		projectID := "p1"
		mt.AddMockResponses(
			mtest.CreateCursorResponse(0, mt.DB.Name()+".cases", mtest.FirstBatch, bson.D{{Key: "_id", Value: "c1"}, {Key: "owner_id", Value: "u2"}, {Key: "project_id", Value: projectID}, {Key: "classification", Value: "internal"}}),
			mtest.CreateCursorResponse(0, mt.DB.Name()+".projects", mtest.FirstBatch),
			mtest.CreateCursorResponse(0, mt.DB.Name()+".project_members", mtest.FirstBatch, bson.D{{Key: "project_id", Value: projectID}, {Key: "user_id", Value: "u1"}, {Key: "role", Value: "viewer"}}),
		)
		if err := s.CanRead(context.Background(), "c1", "u1", 1, false); err != nil {
			mt.Fatalf("viewer should read shared internal case: %v", err)
		}
	})
}
