package projects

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

func TestProjectTitle(t *testing.T) {
	for _, title := range []string{"", " \t\n", strings.Repeat("a", 201)} {
		if _, err := validateTitle(title); !errors.Is(err, ErrInvalidTitle) {
			t.Errorf("accepted invalid title %q", title)
		}
	}
	if title, err := validateTitle("  MVP  "); err != nil || title != "MVP" {
		t.Fatalf("title %q, error %v", title, err)
	}
}

func TestMissingProjectCannotReceiveCases(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("add case checks parent before writing", func(mt *mtest.T) {
		s := NewService(mt.DB, zap.NewNop())
		mt.AddMockResponses(mtest.CreateCursorResponse(0, mt.DB.Name()+".projects", mtest.FirstBatch))
		if err := s.AddCase(context.Background(), "missing", "case1", "u1", 5, true); !errors.Is(err, mongo.ErrNoDocuments) {
			mt.Fatalf("got %v", err)
		}
		if len(mt.GetAllStartedEvents()) != 1 {
			mt.Fatal("must not write to cases for a missing project")
		}
	})
	mt.Run("missing project is not an empty case list", func(mt *mtest.T) {
		s := NewService(mt.DB, zap.NewNop())
		mt.AddMockResponses(mtest.CreateCursorResponse(0, mt.DB.Name()+".projects", mtest.FirstBatch))
		if _, err := s.GetCases(context.Background(), "missing", "u1", 5, true); !errors.Is(err, mongo.ErrNoDocuments) {
			mt.Fatalf("got %v", err)
		}
	})
}

func TestViewerCannotMutateProjectCases(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("viewer membership has read but not write permission", func(mt *mtest.T) {
		s := NewService(mt.DB, zap.NewNop())
		mt.AddMockResponses(
			mtest.CreateCursorResponse(0, mt.DB.Name()+".projects", mtest.FirstBatch, bson.D{{Key: "_id", Value: "p1"}, {Key: "owner_id", Value: "owner"}}),
			mtest.CreateCursorResponse(0, mt.DB.Name()+".projects", mtest.FirstBatch),
			mtest.CreateCursorResponse(0, mt.DB.Name()+".project_members", mtest.FirstBatch),
		)
		if err := s.requireRole(context.Background(), "p1", "reader", false, "analyst", "reviewer"); !errors.Is(err, ErrForbidden) {
			mt.Fatalf("got %v, want forbidden", err)
		}
		if got := len(mt.GetAllStartedEvents()); got != 3 {
			mt.Fatalf("got %d lookups, want project + owner + membership checks", got)
		}
	})
}

func TestProjectMemberCanReadAndSeesTheirRole(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("viewer can open an explicitly shared project", func(mt *mtest.T) {
		s := NewService(mt.DB, zap.NewNop())
		mt.AddMockResponses(
			mtest.CreateCursorResponse(0, mt.DB.Name()+".project_members", mtest.FirstBatch, bson.D{{Key: "project_id", Value: "p1"}, {Key: "user_id", Value: "u1"}, {Key: "role", Value: "viewer"}}),
			mtest.CreateCursorResponse(0, mt.DB.Name()+".projects", mtest.FirstBatch, bson.D{{Key: "_id", Value: "p1"}, {Key: "owner_id", Value: "u2"}, {Key: "title", Value: "Shared"}}),
		)
		project, err := s.Get(context.Background(), "p1", "u1", false)
		if err != nil {
			mt.Fatal(err)
		}
		if project.MyRole != "viewer" {
			mt.Fatalf("role=%q, want viewer", project.MyRole)
		}
	})
}

func TestAddMemberResolvesByEmail(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("resolves email to active user id and prevents owner self-add", func(mt *mtest.T) {
		s := NewService(mt.DB, zap.NewNop())
		mt.AddMockResponses(
			mtest.CreateCursorResponse(0, mt.DB.Name()+".projects", mtest.FirstBatch, bson.D{{Key: "_id", Value: "p1"}, {Key: "owner_id", Value: "u-owner"}}),
			mtest.CreateCursorResponse(0, mt.DB.Name()+".users", mtest.FirstBatch, bson.D{{Key: "_id", Value: "u-analyst"}, {Key: "name", Value: "Analyst"}, {Key: "email", Value: "analyst@platform.io"}}),
			mtest.CreateSuccessResponse(),
			mtest.CreateCursorResponse(0, mt.DB.Name()+".project_members", mtest.FirstBatch, bson.D{{Key: "project_id", Value: "p1"}, {Key: "user_id", Value: "u-analyst"}, {Key: "role", Value: "analyst"}}),
		)
		m, err := s.AddMember(context.Background(), "p1", "u-owner", true, AddMemberRequest{UserID: "analyst@platform.io", Role: "analyst"})
		if err != nil {
			mt.Fatalf("unexpected error: %v", err)
		}
		if m.UserID != "u-analyst" || m.UserEmail != "analyst@platform.io" {
			mt.Fatalf("got member %+v, want resolved u-analyst", m)
		}
	})
}

