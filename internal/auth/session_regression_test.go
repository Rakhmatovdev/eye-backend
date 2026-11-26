package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"intelligence-platform/pkg/middleware"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"
	"go.uber.org/zap"
)

// Mock Mongo's wire responses so these regressions need no live database.
func TestSessionAndMFARegressions(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("MFA reenrollment cannot disable existing protection", func(mt *mtest.T) {
		s := NewService(mt.DB, "access", "refresh", zap.NewNop(), false, nil, "")
		mt.AddMockResponses(mtest.CreateCursorResponse(0, mt.DB.Name()+".users", mtest.FirstBatch,
			bson.D{{Key: "_id", Value: "u1"}, {Key: "email", Value: "user@example.test"}, {Key: "mfa_enabled", Value: true}}))
		_, err := s.EnrollMFA(context.Background(), "u1")
		if !errors.Is(err, ErrMFAAlreadyEnabled) {
			mt.Fatalf("got %v", err)
		}
		if len(mt.GetAllStartedEvents()) != 1 {
			mt.Fatal("enabled MFA must not be modified")
		}
	})
	for _, status := range []string{"suspended", "deleted", "active"} {
		mt.Run("refresh user status "+status, func(mt *mtest.T) {
			s := NewService(mt.DB, "access", "refresh", zap.NewNop(), false, nil, "")
			tokens, err := s.generateTokenPair(&User{ID: "u1"}, "s1")
			if err != nil {
				mt.Fatal(err)
			}
			mt.AddMockResponses(
				mtest.CreateCursorResponse(0, mt.DB.Name()+".sessions", mtest.FirstBatch, bson.D{
					{Key: "_id", Value: "s1"}, {Key: "user_id", Value: "u1"},
					{Key: "token_hash", Value: hashRefreshToken(tokens.RefreshToken)}, {Key: "expires_at", Value: time.Now().Add(time.Hour)},
				}),
				mtest.CreateCursorResponse(0, mt.DB.Name()+".users", mtest.FirstBatch,
					bson.D{{Key: "_id", Value: "u1"}, {Key: "status", Value: status}}),
				mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}, bson.E{Key: "nModified", Value: 1}),
			)
			_, err = s.Refresh(context.Background(), tokens.RefreshToken)
			if status == "active" {
				if err != nil {
					mt.Fatal(err)
				}
			} else if !errors.Is(err, ErrInvalidSession) {
				mt.Fatalf("inactive user refreshed: %v", err)
			}
		})
	}
	mt.Run("rotation loses to revoke or another refresh", func(mt *mtest.T) {
		s := NewService(mt.DB, "access", "refresh", zap.NewNop(), false, nil, "")
		mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 0}, bson.E{Key: "nModified", Value: 0}))
		err := s.rotateSession(context.Background(), "s1", "old", "new")
		if !errors.Is(err, ErrInvalidSession) {
			mt.Fatalf("got %v", err)
		}
		event := mt.GetStartedEvent()
		filter := event.Command.Lookup("updates").Array().Index(0).Value().Document().Lookup("q").Document()
		if filter.Lookup("token_hash").StringValue() != hashRefreshToken("old") {
			mt.Fatal("rotation must compare the old hash atomically")
		}
	})
	mt.Run("database failure is not an invalid session", func(mt *mtest.T) {
		s := NewService(mt.DB, "access", "refresh", zap.NewNop(), false, nil, "")
		tokens, _ := s.generateTokenPair(&User{ID: "u1"}, "s1")
		mt.AddMockResponses(mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 2, Message: "database unavailable"}))
		_, err := s.Refresh(context.Background(), tokens.RefreshToken)
		if err == nil || errors.Is(err, ErrInvalidSession) {
			mt.Fatalf("got %v", err)
		}
	})
	mt.Run("active access session verifies current account state", func(mt *mtest.T) {
		s := NewService(mt.DB, "access", "refresh", zap.NewNop(), false, nil, "")
		claims := &middleware.Claims{UserID: "u1", SessionID: "s1", Role: "analyst", ClearanceLevel: 3}
		mt.AddMockResponses(
			mtest.CreateCursorResponse(0, mt.DB.Name()+".sessions", mtest.FirstBatch,
				bson.D{{Key: "_id", Value: "s1"}}),
			mtest.CreateCursorResponse(0, mt.DB.Name()+".users", mtest.FirstBatch,
				bson.D{{Key: "_id", Value: "u1"}, {Key: "role", Value: "analyst"}, {Key: "clearance_level", Value: 3}, {Key: "status", Value: "active"}}),
		)
		if err := s.ValidateAccessSession(context.Background(), claims); err != nil {
			mt.Fatalf("active session rejected: %v", err)
		}
	})
	mt.Run("changed role invalidates existing access token", func(mt *mtest.T) {
		s := NewService(mt.DB, "access", "refresh", zap.NewNop(), false, nil, "")
		claims := &middleware.Claims{UserID: "u1", SessionID: "s1", Role: "admin", ClearanceLevel: 5}
		mt.AddMockResponses(
			mtest.CreateCursorResponse(0, mt.DB.Name()+".sessions", mtest.FirstBatch,
				bson.D{{Key: "_id", Value: "s1"}}),
			mtest.CreateCursorResponse(0, mt.DB.Name()+".users", mtest.FirstBatch,
				bson.D{{Key: "_id", Value: "u1"}, {Key: "role", Value: "viewer"}, {Key: "clearance_level", Value: 1}, {Key: "status", Value: "active"}}),
		)
		if err := s.ValidateAccessSession(context.Background(), claims); !errors.Is(err, middleware.ErrInactiveAccessSession) {
			mt.Fatalf("changed authorization should invalidate token: %v", err)
		}
	})
	mt.Run("missing session invalidates access token", func(mt *mtest.T) {
		s := NewService(mt.DB, "access", "refresh", zap.NewNop(), false, nil, "")
		mt.AddMockResponses(mtest.CreateCursorResponse(0, mt.DB.Name()+".sessions", mtest.FirstBatch))
		err := s.ValidateAccessSession(context.Background(), &middleware.Claims{UserID: "u1", SessionID: "gone"})
		if !errors.Is(err, middleware.ErrInactiveAccessSession) {
			mt.Fatalf("missing session should be invalid: %v", err)
		}
	})
}
