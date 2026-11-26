package entities

import (
	"context"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"
	"go.uber.org/zap"
	"testing"
)

func TestQualityOverviewResponses(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("returns counts and no null groups for empty results", func(mt *mtest.T) {
		svc := NewService(mt.DB, zap.NewNop())
		for _, n := range []int{20, 2, 3, 4, 5, 6, 7} {
			mt.AddMockResponses(mtest.CreateCursorResponse(0, mt.DB.Name()+".entities", mtest.FirstBatch, bson.D{{Key: "n", Value: n}}))
		}
		mt.AddMockResponses(
			mtest.CreateCursorResponse(0, mt.DB.Name()+".relationships", mtest.FirstBatch, bson.D{{Key: "n", Value: 8}}),
			mtest.CreateCursorResponse(0, mt.DB.Name()+".entities", mtest.FirstBatch),
		)
		got, err := svc.QualityOverview(context.Background())
		if err != nil {
			mt.Fatal(err)
		}
		if got.TotalEntities != 20 || got.MissingIdentity != 2 || got.MissingSource != 3 || got.MissingClassification != 4 || got.StaleEntities != 5 || got.UnsourcedRelationships != 6 || got.UnhashedAttachments != 7 || got.OrphanRelationships != 8 || got.DuplicateGroups == nil || got.CheckedAt.IsZero() {
			mt.Fatalf("unexpected overview: %+v", got)
		}
	})
	mt.Run("a failed scan never returns partial clean counts", func(mt *mtest.T) {
		mt.AddMockResponses(mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 2, Message: "scan failed"}))
		got, err := NewService(mt.DB, zap.NewNop()).QualityOverview(context.Background())
		if err == nil || got != nil {
			mt.Fatalf("got=%+v err=%v", got, err)
		}
	})
}
