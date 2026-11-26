package entities

import (
	"context"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"
	"go.uber.org/zap"
	"intelligence-platform/pkg/pagination"
	"testing"
)

func TestClassificationFilterAndStablePagination(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("export filters classification", func(mt *mtest.T) {
		s := NewService(mt.DB, zap.NewNop())
		mt.AddMockResponses(mtest.CreateCursorResponse(0, mt.DB.Name()+".entities", mtest.FirstBatch))
		if _, _, err := s.ListEntitiesFiltered(context.Background(), "", "person", "secret", nil); err != nil {
			mt.Fatal(err)
		}
		filter := mt.GetStartedEvent().Command.Lookup("filter").Document()
		if filter.Lookup("classification").StringValue() != "secret" || filter.Lookup("type").StringValue() != "person" {
			mt.Fatal(filter)
		}
	})
	mt.Run("pagination applies filter to count and rows with deterministic sort", func(mt *mtest.T) {
		s := NewService(mt.DB, zap.NewNop())
		mt.AddMockResponses(
			mtest.CreateCursorResponse(0, mt.DB.Name()+".entities", mtest.FirstBatch, bson.D{{Key: "n", Value: 21}}),
			mtest.CreateCursorResponse(0, mt.DB.Name()+".entities", mtest.FirstBatch),
		)
		if _, total, err := s.ListEntitiesFiltered(context.Background(), "", "all", "internal", &pagination.Params{Page: 2, Limit: 20}); err != nil || total != 21 {
			mt.Fatalf("total=%d error=%v", total, err)
		}
		events := mt.GetAllStartedEvents()
		find := events[1].Command
		if find.Lookup("filter").Document().Lookup("classification").StringValue() != "internal" {
			mt.Fatal(find)
		}
		if find.Lookup("sort").Document().Lookup("_id").Int32() != 1 {
			mt.Fatal("missing sort tie breaker")
		}
		if find.Lookup("skip").Int64() != 20 {
			mt.Fatal("wrong page offset")
		}
	})
}
