package jobs

import (
	"errors"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"testing"
)

func TestStatusBatchScopeDeduplicationAndProjectionMongo(t *testing.T) {
	ctx, s := jobTestService(t)
	fixtures := []interface{}{
		bson.M{"_id": "one", "owner": "owner", "status": "running", "progress": 4, "total": 10, "import": bson.M{"secret": "do not decode"}},
		bson.M{"_id": "two", "owner": "owner", "status": "completed", "result": bson.M{"errors": bson.A{"row failed"}, "created_entities": 500}},
		bson.M{"_id": "foreign", "owner": "another", "status": "queued"},
	}
	if _, err := s.col().InsertMany(ctx, fixtures); err != nil {
		t.Fatal(err)
	}
	rows, err := s.GetStatuses(ctx, []string{"one", "two", "one"}, "owner")
	if err != nil || len(rows) != 2 || rows["one"].Progress != 4 || rows["one"].Import != nil || len(rows["two"].Result.Errors) != 1 {
		t.Fatal("status batch", rows, err)
	}
	if _, err = s.GetStatuses(ctx, []string{"one", "foreign"}, "owner"); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatal("foreign status exposed", err)
	}
	if _, err = s.GetStatuses(ctx, []string{"missing"}, "owner"); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatal("missing job silently omitted", err)
	}
	if _, err = s.GetStatuses(ctx, make([]string, 101), "owner"); !errors.Is(err, ErrInvalid) {
		t.Fatal("batch limit")
	}
	empty, err := s.GetStatuses(ctx, nil, "owner")
	if err != nil || len(empty) != 0 {
		t.Fatal("empty batch", err)
	}
}
