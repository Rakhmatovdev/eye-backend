package entities

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
)

// Run against MongoDB 7 with KOZ_TEST_MONGO_URI. A unique disposable database
// prevents this test from reading or modifying application data.
func TestQualityOverviewMongo(t *testing.T) {
	uri := os.Getenv("KOZ_TEST_MONGO_URI")
	if uri == "" {
		t.Skip("KOZ_TEST_MONGO_URI not configured; live MongoDB quality aggregation not verified")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	db := client.Database("koz_quality_test_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if err := db.Drop(cleanup); err != nil {
			t.Errorf("cleanup: %v", err)
		}
		_ = client.Disconnect(cleanup)
	})
	if err := client.Ping(ctx, nil); err != nil {
		t.Fatal(err)
	}
	svc := NewService(db, zap.NewNop())
	empty, err := svc.QualityOverview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if empty.TotalEntities != 0 || empty.DuplicateGroups == nil || empty.OrphanRelationships != 0 {
		t.Fatalf("empty: %+v", empty)
	}
	now := time.Now()
	var docs []interface{}
	for i := 0; i < 12; i++ {
		props := bson.M{"label": "  ALICE  "}
		if i == 0 {
			props = bson.M{"label": " \t", "name": "alice"}
		}
		docs = append(docs, bson.M{"_id": fmt.Sprintf("e%02d", i), "type": "person", "properties": props, "source_id": "source-1", "classification": "public", "updated_at": now})
	}
	docs = append(docs,
		bson.M{"_id": "org", "type": "organization", "properties": bson.M{"name": "alice"}, "source_id": "source-1", "classification": "internal", "updated_at": now},
		bson.M{"_id": "blank", "type": "person", "properties": bson.M{"label": " \t", "name": " "}, "source_id": " ", "classification": "PUBLIC", "updated_at": now.AddDate(0, 0, -91)},
		bson.M{"_id": "bad", "type": "person", "properties": bson.M{"label": bson.M{"bad": 1}, "name": bson.A{"bad"}}, "source_id": bson.M{}, "classification": bson.A{"public"}, "updated_at": "invalid"},
		bson.M{"_id": "missing", "type": "person"},
	)
	if _, err := db.Collection("entities").InsertMany(ctx, docs); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Collection("relationships").InsertMany(ctx, []interface{}{
		bson.M{"_id": "r1", "entity_id_from": "e00", "entity_id_to": "e01", "evidence_source": "source"},
		bson.M{"_id": "r2", "entity_id_from": "gone", "entity_id_to": "e01", "evidence_ids": bson.A{"file"}},
		bson.M{"_id": "r3", "entity_id_from": "gone", "entity_id_to": "gone2", "evidence_source": " ", "evidence_ids": "invalid"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Collection("attachments.files").InsertMany(ctx, []interface{}{
		bson.M{"_id": "f1", "metadata": bson.M{"sha256": strings.Repeat("a", 64)}},
		bson.M{"_id": "f2", "metadata": bson.M{"sha256": "invalid"}}, bson.M{"_id": "f3"},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := svc.QualityOverview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.TotalEntities != 16 || got.MissingIdentity != 3 || got.MissingSource != 3 || got.MissingClassification != 3 || got.StaleEntities != 3 || got.OrphanRelationships != 2 || got.UnsourcedRelationships != 1 || got.UnhashedAttachments != 2 {
		t.Fatalf("unexpected counts: %+v", got)
	}
	if len(got.DuplicateGroups) != 1 || got.DuplicateGroups[0].Count != 12 || len(got.DuplicateGroups[0].IDs) != 10 || got.DuplicateGroups[0].IDs[0] != "e00" || got.DuplicateGroupsTruncated {
		t.Fatalf("unexpected groups: %+v", got.DuplicateGroups)
	}
	// A second scan must be read-only and deterministic for unchanged data.
	if n, err := db.Collection("entities").CountDocuments(ctx, bson.M{}); err != nil || n != 16 {
		t.Fatalf("data changed: %d %v", n, err)
	}
	var many []interface{}
	for i := 0; i < 101; i++ {
		for j := 0; j < 2; j++ {
			many = append(many, bson.M{"_id": fmt.Sprintf("extra-%03d-%d", i, j), "type": "person", "properties": bson.M{"name": fmt.Sprintf("group-%03d", i)}, "classification": "public", "source_id": "source", "updated_at": now})
		}
	}
	if _, err := db.Collection("entities").InsertMany(ctx, many); err != nil {
		t.Fatal(err)
	}
	limited, err := svc.QualityOverview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !limited.DuplicateGroupsTruncated || len(limited.DuplicateGroups) != 100 || limited.DuplicateGroups[0].Count != 12 {
		t.Fatalf("group cap failed: %+v", limited)
	}
}
