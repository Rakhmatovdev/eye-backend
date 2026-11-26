package entities

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
)

func TestMergeEntityAndUndoMongo(t *testing.T) {
	uri := os.Getenv("KOZ_TEST_MONGO_URI")
	if uri == "" {
		t.Skip("KOZ_TEST_MONGO_URI not configured; replica-set merge transactions not verified")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	db := client.Database("koz_merge_test_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if e := db.Drop(cleanup); e != nil {
			t.Errorf("cleanup: %v", e)
		}
		_ = client.Disconnect(cleanup)
	})
	if err := client.Ping(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Collection("watchlist").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "entity_id", Value: 1}}, Options: options.Index().SetUnique(true)}); err != nil {
		t.Fatal(err)
	}
	svc := NewService(db, zap.NewNop())
	entities := []interface{}{
		Entity{ID: "winner", Type: "person", Properties: map[string]interface{}{"name": "Alice", "alias": ""}, Classification: "public", SourceID: "s1", CreatedAt: time.Now(), UpdatedAt: time.Now()},
		Entity{ID: "loser", Type: "person", Properties: map[string]interface{}{"name": "Alice A.", "alias": "A"}, Classification: "secret", SourceID: "s2", CreatedAt: time.Now(), UpdatedAt: time.Now()},
		Entity{ID: "other", Type: "organization", Properties: map[string]interface{}{"name": "Org"}, Classification: "internal", SourceID: "s3", CreatedAt: time.Now(), UpdatedAt: time.Now()},
	}
	if _, err := db.Collection("entities").InsertMany(ctx, entities); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"winner", "loser"} {
		if _, err := db.Collection("entities").UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$set": bson.M{"custom_metadata": bson.M{"origin": id, "version": int64(2)}}}); err != nil {
			t.Fatal(err)
		}
	}
	fileID := primitive.NewObjectID()
	fixtures := map[string][]interface{}{
		"relationships":     {bson.M{"_id": "self", "entity_id_from": "loser", "entity_id_to": "winner", "type": "alias"}, bson.M{"_id": "edge", "entity_id_from": "loser", "entity_id_to": "other", "type": "associated", "evidence_ids": bson.A{"doc-1"}}},
		"case_entities":     {bson.M{"_id": "cw", "case_id": "c1", "entity_id": "winner"}, bson.M{"_id": "cl", "case_id": "c1", "entity_id": "loser"}, bson.M{"_id": "cl2", "case_id": "c2", "entity_id": "loser"}},
		"attachments.files": {bson.M{"_id": fileID, "filename": "evidence.txt", "metadata": bson.M{"subject_type": "entity", "subject_id": "loser", "sha256": strings.Repeat("a", 64)}}},
		"detections":        {bson.M{"_id": "det", "entity_id": "loser"}}, "events": {bson.M{"_id": "event", "entity_id": "loser"}}, "alerts": {bson.M{"_id": "alert", "entity_id": "loser"}},
		"watchlist":   {bson.M{"_id": "ww", "entity_id": "winner", "note": "winner note"}, bson.M{"_id": "wl", "entity_id": "loser", "note": "loser note"}},
		"mil_threats": {bson.M{"_id": "threat", "entity_id": "loser"}}, "sensors": {bson.M{"_id": "sensor", "entity_id": "loser"}},
	}
	for name, docs := range fixtures {
		if _, err := db.Collection(name).InsertMany(ctx, docs); err != nil {
			t.Fatal(fmt.Errorf("%s: %w", name, err))
		}
	}
	req := MergeRequest{LoserID: "loser", Reason: "verified duplicate record", Confirm: true}
	stale := time.Now().Add(-time.Hour)
	if _, err := svc.MergeEntity(ctx, "winner", MergeRequest{LoserID: "loser", Reason: "stale preview", Confirm: true, ExpectedWinnerUpdatedAt: &stale}, "admin"); !errors.Is(err, ErrMergeConflict) {
		t.Fatalf("stale merge preview accepted: %v", err)
	}
	if _, err := svc.MergeEntity(ctx, "loser", req, "admin"); !errors.Is(err, ErrInvalidMerge) {
		t.Fatalf("winner cannot equal loser: %v", err)
	}
	result, err := svc.MergeEntity(ctx, "winner", req, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if result.Winner.Classification != "secret" || result.Winner.Properties["alias"] != "A" {
		t.Fatalf("merge lost fields or classification: %+v", result.Winner)
	}
	var rawWinner bson.M
	if err := db.Collection("entities").FindOne(ctx, bson.M{"_id": "winner"}).Decode(&rawWinner); err != nil || rawWinner["custom_metadata"].(bson.M)["origin"] != "winner" {
		t.Fatalf("merge lost unknown winner fields: %v (%v)", rawWinner, err)
	}
	if got := db.Collection("relationships").FindOne(ctx, bson.M{"_id": "edge"}).Decode(&bson.M{}); got != nil {
		t.Fatal(got)
	}
	var edge bson.M
	if err := db.Collection("relationships").FindOne(ctx, bson.M{"_id": "edge"}).Decode(&edge); err != nil || edge["entity_id_from"] != "winner" {
		t.Fatalf("edge not moved: %v %v", edge, err)
	}
	if err := db.Collection("relationships").FindOne(ctx, bson.M{"_id": "self"}).Err(); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("self-edge survived: %v", err)
	}
	var file bson.M
	if err := db.Collection("attachments.files").FindOne(ctx, bson.M{"_id": fileID}).Decode(&file); err != nil || file["metadata"].(bson.M)["subject_id"] != "winner" {
		t.Fatalf("attachment not preserved: %v %v", file, err)
	}
	var wl bson.M
	if err := db.Collection("watchlist").FindOne(ctx, bson.M{"entity_id": "winner"}).Decode(&wl); err != nil || !strings.Contains(wl["note"].(string), "loser note") {
		t.Fatalf("watchlist notes lost: %v %v", wl, err)
	}
	if err := svc.UndoMerge(ctx, result.MergeID, "admin", "review found separate identities"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"winner", "loser"} {
		var raw bson.M
		if err := db.Collection("entities").FindOne(ctx, bson.M{"_id": id}).Decode(&raw); err != nil || raw["custom_metadata"].(bson.M)["origin"] != id {
			t.Fatalf("undo lost original unknown fields: %v (%v)", raw, err)
		}
	}
	var restored Entity
	if err := db.Collection("entities").FindOne(ctx, bson.M{"_id": "loser"}).Decode(&restored); err != nil || restored.Classification != "secret" {
		t.Fatalf("entity not restored: %+v %v", restored, err)
	}
	if err := db.Collection("relationships").FindOne(ctx, bson.M{"_id": "self"}).Err(); err != nil {
		t.Fatalf("self relation not restored: %v", err)
	}
	if n, err := db.Collection("case_entities").CountDocuments(ctx, bson.M{"entity_id": "loser"}); err != nil || n != 2 {
		t.Fatalf("case links not restored: %d %v", n, err)
	}
	if n, err := db.Collection("watchlist").CountDocuments(ctx, bson.M{"entity_id": "loser"}); err != nil || n != 1 {
		t.Fatalf("watchlist entry not restored: %d %v", n, err)
	}
	if err := svc.UndoMerge(ctx, result.MergeID, "admin", "again"); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("double undo accepted: %v", err)
	}
	// A later edit invalidates undo; the transaction must leave the edited
	// entity and all post-merge records untouched.
	result, err = svc.MergeEntity(ctx, "winner", req, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Collection("entities").UpdateOne(ctx, bson.M{"_id": "winner"}, bson.M{"$set": bson.M{"properties.name": "Changed after merge"}}); err != nil {
		t.Fatal(err)
	}
	if err := svc.UndoMerge(ctx, result.MergeID, "admin", "undo stale data"); !errors.Is(err, ErrMergeConflict) {
		t.Fatalf("undo should require exact unchanged merge state: %v", err)
	}
}
