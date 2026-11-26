package operations

import (
	"context"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIndependentRecoveryWorksWithoutBackupCatalogueAndRejectsOverwriteMongo(t *testing.T) {
	ctx, s := testOperations(t)
	if _, err := s.db.Collection("entities").InsertOne(ctx, bson.M{"_id": "recover", "name": "Independent archive"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Collection("entities").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetName("expiry").SetExpireAfterSeconds(3600)}); err != nil {
		t.Fatal(err)
	}
	job, err := s.Submit(ctx, "admin", "backup", "")
	if err != nil {
		t.Fatal(err)
	}
	s.runOne(ctx)
	path := filepath.Join(s.root, job.ID+".kzb")
	if _, err = s.db.Collection("operational_jobs").DeleteMany(ctx, bson.M{}); err != nil {
		t.Fatal(err)
	}
	target := "koz_recovered_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.db.Client().Database(target).Drop(c)
	})
	result, err := RecoverFile(ctx, s.db.Client(), path, s.key, target)
	if err != nil || result.Documents != 1 || !result.TTLPaused {
		t.Fatal(result, err)
	}
	if _, err = RecoverFile(ctx, s.db.Client(), path, s.key, target); err == nil {
		t.Fatal("existing recovery target overwritten")
	}
	if _, err = RecoverFile(ctx, s.db.Client(), path, s.key, s.db.Name()); err == nil {
		t.Fatal("source DB accepted as recovery target")
	}
	if len(result.DeferredTTL) != 1 || result.DeferredTTL[0].Seconds != 3600 {
		t.Fatal("archived TTL policy missing", result)
	}
	if err = ActivateRecoveryTTL(ctx, s.db.Client(), &result); err != nil || result.TTLPaused {
		t.Fatal("TTL activation failed", err)
	}
	indexes, err := s.db.Client().Database(target).Collection("entities").Indexes().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer indexes.Close(ctx)
	var rows []bson.M
	if err = indexes.All(ctx, &rows); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range rows {
		if row["name"] == "expiry" {
			found = row["expireAfterSeconds"] == int64(3600) || row["expireAfterSeconds"] == int32(3600)
		}
	}
	if !found {
		t.Fatal("restored TTL index did not become active", rows)
	}
}
