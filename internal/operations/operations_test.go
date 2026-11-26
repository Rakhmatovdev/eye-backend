package operations

import (
	"bytes"
	"context"
	"errors"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testOperations(t *testing.T) (context.Context, *Service) {
	t.Helper()
	uri := os.Getenv("KOZ_TEST_MONGO_URI")
	if uri == "" {
		t.Skip("KOZ_TEST_MONGO_URI required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	db := client.Database("koz_operations_test_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
	t.Cleanup(func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_ = db.Drop(c)
		_ = client.Disconnect(c)
	})
	s, err := New(db, t.TempDir(), strings.Repeat("test-key-", 8), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.EnsureIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	return ctx, s
}
func TestBackupEncryptionRejectsWrongKeyAndTampering(t *testing.T) {
	s := &Service{key: strings.Repeat("a", 32)}
	sealed, err := s.seal([]byte("confidential fixture"))
	if err != nil || bytes.Contains(sealed, []byte("confidential")) {
		t.Fatal(err)
	}
	plain, err := s.open(sealed)
	if err != nil || string(plain) != "confidential fixture" {
		t.Fatal(err)
	}
	wrong := &Service{key: strings.Repeat("b", 32)}
	if _, err = wrong.open(sealed); !errors.Is(err, ErrIntegrity) {
		t.Fatal("wrong key accepted")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err = s.open(sealed); !errors.Is(err, ErrIntegrity) {
		t.Fatal("tampered archive accepted")
	}
	if _, err = (&Service{}).seal(nil); !errors.Is(err, ErrDisabled) {
		t.Fatal("missing key accepted")
	}
}

func TestBackupScheduleAndRetentionMongo(t *testing.T) {
	ctx, s := testOperations(t)
	settings, err := s.SaveSettings(ctx, Settings{IntervalHours: 1, RetentionDays: 1})
	if err != nil || settings.NextAt == nil {
		t.Fatal(settings, err)
	}
	past := time.Now().UTC().Add(-time.Hour)
	if _, err = s.db.Collection("operational_settings").UpdateByID(ctx, "backups", bson.M{"$set": bson.M{"next_at": past}}); err != nil {
		t.Fatal(err)
	}
	old := Job{ID: uuid.NewString(), Kind: "backup", Status: "completed", At: time.Now().UTC().Add(-48 * time.Hour)}
	if _, err = s.db.Collection("operational_jobs").InsertOne(ctx, old); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(s.root, old.ID+".kzb")
	if err = os.WriteFile(archive, []byte("expired fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	s.maintenance(ctx)
	s.maintenance(ctx)
	count, err := s.db.Collection("operational_jobs").CountDocuments(ctx, bson.M{"owner": "scheduler", "status": "queued"})
	if err != nil || count != 1 {
		t.Fatal("schedule duplicated or missing", count, err)
	}
	if _, err = os.Stat(archive); !os.IsNotExist(err) {
		t.Fatal("expired archive retained", err)
	}
	var saved Job
	if err = s.db.Collection("operational_jobs").FindOne(ctx, bson.M{"_id": old.ID}).Decode(&saved); err != nil || saved.Status != "expired" {
		t.Fatal(saved, err)
	}
	settings, err = s.SaveSettings(ctx, Settings{IntervalHours: 0, RetentionDays: 14})
	if err != nil || settings.NextAt != nil {
		t.Fatal("disabled schedule retained next run", settings, err)
	}
}
func TestSnapshotBackupRestoresBSONGridFSAndChecksHashesMongo(t *testing.T) {
	ctx, s := testOperations(t)
	fileID := primitive.NewObjectID()
	fixtures := map[string][]interface{}{"entities": {bson.M{"_id": "original", "properties": bson.M{"name": "Private fixture", "numeric": int64(9007199254740993), "binary": primitive.Binary{Subtype: 0, Data: []byte{0, 1, 255}}}}}, "attachments.files": {bson.M{"_id": fileID, "filename": "source.dat", "length": int64(3), "chunkSize": int32(255 * 1024), "uploadDate": time.Now().UTC()}}, "attachments.chunks": {bson.M{"_id": primitive.NewObjectID(), "files_id": fileID, "n": int32(0), "data": primitive.Binary{Subtype: 0, Data: []byte{1, 2, 3}}}}}
	for col, docs := range fixtures {
		if _, err := s.db.Collection(col).InsertMany(ctx, docs); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Collection("entities").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "properties.name", Value: 1}}, Options: options.Index().SetUnique(true)}); err != nil {
		t.Fatal(err)
	}
	backup, err := s.Submit(ctx, "admin", "backup", "")
	if err != nil {
		t.Fatal(err)
	}
	s.runOne(ctx)
	var saved Job
	if err = s.db.Collection("operational_jobs").FindOne(ctx, bson.M{"_id": backup.ID}).Decode(&saved); err != nil {
		t.Fatal(err)
	}
	if saved.Status != "completed" || saved.Documents != 3 || saved.Size == 0 {
		t.Fatalf("backup failed: %+v", saved)
	}
	data, err := os.ReadFile(filepath.Join(s.root, backup.ID+".kzb"))
	if err != nil || bytes.Contains(data, []byte("Private fixture")) {
		t.Fatal("backup plaintext", err)
	}
	if _, err = s.db.Collection("entities").InsertOne(ctx, bson.M{"_id": "later", "properties": bson.M{"name": "Later"}}); err != nil {
		t.Fatal(err)
	}
	verify, err := s.Submit(ctx, "admin", "verify", backup.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.runOne(ctx)
	if err = s.db.Collection("operational_jobs").FindOne(ctx, bson.M{"_id": verify.ID}).Decode(&saved); err != nil {
		t.Fatal(err)
	}
	if saved.Status != "completed" || saved.VerifiedAt == nil || saved.Documents != 3 {
		t.Fatalf("restore verification failed: %+v", saved)
	}
	count, err := s.db.Collection("entities").CountDocuments(ctx, bson.M{})
	if err != nil || count != 2 {
		t.Fatal("verification changed the source database")
	}
	names, err := s.db.Client().ListDatabaseNames(ctx, bson.M{"name": bson.M{"$regex": "^koz_restore_check_"}})
	if err != nil || len(names) != 0 {
		t.Fatal("verification database not cleaned up", names, err)
	}
	data[len(data)-1] ^= 1
	if err = os.WriteFile(filepath.Join(s.root, backup.ID+".kzb"), data, 0600); err != nil {
		t.Fatal(err)
	}
	bad, err := s.Submit(ctx, "admin", "verify", backup.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.runOne(ctx)
	if err = s.db.Collection("operational_jobs").FindOne(ctx, bson.M{"_id": bad.ID}).Decode(&saved); err != nil || saved.Status != "failed" {
		t.Fatal("corrupt backup verified", err)
	}
}
func TestSourceHealthDistinguishesStaleFailedAndDisabledMongo(t *testing.T) {
	ctx, s := testOperations(t)
	now := time.Now().UTC()
	_, err := s.db.Collection("integration_connectors").InsertMany(ctx, []interface{}{bson.M{"_id": "stale", "name": "Stale", "kind": "api", "enabled": true, "interval_minutes": 5, "created_at": now.Add(-time.Hour)}, bson.M{"_id": "failed", "name": "Failed", "kind": "api", "enabled": true, "interval_minutes": 5, "created_at": now}, bson.M{"_id": "disabled", "name": "Disabled", "kind": "webhook", "enabled": false, "created_at": now}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Collection("integration_runs").InsertOne(ctx, bson.M{"_id": "run", "connector_id": "failed", "job_id": "job", "created_at": now, "status": "queued"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Collection("background_jobs").InsertOne(ctx, bson.M{"_id": "job", "status": "completed_with_errors", "result": bson.M{"errors": bson.A{"row1", "row2"}}})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.SourceHealth(ctx)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]SourceHealth{}
	for _, v := range rows {
		states[v.ID] = v
	}
	if states["stale"].State != "stale" || states["failed"].State != "failed" || states["failed"].RejectedRows != 2 || states["disabled"].State != "disabled" {
		t.Fatal(states)
	}
}
func TestPercentileUsesNearestRank(t *testing.T) {
	if percentile95([]float64{1, 2, 3, 4, 5}) != 5 || percentile95(nil) != 0 {
		t.Fatal("p95")
	}
}
