package jobs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
	"intelligence-platform/internal/entities"
)

func jobTestService(t *testing.T) (context.Context, *Service) {
	t.Helper()
	uri := os.Getenv("KOZ_TEST_MONGO_URI")
	if uri == "" {
		t.Skip("KOZ_TEST_MONGO_URI is required for job persistence regressions")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	db := client.Database("koz_jobs_test_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
	t.Cleanup(func() {
		cancel()
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if err := db.Drop(clean); err != nil {
			t.Error(err)
		}
		_ = client.Disconnect(clean)
	})
	s, err := New(db, entities.NewService(db, zap.NewNop()), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.EnsureIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	return ctx, s
}
func oneImport() ImportRequest {
	return ImportRequest{Entities: []entities.ImportCommitEntity{{ImportEntityRow: entities.ImportEntityRow{Index: 0, Type: "person", Classification: "public", Properties: map[string]interface{}{"label": "one"}}, Action: entities.ImportActionCreate}}}
}

func TestJobsMongoIdempotencyAndConcurrentWorkers(t *testing.T) {
	ctx, s := jobTestService(t)
	var wg sync.WaitGroup
	ids := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j, err := s.SubmitImportKey(ctx, "owner", oneImport(), "same-request")
			if err != nil {
				t.Error(err)
				return
			}
			ids <- j.ID
		}()
	}
	wg.Wait()
	close(ids)
	id := ""
	for got := range ids {
		if id != "" && id != got {
			t.Fatalf("duplicate jobs: %s %s", id, got)
		}
		id = got
	}
	other := oneImport()
	other.Entities[0].Properties["label"] = "different"
	if _, err := s.SubmitImportKey(ctx, "owner", other, "same-request"); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed payload accepted: %v", err)
	}
	second, _ := New(s.db, s.entity, zap.NewNop())
	wg.Add(2)
	go func() { defer wg.Done(); s.runOne(ctx) }()
	go func() { defer wg.Done(); second.runOne(ctx) }()
	wg.Wait()
	count, err := s.db.Collection("entities").CountDocuments(ctx, bson.M{})
	if err != nil || count != 1 {
		t.Fatalf("import executed more than once: %d %v", count, err)
	}
	job, err := s.Get(ctx, id, "owner", false)
	if err != nil || job.Status != "completed" || job.Progress != 1 {
		t.Fatalf("job state: %+v %v", job, err)
	}
	var raw bson.M
	_ = s.col().FindOne(ctx, bson.M{"_id": id}).Decode(&raw)
	if _, ok := raw["import"]; ok {
		t.Fatal("completed job retained source payload")
	}
}
func TestJobsMongoLeaseRecovery(t *testing.T) {
	ctx, s := jobTestService(t)
	now := time.Now().UTC()
	_, err := s.col().InsertMany(ctx, []interface{}{Job{ID: "live", Kind: "import", Owner: "owner", Status: "running", WorkerID: "other", LeaseExpiresAt: now.Add(time.Minute)}, Job{ID: "stale", Kind: "import", Owner: "owner", Status: "running", WorkerID: "dead", LeaseExpiresAt: now.Add(-time.Minute)}})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.EnsureIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	if err = s.reapStale(ctx); err != nil {
		t.Fatal(err)
	}
	live, _ := s.Get(ctx, "live", "owner", false)
	stale, _ := s.Get(ctx, "stale", "owner", false)
	if live.Status != "running" || stale.Status != "interrupted" {
		t.Fatalf("recovery damaged live job: %s %s", live.Status, stale.Status)
	}
	if err = s.progress(ctx, live, 99, 100); !errors.Is(err, ErrConflict) {
		t.Fatalf("a different worker changed progress: %v", err)
	}
	s.runOne(ctx)
	count, _ := s.db.Collection("entities").CountDocuments(ctx, bson.M{})
	if count != 0 {
		t.Fatal("stale partial import was replayed")
	}
}
func TestJobsMongoCancellationMonitor(t *testing.T) {
	ctx, s := jobTestService(t)
	s.heartbeatInterval = 10 * time.Millisecond
	j := Job{ID: "running", Owner: "owner", Kind: "import", Status: "running", WorkerID: s.workerID, LeaseExpiresAt: time.Now().Add(time.Minute)}
	if _, err := s.col().InsertOne(ctx, j); err != nil {
		t.Fatal(err)
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); s.heartbeat(run, cancel, &j) }()
	if err := s.Cancel(ctx, j.ID, j.Owner, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-run.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("running job ignored cancellation")
	}
	<-done
}
func TestJobsMongoExportRetentionAndPartialUpload(t *testing.T) {
	ctx, s := jobTestService(t)
	j, err := s.SubmitExport(ctx, "owner", ExportRequest{})
	if err != nil {
		t.Fatal(err)
	}
	s.runOne(ctx)
	ready, err := s.Get(ctx, j.ID, "owner", false)
	if err != nil || ready.Status != "completed" || ready.Total != 0 || !ready.DownloadAvailable || ready.ExpiresAt == nil {
		t.Fatalf("empty export status: %+v %v", ready, err)
	}
	_, stream, err := s.Download(ctx, j.ID, "owner", true)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(stream)
	stream.Close()
	if err != nil || !strings.HasPrefix(string(data), "ID,Type,") {
		t.Fatalf("CSV missing header: %q %v", data, err)
	}
	_, err = s.col().UpdateOne(ctx, bson.M{"_id": j.ID}, bson.M{"$set": bson.M{"expires_at": time.Now().Add(-time.Hour)}})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = s.Download(ctx, j.ID, "owner", true)
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("expired download accepted: %v", err)
	}
	expired := time.Now().Add(-time.Hour)
	_, err = s.col().InsertOne(ctx, Job{ID: "partial", Owner: "owner", Kind: "export", Status: "interrupted", ExpiresAt: &expired})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Collection("job_artifacts.chunks").InsertOne(ctx, bson.M{"files_id": "partial", "n": 0, "data": []byte("partial")})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err = s.cleanupExpired(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"job_artifacts.files", "job_artifacts.chunks"} {
		count, err := s.db.Collection(name).CountDocuments(ctx, bson.M{})
		if err != nil || count != 0 {
			t.Fatalf("cleanup left %s artifacts: %d %v", name, count, err)
		}
	}
	items, err := s.List(ctx, "owner")
	if err != nil || len(items) != 2 {
		t.Fatalf("history disappeared: %+v %v", items, err)
	}
	for _, item := range items {
		if item.DownloadAvailable || !item.ArtifactExpired {
			t.Fatalf("expired history invalid: %+v", item)
		}
	}
}

func TestImportMongoConcurrentOverlayPreservesFieldsAndClassification(t *testing.T) {
	ctx, s := jobTestService(t)
	_, err := s.db.Collection("entities").InsertOne(ctx, bson.M{"_id": "target", "type": "person", "classification": "public", "properties": bson.M{"original": true}})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			level := "public"
			if i == 0 {
				level = "secret"
			}
			req := ImportRequest{Entities: []entities.ImportCommitEntity{{ImportEntityRow: entities.ImportEntityRow{Index: i, Type: "person", Classification: level, Properties: map[string]interface{}{fmt.Sprintf("field%d", i): "$literal-content"}}, Action: entities.ImportActionMerge, MatchEntityID: "target"}}}
			result, err := s.entity.CommitImport(ctx, req)
			if err != nil || result.Merged != 1 || len(result.Errors) != 0 {
				t.Errorf("merge result: %+v %v", result, err)
			}
		}(i)
	}
	wg.Wait()
	current, err := s.entity.GetEntity(ctx, "target")
	if err != nil {
		t.Fatal(err)
	}
	if current.Classification != "secret" || current.Properties["original"] != true || len(current.Properties) != 13 {
		t.Fatalf("concurrent imports lost fields or downgraded clearance: %+v", current)
	}
	for i := 0; i < 12; i++ {
		if current.Properties[fmt.Sprintf("field%d", i)] != "$literal-content" {
			t.Fatal("import evaluated literal data as an expression")
		}
	}
	bad := oneImport()
	bad.Entities[0].Action, bad.Entities[0].MatchEntityID, bad.Entities[0].Type = entities.ImportActionMerge, "target", "organization"
	j, err := s.SubmitImport(ctx, "owner", bad)
	if err != nil {
		t.Fatal(err)
	}
	s.runOne(ctx)
	finished, err := s.Get(ctx, j.ID, "owner", false)
	if err != nil || finished.Status != "completed_with_errors" || finished.Progress != 1 || finished.Result.Merged != 0 {
		t.Fatalf("invalid merge reported success: %+v %v", finished, err)
	}
}
