package jobs

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
	"intelligence-platform/internal/entities"
)

func TestJobsMongoImportExportAndOwnership(t *testing.T) {
	uri := os.Getenv("KOZ_TEST_MONGO_URI")
	if uri == "" {
		t.Skip("KOZ_TEST_MONGO_URI not configured; background job persistence requires live Mongo")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	db := client.Database("koz_jobs_test_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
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
	es := entities.NewService(db, zap.NewNop())
	svc, err := New(db, es, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.EnsureIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	imp, err := svc.SubmitImport(ctx, "u1", ImportRequest{Entities: []entities.ImportCommitEntity{{ImportEntityRow: entities.ImportEntityRow{Index: 0, Type: "person", Classification: "public", Properties: map[string]interface{}{"label": "queued person"}}, Action: entities.ImportActionCreate}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Get(ctx, imp.ID, "u2", false); err == nil {
		t.Fatal("job leaked to a different owner")
	}
	svc.runOne(ctx)
	done, err := svc.Get(ctx, imp.ID, "u1", false)
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != "completed" || done.Result == nil || done.Result.Created != 1 {
		t.Fatalf("import did not finish: %+v", done)
	}
	if _, err = db.Collection("entities").InsertOne(ctx, bson.M{"_id": "csv-test", "type": "person", "properties": bson.M{"label": "=1+1"}, "classification": "public", "source_id": "test", "created_at": time.Now(), "updated_at": time.Now()}); err != nil {
		t.Fatal(err)
	}
	exp, err := svc.SubmitExport(ctx, "u1", ExportRequest{})
	if err != nil {
		t.Fatal(err)
	}
	svc.runOne(ctx)
	ready, err := svc.Get(ctx, exp.ID, "u1", false)
	if err != nil {
		t.Fatal(err)
	}
	if ready.Status != "completed" {
		t.Fatalf("export did not finish: %+v", ready)
	}
	if _, _, err := svc.Download(ctx, exp.ID, "u1", false); err != ErrForbidden {
		t.Fatalf("demoted owner downloaded admin export: %v", err)
	}
	_, stream, err := svc.Download(ctx, exp.ID, "u1", true)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(stream)
	_ = stream.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "'=1+1") {
		t.Fatalf("CSV formula was not neutralized: %s", data)
	}
	queued, err := svc.SubmitImport(ctx, "u1", ImportRequest{Entities: []entities.ImportCommitEntity{{ImportEntityRow: entities.ImportEntityRow{Index: 0, Type: "person", Classification: "public", Properties: map[string]interface{}{"label": "canceled"}}, Action: entities.ImportActionCreate}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.Cancel(ctx, queued.ID, "u1", false); err != nil {
		t.Fatal(err)
	}
	canceled, err := svc.Get(ctx, queued.ID, "u1", false)
	if err != nil {
		t.Fatal(err)
	}
	if canceled.Status != "canceled" {
		t.Fatalf("queued cancel status=%q", canceled.Status)
	}
}
