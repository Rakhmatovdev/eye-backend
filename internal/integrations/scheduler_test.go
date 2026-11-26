package integrations

import (
	"context"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
	"intelligence-platform/internal/entities"
	"intelligence-platform/internal/jobs"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestScheduleBoundsAndBackoff(t *testing.T) {
	for _, n := range []int{-1, 1, 4, 1441} {
		if validInterval(n) {
			t.Fatal(n)
		}
	}
	for _, n := range []int{0, 5, 60, 1440} {
		if !validInterval(n) {
			t.Fatal(n)
		}
	}
	if retryDelay(1) != time.Minute || retryDelay(2) != 2*time.Minute || retryDelay(100) > 4*time.Minute {
		t.Fatal("unbounded retries")
	}
}
func schedulerService(t *testing.T) (context.Context, *Service) {
	t.Helper()
	uri := os.Getenv("KOZ_TEST_MONGO_URI")
	if uri == "" {
		t.Skip("KOZ_TEST_MONGO_URI required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	db := client.Database("koz_scheduler_test_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
	t.Cleanup(func() {
		c, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = db.Drop(c)
		_ = client.Disconnect(c)
	})
	if _, err = db.Collection("users").InsertOne(ctx, bson.M{"_id": "admin", "role": "admin", "status": "active", "clearance_level": 5}); err != nil {
		t.Fatal(err)
	}
	js, err := jobs.New(db, entities.NewService(db, zap.NewNop()), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err = js.EnsureIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := New(db, js, "test")
	if err != nil {
		t.Fatal(err)
	}
	return ctx, s
}
func TestSchedulerLeaseRestartRetryAndActualCompletionMongo(t *testing.T) {
	ctx, s := schedulerService(t)
	c, _, err := s.Create(ctx, "admin", ConnectorInput{Name: "Scheduled", Kind: "api", URL: "https://api.example.org/data", Enabled: true, DefaultClassification: "internal"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetSchedule(ctx, c.ID, "admin", 4); err == nil {
		t.Fatal("invalid interval")
	}
	if _, err = s.SetSchedule(ctx, c.ID, "admin", 5); err != nil {
		t.Fatal(err)
	}
	var count atomic.Int32
	var fail atomic.Bool
	fail.Store(true)
	s.http = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		count.Add(1)
		code := 200
		body := `{"entities":[{"type":"person","properties":{"external_id":"one","name":"One"}}]}`
		if fail.Load() {
			code = 503
			body = "unavailable"
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})}
	now := time.Now().UTC().Add(time.Second)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.scheduleOne(ctx, now); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	saved, err := s.Get(ctx, c.ID, "admin")
	if err != nil || count.Load() != 1 || saved.SyncAttempts != 1 || saved.LastSuccessAt != nil {
		t.Fatalf("duplicate fetch or false success: %+v %v", saved, err)
	}
	event := saved.ScheduleEventID
	fail.Store(false)
	restarted, _ := New(s.db, s.jobs, "test")
	restarted.http = s.http
	if _, err = restarted.scheduleOne(ctx, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	saved, _ = s.Get(ctx, c.ID, "admin")
	if saved.PendingJobID == "" || saved.ScheduleEventID != event || saved.LastSuccessAt != nil {
		t.Fatal("restart lost event identity or queued job reported success")
	}
	runs, _ := s.Runs(ctx, c.ID, "admin")
	if len(runs) != 1 {
		t.Fatal("retry generated another event")
	}
	_, err = s.db.Collection("background_jobs").UpdateByID(ctx, saved.PendingJobID, bson.M{"$set": bson.M{"status": "completed", "completed_at": now.Add(2 * time.Minute)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.scheduleOne(ctx, now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	saved, _ = s.Get(ctx, c.ID, "admin")
	if saved.LastSuccessAt == nil || saved.PendingJobID != "" || saved.LastSyncError != "" || saved.SyncAttempts != 0 {
		t.Fatalf("completion missing: %+v", saved)
	}
	if count.Load() != 2 {
		t.Fatal("completion polling refetched source")
	}
	_, err = s.db.Collection("users").UpdateByID(ctx, "admin", bson.M{"$set": bson.M{"status": "suspended"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.scheduleOne(ctx, now.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	saved, _ = s.Get(ctx, c.ID, "admin")
	if saved.IntervalMinutes != 0 || count.Load() != 2 {
		t.Fatal("revoked owner fetched again")
	}
}
func TestSchedulerStopsAfterThreeFailedFetchesMongo(t *testing.T) {
	ctx, s := schedulerService(t)
	c, _, err := s.Create(ctx, "admin", ConnectorInput{Name: "Failures", Kind: "api", URL: "https://api.example.org/data", Enabled: true, DefaultClassification: "public"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetSchedule(ctx, c.ID, "admin", 5); err != nil {
		t.Fatal(err)
	}
	s.http = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("unavailable"))}, nil
	})}
	now := time.Now().UTC().Add(time.Second)
	for i := 0; i < 3; i++ {
		if _, err = s.scheduleOne(ctx, now.Add(time.Duration(i)*5*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	saved, _ := s.Get(ctx, c.ID, "admin")
	if saved.IntervalMinutes != 0 || saved.SyncAttempts != 3 || saved.LastSuccessAt != nil || saved.LastSyncError == "" {
		t.Fatalf("retry loop did not stop: %+v", saved)
	}
}
func TestSchedulerPausesPartialImportsAndDoesNotPollDisabledConnectorsMongo(t *testing.T) {
	ctx, s := schedulerService(t)
	c, _, err := s.Create(ctx, "admin", ConnectorInput{Name: "Partial", Kind: "api", URL: "https://api.example.org/data", Enabled: false, DefaultClassification: "public"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetSchedule(ctx, c.ID, "admin", 15); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(time.Second)
	if found, err := s.scheduleOne(ctx, now); err != nil || found {
		t.Fatal("disabled connector scheduled", err)
	}
	hook, _, err := s.Create(ctx, "admin", ConnectorInput{Name: "Hook", Kind: "webhook", DefaultClassification: "public"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetSchedule(ctx, hook.ID, "admin", 15); err == nil {
		t.Fatal("webhook scheduled")
	}
	_, err = s.db.Collection("background_jobs").InsertOne(ctx, bson.M{"_id": "partial", "owner": "admin", "status": "completed", "result": bson.M{"errors": bson.A{"one row failed"}}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Collection("integration_connectors").UpdateByID(ctx, c.ID, bson.M{"$set": bson.M{"enabled": true, "pending_job_id": "partial"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.scheduleOne(ctx, now); err != nil {
		t.Fatal(err)
	}
	saved, _ := s.Get(ctx, c.ID, "admin")
	if saved.IntervalMinutes != 0 || saved.LastSuccessAt != nil {
		t.Fatal("partial import treated as success")
	}
}
