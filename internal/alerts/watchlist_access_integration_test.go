package alerts

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
	"intelligence-platform/internal/realtime"
	"intelligence-platform/pkg/pagination"
)

func TestWatchlistClearanceAndOwnershipMongo(t *testing.T) {
	uri := os.Getenv("KOZ_TEST_MONGO_URI")
	if uri == "" {
		t.Skip("KOZ_TEST_MONGO_URI not configured; watchlist clearance requires live Mongo")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	db := client.Database("koz_watchlist_test_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if e := db.Drop(cleanup); e != nil {
			t.Errorf("cleanup: %v", e)
		}
		_ = client.Disconnect(cleanup)
	})
	if err = client.Ping(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Collection("entities").InsertMany(ctx, []interface{}{bson.M{"_id": "pub", "classification": "public", "properties": bson.M{"name": "Public"}}, bson.M{"_id": "secret", "classification": "secret", "properties": bson.M{"name": "Secret"}}}); err != nil {
		t.Fatal(err)
	}
	_, err = db.Collection("watchlist").InsertOne(ctx, WatchlistEntry{ID: "secret-row", EntityID: "secret", EntityLabel: "Secret", CreatedBy: "other@example.test", CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Collection("alerts").InsertMany(ctx, []interface{}{Alert{ID: "public-alert", EntityID: "pub", RuleID: "r1", CreatedAt: time.Now()}, Alert{ID: "secret-alert", EntityID: "secret", RuleID: "r1", CreatedAt: time.Now()}, Alert{ID: "unlinked-alert", RuleID: "r1", CreatedAt: time.Now()}})
	if err != nil {
		t.Fatal(err)
	}
	// A public direct reference cannot authorize a secret or orphaned secondary
	// reference: the title/message may describe either of those subjects.
	if _, err = db.Collection("detections").InsertOne(ctx, bson.M{"_id": "secret-det", "entity_id": "secret"}); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Collection("mil_threats").InsertOne(ctx, bson.M{"_id": "secret-threat", "entity_id": "secret"}); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Collection("alerts").InsertMany(ctx, []interface{}{
		Alert{ID: "mixed-detection", EntityID: "pub", DetectionID: "secret-det", CreatedAt: time.Now()},
		Alert{ID: "mixed-threat", EntityID: "pub", ThreatID: "secret-threat", CreatedAt: time.Now()},
		Alert{ID: "mixed-orphan", EntityID: "pub", DetectionID: "missing", CreatedAt: time.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	svc := NewService(db, zap.NewNop())
	list, err := svc.ListWatchlistAccessible(ctx, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("secret watchlist leaked: %+v", list)
	}
	alerts, total, err := svc.ListAlertsAccessible(ctx, nil, "", pagination.Params{Page: 1, Limit: 20}, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(alerts) != 1 || alerts[0].ID != "public-alert" {
		t.Fatalf("alert clearance leak: total=%d alerts=%+v", total, alerts)
	}
	if err = svc.CanAccessAlert(ctx, "secret-alert", 1, false); err != ErrEntityForbidden {
		t.Fatalf("expected secret alert denial, got %v", err)
	}
	for _, id := range []string{"mixed-detection", "mixed-threat", "mixed-orphan"} {
		if err = svc.CanAccessAlert(ctx, id, 1, false); err != ErrEntityForbidden {
			t.Fatalf("mixed reference %s permitted mutation: %v", id, err)
		}
		if err = svc.CanAccessAlert(ctx, id, 1, true); err != nil {
			t.Fatalf("administrator cannot access %s: %v", id, err)
		}
	}
	if _, err = svc.AddWatchlistAccessible(ctx, AddWatchlistRequest{EntityID: "secret"}, "u@example.test", 1, false); err != ErrEntityForbidden {
		t.Fatalf("expected clearance denial, got %v", err)
	}
	if err = svc.DeleteWatchlistOwned(ctx, "secret-row", "u@example.test", false); err != ErrWatchlistNotFound {
		t.Fatalf("non-owner deleted watchlist row: %v", err)
	}
	if err = svc.DeleteWatchlistOwned(ctx, "secret-row", "admin@example.test", true); err != nil {
		t.Fatal(err)
	}
	// The shared hub must broadcast only invalidation, never classified alert
	// contents or identifying references, even when the evaluator knows them.
	hub := realtime.NewHub(zap.NewNop())
	hub.Broadcast = make(chan []byte, 1)
	hub.Clients[&realtime.Client{}] = true
	insertIfNew(ctx, db, hub, zap.NewNop(), AlertRule{ID: "ws-rule", Name: "Sensitive rule", Severity: "high"}, Candidate{EntityID: "secret", Title: "Sensitive title", Message: "Sensitive message"})
	select {
	case frame := <-hub.Broadcast:
		var payload map[string]interface{}
		if err = json.Unmarshal(frame, &payload); err != nil || len(payload) != 1 || payload["type"] != "alerts_changed" {
			t.Fatalf("shared socket leaked alert content: %s (%v)", frame, err)
		}
	default:
		t.Fatal("no invalidation broadcast for new alert")
	}
}
