package events

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

func TestTimelineClearanceMongo(t *testing.T) {
	uri := os.Getenv("KOZ_TEST_MONGO_URI")
	if uri == "" {
		t.Skip("KOZ_TEST_MONGO_URI not configured; timeline entity-clearance filtering requires live Mongo")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	db := client.Database("koz_timeline_test_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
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
	now := time.Now()
	if _, err = db.Collection("entities").InsertMany(ctx, []interface{}{bson.M{"_id": "pub", "classification": "public"}, bson.M{"_id": "secret", "classification": "secret"}}); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Collection("events").InsertMany(ctx, []interface{}{Event{ID: "public-event", EntityID: "pub", Timestamp: now, Title: "public", CreatedAt: now}, Event{ID: "secret-event", EntityID: "secret", Timestamp: now, Title: "secret", CreatedAt: now}, Event{ID: "orphan-event", EntityID: "missing", Timestamp: now, Title: "orphan", CreatedAt: now}}); err != nil {
		t.Fatal(err)
	}
	svc := NewService(db, nil)
	list, _, err := svc.ListAccessible(ctx, "", "", 0, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != "public-event" {
		t.Fatalf("public timeline leaked hidden/orphan events: %+v", list)
	}
	if _, err = svc.CreateAccessible(ctx, CreateEventRequest{EntityID: "secret", Timestamp: now, Title: "attempt"}, 1, false); err != ErrEventEntityForbidden {
		t.Fatalf("expected clearance denial, got %v", err)
	}
}
