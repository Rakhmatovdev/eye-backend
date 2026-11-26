package sensors

import (
	"context"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"math"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSensorRejectsInvalidGeographyAndUnknownState(t *testing.T) {
	good := SensorInput{Name: " Camera ", Type: "camera", Lat: 90, Lng: -180, CoverageRadius: 0}
	normalized, e := normalizeSensor(good)
	if e != nil || normalized.Name != "Camera" || normalized.Status != "online" || normalized.Classification != "internal" {
		t.Fatal(normalized, e)
	}
	for _, modify := range []func(*SensorInput){func(i *SensorInput) { i.Lat = 91 }, func(i *SensorInput) { i.Lng = 181 }, func(i *SensorInput) { i.Lat = math.NaN() }, func(i *SensorInput) { i.CoverageRadius = -1 }, func(i *SensorInput) { i.Type = "unknown" }, func(i *SensorInput) { i.Status = "broken" }, func(i *SensorInput) { i.Classification = "none" }, func(i *SensorInput) { i.Name = " " }} {
		bad := good
		modify(&bad)
		if _, e = normalizeSensor(bad); e == nil {
			t.Fatal("invalid sensor accepted", bad)
		}
	}
}
func TestStatsUseSame24HourWindowAndExcludeFutureAndUnidentifiedMongo(t *testing.T) {
	uri := os.Getenv("KOZ_TEST_MONGO_URI")
	if uri == "" {
		t.Skip("KOZ_TEST_MONGO_URI required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, e := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if e != nil {
		t.Fatal(e)
	}
	defer client.Disconnect(context.Background())
	db := client.Database("koz_sensor_test_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
	defer db.Drop(ctx)
	s := NewService(db, nil)
	now := time.Now()
	if _, e = db.Collection("detections").InsertMany(ctx, []interface{}{bson.M{"timestamp": now.Add(-time.Hour), "entity_id": "known"}, bson.M{"timestamp": now.Add(-time.Hour), "entity_id": ""}, bson.M{"timestamp": now.Add(-time.Hour)}, bson.M{"timestamp": now.Add(-25 * time.Hour), "entity_id": "old"}, bson.M{"timestamp": now.Add(time.Hour), "entity_id": "future"}}); e != nil {
		t.Fatal(e)
	}
	stats, e := s.Stats(ctx)
	if e != nil || stats.Detections24h != 3 || stats.IdentifiedHits != 1 {
		t.Fatal(stats, e)
	}
}
