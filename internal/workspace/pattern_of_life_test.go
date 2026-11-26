package workspace

import (
	"testing"
	"time"

	"intelligence-platform/internal/entities"
)

func TestAnalyzePatternOfLife_DetectsAnomalies(t *testing.T) {
	baseDay := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)

	sightings := []Sighting{
		// Normal daytime sightings around Amir Timur Square (41.3111, 69.2797)
		{ID: "s1", EntityID: "ent1", Latitude: 41.3111, Longitude: 69.2797, Timestamp: baseDay, Location: "Toshkent Markaz"},
		{ID: "s2", EntityID: "ent1", Latitude: 41.3120, Longitude: 69.2805, Timestamp: baseDay.Add(3 * time.Hour), Location: "Toshkent Markaz"},
		{ID: "s3", EntityID: "ent1", Latitude: 41.3115, Longitude: 69.2790, Timestamp: time.Date(2026, 6, 16, 1, 50, 0, 0, time.UTC), Location: "Toshkent Markaz"},
		// Off-hours (02:30 UTC) + high-velocity jump + geofence deviation (~270 km away to Samarkand in 40 mins)
		{ID: "s4", EntityID: "ent1", Latitude: 39.6542, Longitude: 66.9597, Timestamp: time.Date(2026, 6, 16, 2, 30, 0, 0, time.UTC), Location: "Samarqand"},
		// Normal baseline entity with no anomalies
		{ID: "s5", EntityID: "ent2", Latitude: 41.3275, Longitude: 69.2394, Timestamp: baseDay.Add(2 * time.Hour), Location: "Chorsu"},
		{ID: "s6", EntityID: "ent2", Latitude: 41.3280, Longitude: 69.2400, Timestamp: baseDay.Add(5 * time.Hour), Location: "Chorsu"},
	}

	entityMap := map[string]*entities.Entity{
		"ent1": {ID: "ent1", Type: "person", Properties: map[string]interface{}{"label": "Gumonlanuvchi A"}},
		"ent2": {ID: "ent2", Type: "vehicle", Properties: map[string]interface{}{"label": "01 A 777 AA"}},
	}

	res := AnalyzePatternOfLife(sightings, entityMap)
	if len(res.Profiles) != 2 {
		t.Fatalf("expected 2 profiles, got %d", len(res.Profiles))
	}

	// Profiles are sorted by anomaly count descending, so ent1 must be first
	p1 := res.Profiles[0]
	if p1.EntityID != "ent1" {
		t.Fatalf("expected ent1 first, got %s", p1.EntityID)
	}
	if p1.PrimaryZone != "Toshkent Markaz" {
		t.Fatalf("expected PrimaryZone Toshkent Markaz, got %s", p1.PrimaryZone)
	}

	hasType := func(kind string) bool {
		for _, a := range p1.Anomalies {
			if a.AnomalyType == kind {
				return true
			}
		}
		return false
	}

	if !hasType("off_hours_activity") {
		t.Fatalf("expected off_hours_activity anomaly, got %+v", p1.Anomalies)
	}
	if !hasType("geofence_deviation") {
		t.Fatalf("expected geofence_deviation anomaly, got %+v", p1.Anomalies)
	}
	if !hasType("high_velocity_jump") {
		t.Fatalf("expected high_velocity_jump anomaly, got %+v", p1.Anomalies)
	}

	p2 := res.Profiles[1]
	if p2.EntityID != "ent2" || len(p2.Anomalies) != 0 {
		t.Fatalf("expected ent2 with 0 anomalies, got %+v", p2)
	}
	if p2.RoutineScore <= p1.RoutineScore {
		t.Fatalf("expected routine entity ent2 (%f) to have higher routine score than anomalous ent1 (%f)", p2.RoutineScore, p1.RoutineScore)
	}
}
