package workspace

import (
	"intelligence-platform/internal/entities"
	"testing"
	"time"
)

func TestHaversineDistance(t *testing.T) {
	// Tashkent Amir Timur Square (41.311158, 69.279737) to Chorsu Bazaar (41.3275, 69.2394) ~3.8 km
	dist := HaversineDistance(41.311158, 69.279737, 41.3275, 69.2394)
	if dist < 3500 || dist > 4200 {
		t.Fatalf("expected ~3800 meters, got %f", dist)
	}

	// Zero distance
	if d := HaversineDistance(41.0, 69.0, 41.0, 69.0); d != 0 {
		t.Fatalf("expected 0, got %f", d)
	}
}

func TestAnalyzeCoTravel_EncounterFound(t *testing.T) {
	baseTime := time.Date(2026, 5, 1, 14, 0, 0, 0, time.UTC)

	// Entity 1 and Entity 2 are 25 meters apart, 5 minutes apart in time
	sightings := []Sighting{
		{
			ID:        "s1",
			EntityID:  "ent1",
			Latitude:  41.311158,
			Longitude: 69.279737,
			Timestamp: baseTime,
			Location:  "Cafe Central",
		},
		{
			ID:        "s2",
			EntityID:  "ent2",
			Latitude:  41.311200, // ~5 meters away
			Longitude: 69.279750,
			Timestamp: baseTime.Add(3 * time.Minute),
			Location:  "Cafe Central",
		},
		{
			// Another sighting 100 km away
			ID:        "s3",
			EntityID:  "ent3",
			Latitude:  40.000,
			Longitude: 66.000,
			Timestamp: baseTime,
		},
	}

	entityLabels := map[string]*entities.Entity{
		"ent1": {ID: "ent1", Type: "person", Properties: map[string]interface{}{"label": "Suspect A"}},
		"ent2": {ID: "ent2", Type: "person", Properties: map[string]interface{}{"label": "Suspect B"}},
		"ent3": {ID: "ent3", Type: "person", Properties: map[string]interface{}{"label": "Unrelated"}},
	}

	// 50 meters max, 10 minutes max window
	pairs := AnalyzeCoTravel(sightings, entityLabels, 50.0, 10.0)

	if len(pairs) != 1 {
		t.Fatalf("expected 1 co-travel pair, got %d", len(pairs))
	}
	p := pairs[0]
	if (p.Entity1ID != "ent1" || p.Entity2ID != "ent2") && (p.Entity1ID != "ent2" || p.Entity2ID != "ent1") {
		t.Fatalf("expected pair ent1 and ent2, got %+v", p)
	}
	if p.EncounterCount != 1 {
		t.Fatalf("expected 1 encounter, got %d", p.EncounterCount)
	}
	if p.Encounters[0].LocationName != "Cafe Central" {
		t.Fatalf("expected Cafe Central, got %s", p.Encounters[0].LocationName)
	}
}

func TestAnalyzeCoTravel_TooFarInTimeOrSpace(t *testing.T) {
	baseTime := time.Date(2026, 5, 1, 14, 0, 0, 0, time.UTC)

	sightings := []Sighting{
		{
			ID:        "s1",
			EntityID:  "ent1",
			Latitude:  41.311158,
			Longitude: 69.279737,
			Timestamp: baseTime,
		},
		{
			// Same location, but 4 hours later
			ID:        "s2",
			EntityID:  "ent2",
			Latitude:  41.311158,
			Longitude: 69.279737,
			Timestamp: baseTime.Add(4 * time.Hour),
		},
	}

	entityLabels := map[string]*entities.Entity{
		"ent1": {ID: "ent1", Type: "person"},
		"ent2": {ID: "ent2", Type: "person"},
	}

	// Max 15 minutes window
	pairs := AnalyzeCoTravel(sightings, entityLabels, 100.0, 15.0)
	if len(pairs) != 0 {
		t.Fatalf("expected 0 pairs because time window exceeded, got %d", len(pairs))
	}
}

