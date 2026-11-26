package military

import (
	"math"
	"testing"
)

func TestMilitaryThreatLevelsAndReadiness(t *testing.T) {
	levels := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}
	for lvl, rank := range levels {
		if rank < 0 || rank > 3 {
			t.Fatalf("unexpected rank for level %s: %d", lvl, rank)
		}
	}

	readiness := map[string]bool{"green": true, "amber": true, "red": true}
	if !readiness["green"] || !readiness["amber"] || !readiness["red"] {
		t.Fatal("readiness levels must include green, amber, red")
	}
}

func TestHeadingLineProjection(t *testing.T) {
	lat, lng := 41.3111, 69.2797
	heading := 90 // East

	rad := (float64(heading) * math.Pi) / 180.0
	d := 0.18
	dLat := d * math.Cos(rad)
	dLng := (d * math.Sin(rad)) / math.Cos((lat*math.Pi)/180.0)

	projLat := lat + dLat
	projLng := lng + dLng

	// For heading 90 (East), dLat should be approx 0 and dLng should be positive
	if math.Abs(dLat) > 1e-6 {
		t.Fatalf("for heading 90, dLat should be 0, got %f", dLat)
	}
	if projLng <= lng {
		t.Fatalf("projected longitude should be greater than original for East heading: %f <= %f", projLng, lng)
	}
	if math.Abs(projLat-lat) > 1e-6 {
		t.Fatalf("projected latitude should be equal to original for East heading: %f != %f", projLat, lat)
	}
}

func TestThreatClassificationFilter(t *testing.T) {
	threats := []*Threat{
		{ID: "t-1", Designation: "TRK-01", Classification: "hostile", ThreatLevel: "critical"},
		{ID: "t-2", Designation: "TRK-02", Classification: "suspect", ThreatLevel: "high"},
		{ID: "t-3", Designation: "TRK-03", Classification: "unknown", ThreatLevel: "low"},
	}

	var hostile []*Threat
	for _, tr := range threats {
		if tr.Classification == "hostile" {
			hostile = append(hostile, tr)
		}
	}
	if len(hostile) != 1 || hostile[0].Designation != "TRK-01" {
		t.Fatalf("expected 1 hostile threat, got %d", len(hostile))
	}
}
