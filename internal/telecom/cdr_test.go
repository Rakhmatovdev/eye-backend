package telecom

import (
	"context"
	"testing"
	"time"
)

func TestHaversineDistance(t *testing.T) {
	// Tashkent Amir Temur Square -> Chorsu Bazaar (~3.5km)
	dist := haversineDistanceMeters(41.311081, 69.279737, 41.327068, 69.238473)
	if dist < 3000 || dist > 4500 {
		t.Fatalf("expected distance approx 3.5km, got: %f meters", dist)
	}
}

func TestNormalizeMSISDN(t *testing.T) {
	cases := map[string]string{
		"+998 90 123-45-67": "+998901234567",
		"998901234567":     "+998901234567",
		"+998(91)9876543":  "+998919876543",
	}
	for in, expected := range cases {
		out := normalizeMSISDN(in)
		if out != expected {
			t.Fatalf("expected %s, got %s", expected, out)
		}
	}
}

func TestGeoFenceValidation(t *testing.T) {
	svc := &TelecomService{}
	_, err := svc.GeoFenceDump(context.Background(), GeoFenceDumpQuery{
		Latitude:  41.3,
		Longitude: 69.2,
		RadiusM:   -50,
		FromTime:  time.Now(),
		ToTime:    time.Now().Add(time.Hour),
	})
	if err != ErrInvalidRadius {
		t.Fatalf("expected ErrInvalidRadius, got %v", err)
	}

	_, err = svc.GeoFenceDump(context.Background(), GeoFenceDumpQuery{
		Latitude:  41.3,
		Longitude: 69.2,
		RadiusM:   100,
		FromTime:  time.Now().Add(time.Hour),
		ToTime:    time.Now(),
	})
	if err != ErrInvalidTimeRange {
		t.Fatalf("expected ErrInvalidTimeRange, got %v", err)
	}
}
