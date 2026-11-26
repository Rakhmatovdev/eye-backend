package sensors

import (
	"math"
	"testing"
)

func TestNormalizePlateAndHomoglyphs(t *testing.T) {
	// Mixed Cyrillic 'А', 'В', 'М'
	input := "01 А 777 ВМ"
	expected := "01A777BM"
	got := NormalizePlate(input)
	if got != expected {
		t.Fatalf("NormalizePlate(%q) = %q, want %q", input, got, expected)
	}

	// Lowercase and dashes
	if got := NormalizePlate("10-b-123-cd"); got != "10B123CD" {
		t.Fatalf("NormalizePlate failed for dashed lowercase: %q", got)
	}
}

func TestParseUzbekPlate(t *testing.T) {
	tests := []struct {
		raw         string
		valid       bool
		category    string
		regionCode  string
		regionName  string
		formatted   string
	}{
		{
			raw:        "01 A 777 AA",
			valid:      true,
			category:   "private",
			regionCode: "01",
			regionName: "Toshkent shahri",
			formatted:  "01 A 777 AA",
		},
		{
			raw:        "30 555 BAA",
			valid:      true,
			category:   "commercial",
			regionCode: "30",
			regionName: "Samarqand viloyati",
			formatted:  "30 555 BAA",
		},
		{
			raw:        "01 001 PAA",
			valid:      true,
			category:   "state",
			regionCode: "01",
			regionName: "Toshkent shahri",
			formatted:  "01 001 PAA",
		},
		{
			raw:        "CMD 01 01",
			valid:      true,
			category:   "diplomatic",
			formatted:  "CMD 01 01",
		},
		{
			raw:        "99 A 123 AA", // invalid region 99
			valid:      false,
			category:   "private",
			regionCode: "99",
		},
		{
			raw:        "INVALID_PLATE",
			valid:      false,
			category:   "unknown",
		},
	}

	for _, tt := range tests {
		info, err := ParseUzbekPlate(tt.raw)
		if err != nil && tt.valid {
			t.Fatalf("ParseUzbekPlate(%q) returned unexpected error: %v", tt.raw, err)
		}
		if info.IsValid != tt.valid {
			t.Fatalf("ParseUzbekPlate(%q) IsValid = %v, want %v", tt.raw, info.IsValid, tt.valid)
		}
		if info.Category != tt.category {
			t.Fatalf("ParseUzbekPlate(%q) Category = %q, want %q", tt.raw, info.Category, tt.category)
		}
		if tt.regionCode != "" && info.RegionCode != tt.regionCode {
			t.Fatalf("ParseUzbekPlate(%q) RegionCode = %q, want %q", tt.raw, info.RegionCode, tt.regionCode)
		}
		if tt.regionName != "" && info.RegionName != tt.regionName {
			t.Fatalf("ParseUzbekPlate(%q) RegionName = %q, want %q", tt.raw, info.RegionName, tt.regionName)
		}
	}
}

func TestMatchPlate(t *testing.T) {
	// Exact match
	score, ok := MatchPlate("01 A 777 AA", "01A777AA")
	if !ok || score != 1.0 {
		t.Fatalf("expected exact match, got score %f, ok %v", score, ok)
	}

	// 1-character OCR difference (777 vs 771)
	score, ok = MatchPlate("01A777AA", "01A771AA")
	if !ok || score < 0.85 {
		t.Fatalf("expected 1-char OCR tolerance match, got score %f, ok %v", score, ok)
	}

	// Far mismatch
	score, ok = MatchPlate("01A777AA", "30B999ZZ")
	if ok || score > 0.5 {
		t.Fatalf("expected mismatch, got score %f, ok %v", score, ok)
	}
}

func TestCosineSimilarityAndFaceMatching(t *testing.T) {
	dim := 512
	vecA := make([]float64, dim)
	vecB := make([]float64, dim)
	vecOpposite := make([]float64, dim)

	for i := 0; i < dim; i++ {
		vecA[i] = 1.0 / math.Sqrt(float64(dim))
		vecB[i] = vecA[i]
		vecOpposite[i] = -vecA[i]
	}

	// Identical vectors
	sim, err := CosineSimilarity(vecA, vecB)
	if err != nil || math.Abs(sim-1.0) > 1e-6 {
		t.Fatalf("expected similarity ~1.0, got %f, err: %v", sim, err)
	}

	// Opposite vectors
	sim, err = CosineSimilarity(vecA, vecOpposite)
	if err != nil || math.Abs(sim-(-1.0)) > 1e-6 {
		t.Fatalf("expected similarity ~-1.0, got %f, err: %v", sim, err)
	}

	// Orthogonal vectors
	vecC := make([]float64, dim)
	vecD := make([]float64, dim)
	for i := 0; i < dim/2; i++ {
		vecC[i] = 1.0
	}
	for i := dim / 2; i < dim; i++ {
		vecD[i] = 1.0
	}
	sim, err = CosineSimilarity(vecC, vecD)
	if err != nil || math.Abs(sim) > 1e-6 {
		t.Fatalf("expected orthogonal similarity ~0.0, got %f, err: %v", sim, err)
	}

	// MatchFace function
	score, matched := MatchFace(vecA, vecB, DefaultFaceMatchThreshold)
	if !matched || score < DefaultFaceMatchThreshold {
		t.Fatalf("expected MatchFace to succeed, got score %f, matched %v", score, matched)
	}

	// Dimension mismatch error
	_, err = CosineSimilarity(vecA, []float64{1.0, 2.0})
	if err == nil {
		t.Fatal("expected dimension mismatch error, got nil")
	}
}

func TestCameraVisionConeAndFOV(t *testing.T) {
	// Tashkent coordinates
	camLat, camLng := 41.3111, 69.2797
	heading := 90.0 // East
	fov := 60.0    // 60-degree viewing angle
	rangeM := 500.0 // 500 meters

	cone := CameraVisionCone(camLat, camLng, heading, fov, rangeM)
	if len(cone) < 14 {
		t.Fatalf("expected at least 14 polygon vertices, got %d", len(cone))
	}
	// First and last point must be camera location
	if cone[0][0] != camLat || cone[0][1] != camLng {
		t.Fatalf("expected cone start at camera lat/lng")
	}
	last := len(cone) - 1
	if cone[last][0] != camLat || cone[last][1] != camLng {
		t.Fatalf("expected cone end at camera lat/lng (closed polygon)")
	}

	// Target 100 meters directly East (heading 90) -> should be inside FOV
	tgtLat, tgtLng := destinationPoint(camLat, camLng, 90.0, 100.0)
	if !IsPointInFOV(camLat, camLng, heading, fov, rangeM, tgtLat, tgtLng) {
		t.Fatal("target 100m directly in front should be in FOV")
	}

	// Target 100 meters directly West (heading 270, behind camera) -> should NOT be inside FOV
	behindLat, behindLng := destinationPoint(camLat, camLng, 270.0, 100.0)
	if IsPointInFOV(camLat, camLng, heading, fov, rangeM, behindLat, behindLng) {
		t.Fatal("target behind camera should NOT be in FOV")
	}

	// Target 1000 meters East (exceeds range of 500m) -> should NOT be inside FOV
	farLat, farLng := destinationPoint(camLat, camLng, 90.0, 1000.0)
	if IsPointInFOV(camLat, camLng, heading, fov, rangeM, farLat, farLng) {
		t.Fatal("target beyond range should NOT be in FOV")
	}
}
