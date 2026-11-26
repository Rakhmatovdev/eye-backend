package entities

import (
	"testing"
)

func TestNormalizers(t *testing.T) {
	// PINFL
	if got := NormalizePINFL("30101901234567"); got != "30101901234567" {
		t.Fatalf("expected 30101901234567, got %q", got)
	}
	if got := NormalizePINFL("301-0190-1234567"); got != "30101901234567" {
		t.Fatalf("expected 30101901234567 from formatted, got %q", got)
	}
	if got := NormalizePINFL("12345"); got != "" {
		t.Fatalf("expected empty for invalid pinfl, got %q", got)
	}

	// INN
	if got := NormalizeINN("123456789"); got != "123456789" {
		t.Fatalf("expected 123456789, got %q", got)
	}
	if got := NormalizeINN("123 456 789"); got != "123456789" {
		t.Fatalf("expected 123456789, got %q", got)
	}

	// Passport
	if got := NormalizePassport("AA1234567"); got != "AA1234567" {
		t.Fatalf("expected AA1234567, got %q", got)
	}
	if got := NormalizePassport("aa 1234567"); got != "AA1234567" {
		t.Fatalf("expected AA1234567, got %q", got)
	}

	// Plate
	if got := NormalizePlate("01 A 777 AA"); got != "01A777AA" {
		t.Fatalf("expected 01A777AA, got %q", got)
	}

	// Phone
	if got := NormalizePhone("+998 90 123-45-67"); got != "+998901234567" {
		t.Fatalf("expected +998901234567, got %q", got)
	}
	if got := NormalizePhone("901234567"); got != "+998901234567" {
		t.Fatalf("expected +998901234567, got %q", got)
	}
}

func TestJaroWinklerSimilarity(t *testing.T) {
	if sim := JaroWinklerSimilarity("Karimov", "Karimov"); sim != 1.0 {
		t.Fatalf("expected 1.0 for exact, got %f", sim)
	}
	if sim := JaroWinklerSimilarity("Karimov", "Karimova"); sim < 0.90 {
		t.Fatalf("expected > 0.90, got %f", sim)
	}
	if sim := JaroWinklerSimilarity("Tashkent", "Samarkand"); sim > 0.60 {
		t.Fatalf("expected low similarity, got %f", sim)
	}
}

func TestCompareEntityPair_PINFLMatch(t *testing.T) {
	e1 := &Entity{
		ID:   "e1",
		Type: "person",
		Properties: map[string]interface{}{
			"label": "Aliyev Vali",
			"pinfl": "30101901234567",
		},
	}
	e2 := &Entity{
		ID:   "e2",
		Type: "person",
		Properties: map[string]interface{}{
			"label": "Vali Aliyev",
			"pinfl": "30101901234567",
		},
	}

	cand := CompareEntityPair(e1, e2)
	if cand.Confidence < 0.95 {
		t.Fatalf("expected auto-merge confidence >= 0.95 for exact PINFL match, got %f", cand.Confidence)
	}
	if cand.Recommendation != RecommendationAutoMerge {
		t.Fatalf("expected auto_merge recommendation, got %s", cand.Recommendation)
	}
}

func TestCompareEntityPair_Conflict(t *testing.T) {
	e1 := &Entity{
		ID:   "e1",
		Type: "person",
		Properties: map[string]interface{}{
			"label": "Toshmatov Anvar",
			"pinfl": "30101901234567",
		},
	}
	e2 := &Entity{
		ID:   "e2",
		Type: "person",
		Properties: map[string]interface{}{
			"label": "Toshmatov Anvar",
			"pinfl": "30202959876543", // Conflicting PINFL
		},
	}

	cand := CompareEntityPair(e1, e2)
	if cand.Confidence > 0.50 {
		t.Fatalf("expected low confidence due to conflicting PINFL, got %f", cand.Confidence)
	}
	if cand.Recommendation == RecommendationAutoMerge {
		t.Fatalf("should not recommend auto merge with conflicting PINFL")
	}
}

func TestCompareEntityPair_CyrillicLatinName(t *testing.T) {
	e1 := &Entity{
		ID:   "e1",
		Type: "person",
		Properties: map[string]interface{}{
			"name": "Алишер Навоий",
		},
	}
	e2 := &Entity{
		ID:   "e2",
		Type: "person",
		Properties: map[string]interface{}{
			"name": "Alisher Navoiy",
		},
	}

	cand := CompareEntityPair(e1, e2)
	if cand.Confidence < 0.70 {
		t.Fatalf("expected partial/high confidence for Cyrillic and Latin transliteration, got %f", cand.Confidence)
	}
}

