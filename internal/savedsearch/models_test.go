package savedsearch

import (
	"strings"
	"testing"
)

func TestValidateSavedSearch(t *testing.T) {
	// Valid request
	req := SaveRequest{
		Name:           " High Risk Suspects ",
		Query:          " risk:>80 ",
		Type:           "person",
		Classification: "secret",
		AlertsEnabled:  true,
	}

	norm, key, err := validate(req)
	if err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	if norm.Name != "High Risk Suspects" {
		t.Fatalf("expected trimmed name, got %q", norm.Name)
	}
	if key != "high risk suspects" {
		t.Fatalf("expected lowercase key, got %q", key)
	}
	if norm.Query != "risk:>80" {
		t.Fatalf("expected trimmed query, got %q", norm.Query)
	}

	// Empty name should fail
	_, _, err = validate(SaveRequest{Name: "   "})
	if err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for empty name, got %v", err)
	}

	// Overly long name (>80 runes) should fail
	longName := strings.Repeat("A", 81)
	_, _, err = validate(SaveRequest{Name: longName})
	if err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for long name, got %v", err)
	}

	// Overly long query (>200 runes) should fail
	longQuery := strings.Repeat("Q", 201)
	_, _, err = validate(SaveRequest{Name: "Valid", Query: longQuery})
	if err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for long query, got %v", err)
	}

	// Invalid classification should fail
	_, _, err = validate(SaveRequest{Name: "Valid", Classification: "top_secret_omega"})
	if err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for unrecognized classification, got %v", err)
	}

	// Valid classifications
	for _, c := range []string{"", "all", "public", "internal", "confidential", "secret"} {
		_, _, err = validate(SaveRequest{Name: "Valid", Classification: c})
		if err != nil {
			t.Fatalf("expected valid for classification %q, got %v", c, err)
		}
	}
}
