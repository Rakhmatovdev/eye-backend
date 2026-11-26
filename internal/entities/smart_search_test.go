package entities

import (
	"regexp"
	"testing"
)

func matchesAny(patterns []string, value string) bool {
	for _, pattern := range patterns {
		if regexp.MustCompile("(?i)"+pattern).FindString(value) != "" {
			return true
		}
	}
	return false
}

func TestSmartSearchHandlesUzbekScriptsAndSmallTypos(t *testing.T) {
	if !matchesAny(smartSearchPatterns("O'tkir"), "O‘tkir Rahimov") {
		t.Fatal("apostrophe variant did not match")
	}
	if !matchesAny(smartSearchPatterns("O'tkir"), "Ўткир Раҳимов") {
		t.Fatal("Cyrillic variant did not match")
	}
	if !matchesAny(smartSearchPatterns("Otkir"), "Otkur Rahimov") {
		t.Fatal("one-character typo did not match")
	}
}

func TestSmartSearchEscapesRegexInput(t *testing.T) {
	patterns := smartSearchPatterns("a.*b")
	if matchesAny(patterns, "axxxb") {
		t.Fatal("query was treated as an arbitrary regex")
	}
}
