package classification

import "testing"

func TestClearanceMatrix(t *testing.T) {
	cases := []struct {
		level   int
		label   string
		allowed bool
	}{
		{0, "public", true}, {0, "internal", false}, {1, "internal", true},
		{2, "confidential", false}, {3, "confidential", true}, {4, "secret", false}, {5, "secret", true},
		{5, "unknown", false},
	}
	for _, tc := range cases {
		if got := CanRead(tc.level, tc.label); got != tc.allowed {
			t.Errorf("CanRead(%d,%q)=%t, want %t", tc.level, tc.label, got, tc.allowed)
		}
	}
}
