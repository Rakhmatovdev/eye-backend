package alerts

import (
	"errors"
	"testing"
)

func TestAlertStateTransitions(t *testing.T) {
	tests := []struct {
		current, next, note string
		wantErr             bool
	}{
		{"new", "investigating", "", false},
		{"new", "resolved", "closed after review", false},
		{"new", "resolved", "", true},
		{"investigating", "false_positive", "duplicate source", false},
		{"resolved", "investigating", "new evidence", false},
		{"resolved", "investigating", "", true},
		{"false_positive", "resolved", "", true},
	}
	for _, tc := range tests {
		err := nextAlertState(tc.current, tc.next, tc.note)
		if tc.wantErr && !errors.Is(err, ErrInvalidAlertState) {
			t.Errorf("%s -> %s: got %v, want invalid transition", tc.current, tc.next, err)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("%s -> %s: unexpected %v", tc.current, tc.next, err)
		}
	}
}
