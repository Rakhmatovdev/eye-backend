package workflow

import (
	"errors"
	"testing"
)

func TestNextStatusTransitions(t *testing.T) {
	tests := []struct {
		current, action, comment, want string
		wantErr                        bool
	}{
		{"open", "submit_review", "", "in_review", false},
		{"changes_requested", "submit_review", "", "in_review", false},
		{"in_review", "request_changes", "Need source", "changes_requested", false},
		{"in_review", "request_changes", "", "", true},
		{"in_review", "approve", "", "approved", false},
		{"approved", "complete", "", "completed", false},
		{"completed", "reopen", "Evidence incomplete", "changes_requested", false},
		{"completed", "reopen", "", "", true},
		{"completed", "approve", "", "", true},
	}
	for _, tc := range tests {
		got, err := nextStatus(tc.current, tc.action, tc.comment)
		if tc.wantErr {
			if !errors.Is(err, ErrInvalidTransition) {
				t.Errorf("%s from %s: error=%v", tc.action, tc.current, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s from %s: got %q, %v; want %q", tc.action, tc.current, got, err, tc.want)
		}
	}
}
