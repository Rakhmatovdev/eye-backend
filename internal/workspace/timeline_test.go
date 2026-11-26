package workspace

import (
	"context"
	"errors"
	"testing"
)

func TestTimelineRejectsInvalidPaginationBeforeReadingDatabase(t *testing.T) {
	s := &Service{}
	for _, params := range [][2]int{{0, 30}, {1, 0}, {1, 101}, {100001, 30}} {
		if _, err := s.Timeline(context.Background(), "case", Actor{}, "all", params[0], params[1]); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid pagination: %v", err)
		}
	}
	if _, err := s.Timeline(context.Background(), "case", Actor{}, "invalid", 1, 30); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid kind: %v", err)
	}
}
