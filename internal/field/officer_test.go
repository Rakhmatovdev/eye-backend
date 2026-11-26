package field

import (
	"context"
	"testing"
)

func TestFastCheckValidation(t *testing.T) {
	svc := &FieldOfficerService{}
	_, err := svc.FastCheck(context.Background(), FastCheckRequest{})
	if err != ErrInvalidCheckPayload {
		t.Fatalf("expected ErrInvalidCheckPayload, got: %v", err)
	}
}
