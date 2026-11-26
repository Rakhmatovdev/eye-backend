package osint

import (
	"context"
	"testing"
)

func TestDetectUzbekCarrier(t *testing.T) {
	c1 := detectUzbekCarrier("+998901234567")
	if c1.Carrier != "Beeline (Unitel)" {
		t.Fatalf("expected Beeline, got: %s", c1.Carrier)
	}

	c2 := detectUzbekCarrier("+998931234567")
	if c2.Carrier != "Ucell (COSCOM)" {
		t.Fatalf("expected Ucell, got: %s", c2.Carrier)
	}

	c3 := detectUzbekCarrier("+998971234567")
	if c3.Carrier != "Mobiuz (UMS)" {
		t.Fatalf("expected Mobiuz, got: %s", c3.Carrier)
	}
}

func TestBuildDigitalFootprintValidation(t *testing.T) {
	svc := &OSINTService{}
	_, err := svc.BuildDigitalFootprint(context.Background(), "")
	if err == nil {
		t.Fatal("expected error on empty query, got nil")
	}
}
