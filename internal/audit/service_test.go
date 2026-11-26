package audit

import (
	"context"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"
	"go.uber.org/zap"
)

func TestVerifyEntries_ValidAndTampered(t *testing.T) {
	t0 := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Minute)

	h1 := ComputeHash("u1", "post", "/api/v1/cases", "127.0.0.1", "success", t0, zeroHash)
	h2 := ComputeHash("u2", "delete", "/api/v1/cases/1", "127.0.0.1", "success", t1, h1)

	entries := []*AuditLog{
		{ID: 1, UserID: "u1", Action: "post", Resource: "/api/v1/cases", IP: "127.0.0.1", Result: "success", Hash: h1, PrevHash: zeroHash, Timestamp: t0},
		{ID: 2, UserID: "u2", Action: "delete", Resource: "/api/v1/cases/1", IP: "127.0.0.1", Result: "success", Hash: h2, PrevHash: h1, Timestamp: t1},
	}

	res := VerifyEntries(entries)
	if !res.Valid || res.Checked != 2 || res.LatestHash != h2 {
		t.Fatalf("expected valid chain, got %+v", res)
	}

	// Tamper with PrevHash on record 2 (keeping its own hash matching the tampered prev_hash to isolate linkage check).
	fakePrev := "1111111111111111111111111111111111111111111111111111111111111111"
	brokenLink := []*AuditLog{
		entries[0],
		{ID: 2, UserID: "u2", Action: "delete", Resource: "/api/v1/cases/1", IP: "127.0.0.1", Result: "success", Hash: ComputeHash("u2", "delete", "/api/v1/cases/1", "127.0.0.1", "success", t1, fakePrev), PrevHash: fakePrev, Timestamp: t1},
	}
	resLink := VerifyEntries(brokenLink)
	if resLink.Valid || resLink.FirstBrokenID != 2 || resLink.Reason != "prev_hash_mismatch" {
		t.Fatalf("expected prev_hash_mismatch on ID 2, got %+v", resLink)
	}

	// Tamper with payload field without recomputing hash.
	tampered := []*AuditLog{
		{ID: 1, UserID: "attacker", Action: "post", Resource: "/api/v1/cases", IP: "127.0.0.1", Result: "success", Hash: h1, PrevHash: zeroHash, Timestamp: t0},
	}
	resTamper := VerifyEntries(tampered)
	if resTamper.Valid || resTamper.FirstBrokenID != 1 || resTamper.Reason != "hash_mismatch" {
		t.Fatalf("expected hash_mismatch on ID 1, got %+v", resTamper)
	}
}

func TestVerifyChain_WireMock(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("reverses descending db batch and verifies chain", func(mt *mtest.T) {
		svc := NewService(mt.DB, zap.NewNop())
		t0 := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
		t1 := t0.Add(10 * time.Second)
		h1 := ComputeHash("u1", "login", "/api/v1/auth/login", "::1", "success", t0, zeroHash)
		h2 := ComputeHash("u1", "post", "/api/v1/projects", "::1", "success", t1, h1)

		mt.AddMockResponses(mtest.CreateCursorResponse(0, mt.DB.Name()+".audit_logs", mtest.FirstBatch,
			bson.D{
				{Key: "id", Value: int64(2)},
				{Key: "user_id", Value: "u1"},
				{Key: "action", Value: "post"},
				{Key: "resource", Value: "/api/v1/projects"},
				{Key: "ip", Value: "::1"},
				{Key: "result", Value: "success"},
				{Key: "hash", Value: h2},
				{Key: "prev_hash", Value: h1},
				{Key: "ts", Value: t1},
			},
			bson.D{
				{Key: "id", Value: int64(1)},
				{Key: "user_id", Value: "u1"},
				{Key: "action", Value: "login"},
				{Key: "resource", Value: "/api/v1/auth/login"},
				{Key: "ip", Value: "::1"},
				{Key: "result", Value: "success"},
				{Key: "hash", Value: h1},
				{Key: "prev_hash", Value: zeroHash},
				{Key: "ts", Value: t0},
			},
		))

		v, err := svc.VerifyChain(context.Background(), 100)
		if err != nil {
			mt.Fatalf("unexpected error: %v", err)
		}
		if !v.Valid || v.Checked != 2 || v.LatestHash != h2 {
			mt.Fatalf("unexpected verification result: %+v", v)
		}
	})
}
