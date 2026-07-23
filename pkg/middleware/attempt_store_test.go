package middleware

import (
	"context"
	"testing"
	"time"
)

// These tests exercise the AttemptStore interface itself (as opposed to
// rate_limit_test.go / rate_limit_purge_test.go, which exercise the
// package-level CheckLoginLockout/RecordFailedLogin/etc. helpers built on
// top of it). Run against MemoryAttemptStore here since it needs no live
// dependency; MongoAttemptStore implements the same interface and is
// verified against a live MongoDB instance instead of an automated test,
// consistent with the rest of this codebase's DB-free unit test style.

func newTestStore(t *testing.T) *MemoryAttemptStore {
	t.Helper()
	s := NewMemoryAttemptStore(0) // no background sweep needed for these tests
	t.Cleanup(s.Close)
	return s
}

func TestAttemptStore_IncrementStartsAndRollsWindow(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	rec, err := s.Increment(ctx, "login", "a@example.com", time.Minute)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rec.Count != 1 {
		t.Fatalf("expected count 1 on first increment, got %d", rec.Count)
	}

	rec, err = s.Increment(ctx, "login", "a@example.com", time.Minute)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rec.Count != 2 {
		t.Fatalf("expected count 2 on second increment within window, got %d", rec.Count)
	}

	// Different kind or key must not share state.
	rec, _ = s.Increment(ctx, "forgot", "a@example.com", time.Minute)
	if rec.Count != 1 {
		t.Fatalf("expected independent counter for a different kind, got %d", rec.Count)
	}
	rec, _ = s.Increment(ctx, "login", "b@example.com", time.Minute)
	if rec.Count != 1 {
		t.Fatalf("expected independent counter for a different key, got %d", rec.Count)
	}
}

func TestAttemptStore_IncrementResetsAfterWindowExpires(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	if _, err := s.Increment(ctx, "login", "expiring@example.com", time.Minute); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Rewind the window into the past to simulate elapsed time.
	s.mu.Lock()
	s.data[recordKey("login", "expiring@example.com")].WindowEnd = time.Now().Add(-time.Second)
	s.mu.Unlock()

	rec, err := s.Increment(ctx, "login", "expiring@example.com", time.Minute)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rec.Count != 1 {
		t.Fatalf("expected counter to restart at 1 after window expiry, got %d", rec.Count)
	}
}

func TestAttemptStore_Get(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	if _, ok, err := s.Get(ctx, "login", "nobody@example.com"); ok || err != nil {
		t.Fatalf("expected no record for unknown key, got ok=%v err=%v", ok, err)
	}

	s.Increment(ctx, "login", "known@example.com", time.Minute)
	rec, ok, err := s.Get(ctx, "login", "known@example.com")
	if err != nil || !ok {
		t.Fatalf("expected record to exist, ok=%v err=%v", ok, err)
	}
	if rec.Count != 1 {
		t.Fatalf("expected count 1, got %d", rec.Count)
	}
}

func TestAttemptStore_LockResetsCountAndExtendsWindow(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	for i := 0; i < 3; i++ {
		s.Increment(ctx, "login", "locked@example.com", time.Minute)
	}

	until := time.Now().Add(15 * time.Minute)
	if err := s.Lock(ctx, "login", "locked@example.com", until); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	rec, ok, err := s.Get(ctx, "login", "locked@example.com")
	if err != nil || !ok {
		t.Fatalf("expected locked record to exist, ok=%v err=%v", ok, err)
	}
	if rec.Count != 0 {
		t.Fatalf("expected Lock to reset count to 0, got %d", rec.Count)
	}
	if !rec.Locked(time.Now()) {
		t.Fatal("expected record to report as locked")
	}
	if rec.WindowEnd.Before(until) {
		t.Fatalf("expected window to be extended to at least the lock time, got %v < %v", rec.WindowEnd, until)
	}
}

func TestAttemptStore_LockOnNonexistentKeyCreatesRecord(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	until := time.Now().Add(time.Minute)
	if err := s.Lock(ctx, "login", "fresh@example.com", until); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	rec, ok, err := s.Get(ctx, "login", "fresh@example.com")
	if err != nil || !ok {
		t.Fatalf("expected Lock to create a record, ok=%v err=%v", ok, err)
	}
	if !rec.Locked(time.Now()) {
		t.Fatal("expected newly-created record to be locked")
	}
}

func TestAttemptStore_Reset(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	s.Increment(ctx, "forgot", "reset-me@example.com", time.Hour)
	if err := s.Reset(ctx, "forgot", "reset-me@example.com"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok, _ := s.Get(ctx, "forgot", "reset-me@example.com"); ok {
		t.Fatal("expected record to be gone after Reset")
	}
}

// TestAttemptRecord_Locked verifies the small Locked helper's zero-value and
// boundary semantics directly, since every store implementation relies on
// it via CheckLoginLockout.
func TestAttemptRecord_Locked(t *testing.T) {
	var zero AttemptRecord
	if zero.Locked(time.Now()) {
		t.Fatal("zero-value record must never report as locked")
	}

	rec := AttemptRecord{LockUntil: time.Now().Add(time.Minute)}
	if !rec.Locked(time.Now()) {
		t.Fatal("expected record with a future LockUntil to be locked")
	}

	rec = AttemptRecord{LockUntil: time.Now().Add(-time.Minute)}
	if rec.Locked(time.Now()) {
		t.Fatal("expected record with a past LockUntil to not be locked")
	}
}
