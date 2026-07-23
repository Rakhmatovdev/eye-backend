package middleware

import (
	"context"
	"sync"
	"time"
)

// MemoryAttemptStore is the single-instance, in-process AttemptStore
// implementation. It backs the rate limiters by default and remains the
// fallback used when no shared (Mongo) store is wired in — e.g. local dev,
// unit tests, or if Mongo is temporarily unavailable at startup — so a
// single-instance deployment keeps working exactly as it did before the
// storage-interface refactor.
//
// Entries only ever grow on write; a background sweep (started by
// NewMemoryAttemptStore when purgeInterval > 0) purges anything whose
// window (and, for locked records, lockout) has passed, so a long-running
// process doesn't leak memory in proportion to distinct keys seen over its
// lifetime.
type MemoryAttemptStore struct {
	mu   sync.Mutex
	data map[string]*AttemptRecord
	stop chan struct{}
}

// NewMemoryAttemptStore creates an in-memory store. If purgeInterval > 0, a
// background goroutine sweeps expired entries at that cadence; callers that
// don't need the sweep (e.g. short-lived test stores) can pass 0.
func NewMemoryAttemptStore(purgeInterval time.Duration) *MemoryAttemptStore {
	s := &MemoryAttemptStore{data: make(map[string]*AttemptRecord)}
	if purgeInterval > 0 {
		s.stop = make(chan struct{})
		go s.purgeLoop(purgeInterval)
	}
	return s
}

func recordKey(kind, key string) string { return kind + "|" + key }

func (s *MemoryAttemptStore) Increment(_ context.Context, kind, key string, window time.Duration) (AttemptRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	k := recordKey(kind, key)
	now := time.Now()
	rec := s.data[k]
	if rec == nil || now.After(rec.WindowEnd) {
		rec = &AttemptRecord{WindowEnd: now.Add(window)}
		s.data[k] = rec
	}
	rec.Count++
	return *rec, nil
}

func (s *MemoryAttemptStore) Get(_ context.Context, kind, key string) (AttemptRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.data[recordKey(kind, key)]
	if !ok {
		return AttemptRecord{}, false, nil
	}
	return *rec, true, nil
}

func (s *MemoryAttemptStore) Lock(_ context.Context, kind, key string, until time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	k := recordKey(kind, key)
	rec := s.data[k]
	if rec == nil {
		rec = &AttemptRecord{}
		s.data[k] = rec
	}
	rec.LockUntil = until
	rec.Count = 0
	if until.After(rec.WindowEnd) {
		rec.WindowEnd = until
	}
	return nil
}

func (s *MemoryAttemptStore) Reset(_ context.Context, kind, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, recordKey(kind, key))
	return nil
}

// Close stops the background purge goroutine, if one was started. Only
// needed by tests that create throwaway stores; the process-lifetime
// default store is never closed.
func (s *MemoryAttemptStore) Close() {
	if s.stop != nil {
		close(s.stop)
	}
}

func (s *MemoryAttemptStore) purgeLoop(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.purgeExpired()
		case <-s.stop:
			return
		}
	}
}

// purgeExpired deletes entries whose window (and, for locked records, the
// lockout) is entirely in the past. A record whose window/lock has expired
// but hasn't yet been purged is still correctly treated as "no active
// attempts/lockout" by Get/Increment — purging is a pure memory-reclamation
// step and never changes observable behavior.
func (s *MemoryAttemptStore) purgeExpired() {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, rec := range s.data {
		expiry := rec.WindowEnd
		if rec.LockUntil.After(expiry) {
			expiry = rec.LockUntil
		}
		if now.After(expiry) {
			delete(s.data, k)
		}
	}
}
