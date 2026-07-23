package middleware

import (
	"context"
	"time"
)

// AttemptRecord is the persisted state backing a single rate-limit counter,
// identified by (kind, key) — e.g. kind="login", key=<email/identifier>, or
// kind="forgot", key=<email>. Count is the number of attempts recorded in
// the current window; WindowEnd is when that window ends (an expired
// window is treated as "no attempts yet" by callers, same as before this
// storage layer existed); LockUntil is set only for records that have
// tripped a lockout (currently just login) and is the zero Time otherwise.
type AttemptRecord struct {
	Count     int
	WindowEnd time.Time
	LockUntil time.Time
}

// Locked reports whether the record represents an active lockout as of now.
func (r AttemptRecord) Locked(now time.Time) bool {
	return !r.LockUntil.IsZero() && now.Before(r.LockUntil)
}

// AttemptStore persists the rate-limit counters used by the login-lockout
// and forgot-password throttles (pkg/middleware/rate_limit.go). Records are
// keyed by (kind, key) so a single store/collection can back both throttles.
//
// Every record is expected to carry its own expiry so implementations don't
// accumulate state forever: the in-memory implementation
// (attempt_store_memory.go) runs a periodic purge sweep, and the Mongo
// implementation (attempt_store_mongo.go) relies on a TTL index on the
// stored `expires_at` field. Either way, callers never need to know which
// implementation is active — behavior (thresholds, lockout durations) is
// identical.
type AttemptStore interface {
	// Increment bumps the counter for (kind, key), starting a fresh window
	// of the given duration if no record exists yet or the existing
	// record's window has already elapsed (mirrors the previous in-memory
	// "reset on stale window" behavior). Returns the record *after*
	// incrementing.
	Increment(ctx context.Context, kind, key string, window time.Duration) (AttemptRecord, error)

	// Get returns the current record for (kind, key) verbatim (no window
	// rollover applied — that's Increment's job) and whether one exists.
	Get(ctx context.Context, kind, key string) (AttemptRecord, bool, error)

	// Lock sets LockUntil on the record for (kind, key), resets Count to
	// zero (matching the previous in-memory lockout behavior) and extends
	// WindowEnd to at least `until` so the record isn't reclaimed before
	// the lockout ends. Creates the record if it doesn't already exist.
	Lock(ctx context.Context, kind, key string, until time.Time) error

	// Reset deletes any record for (kind, key).
	Reset(ctx context.Context, kind, key string) error
}
