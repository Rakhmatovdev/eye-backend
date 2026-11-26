package middleware

import (
	"context"
	"sync"
	"time"
)

// Login-lockout and forgot-password-quota tracking. State is persisted
// through an AttemptStore (attempt_store.go): by default an in-memory store
// (attempt_store_memory.go), single-instance only, same as before this
// storage-interface refactor; SetAttemptStore swaps in a Mongo-backed store
// (attempt_store_mongo.go) at startup for multi-instance deployments, so
// lockouts/quotas are shared across replicas and survive restarts. Callers
// below (and existing tests) don't need to know which is active — the
// thresholds and lockout durations are identical either way.

const (
	maxLoginFailures = 5
	loginLockWindow  = 15 * time.Minute
)

const loginKind = "login"

// purgeInterval is how often the default in-memory store's background
// sweep runs. Only meaningful while the in-memory store is the active one
// (dev/tests, or as a fallback) — the Mongo store needs no sweep since its
// TTL index reclaims expired records server-side.
const purgeInterval = 10 * time.Minute

var (
	storeMu     sync.RWMutex
	activeStore AttemptStore = NewMemoryAttemptStore(purgeInterval)
)

// SetAttemptStore replaces the package-level rate-limit store. Intended to
// be called once during startup (see cmd/api/main.go) to wire a
// Mongo-backed store; safe to call concurrently but not meant for frequent
// swapping.
func SetAttemptStore(s AttemptStore) {
	storeMu.Lock()
	activeStore = s
	storeMu.Unlock()
}

func attemptStore() AttemptStore {
	storeMu.RLock()
	defer storeMu.RUnlock()
	return activeStore
}

// storeCtx bounds every store call with a short timeout — these functions'
// public signatures predate context plumbing (they're called from
// internal/auth/handler.go without a context), so we derive one internally
// rather than changing every call site.
func storeCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 5*time.Second)
}

// CheckLoginLockout reports whether an identifier is currently locked out
// and, if so, how much time remains.
func CheckLoginLockout(identifier string) (bool, time.Duration, error) {
	ctx, cancel := storeCtx()
	defer cancel()

	rec, ok, err := attemptStore().Get(ctx, loginKind, identifier)
	if err != nil || !ok {
		return false, 0, err
	}
	now := time.Now()
	if rec.Locked(now) {
		return true, rec.LockUntil.Sub(now), nil
	}
	return false, 0, nil
}

// RecordFailedLogin increments the failed-login counter for an identifier
// and returns true if this failure triggered a lockout.
func RecordFailedLogin(identifier string) (bool, error) {
	ctx, cancel := storeCtx()
	defer cancel()

	rec, err := attemptStore().Increment(ctx, loginKind, identifier, loginLockWindow)
	if err != nil {
		return false, err
	}
	if rec.Count >= maxLoginFailures {
		until := time.Now().Add(loginLockWindow)
		if err := attemptStore().Lock(ctx, loginKind, identifier, until); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// ClearFailedLogins resets the counter after a successful login.
func ClearFailedLogins(identifier string) {
	ctx, cancel := storeCtx()
	defer cancel()
	_ = attemptStore().Reset(ctx, loginKind, identifier)
}

// Forgot-password request throttling, same technique as the login lockout
// above but counting every request (not just failures) since a
// forgot-password call always "succeeds" from the caller's point of view.

const (
	maxForgotPasswordRequests = 3
	forgotPasswordWindow      = time.Hour
)

const forgotKind = "forgot"

// CheckForgotPasswordLockout reports whether an identifier has exceeded the
// forgot-password request quota for the current window and, if so, how long
// until the window resets.
func CheckForgotPasswordLockout(identifier string) (bool, time.Duration, error) {
	ctx, cancel := storeCtx()
	defer cancel()

	rec, ok, err := attemptStore().Get(ctx, forgotKind, identifier)
	if err != nil || !ok {
		return false, 0, err
	}
	now := time.Now()
	if now.After(rec.WindowEnd) {
		return false, 0, nil
	}
	if rec.Count >= maxForgotPasswordRequests {
		return true, rec.WindowEnd.Sub(now), nil
	}
	return false, 0, nil
}

// RecordForgotPasswordAttempt increments the request counter for an
// identifier, starting a new window if the previous one has expired.
func RecordForgotPasswordAttempt(identifier string) {
	ctx, cancel := storeCtx()
	defer cancel()
	_, _ = attemptStore().Increment(ctx, forgotKind, identifier, forgotPasswordWindow)
}

// Pentest passive-header-check throttling — same request-counting technique
// as forgot-password above. This is the only pentest endpoint that makes a
// real outbound request, so without a quota an admin session could be used
// to hammer one external target with repeated calls; capped per caller
// rather than globally so it doesn't interfere with other admins.

const (
	maxPassiveChecks   = 10
	passiveCheckWindow = 5 * time.Minute
)

const passiveCheckKind = "passive_check"

// CheckPassiveCheckLimit reports whether identifier has exceeded the
// passive-check quota for the current window and, if so, how long until it
// resets.
func CheckPassiveCheckLimit(identifier string) (bool, time.Duration, error) {
	ctx, cancel := storeCtx()
	defer cancel()

	rec, ok, err := attemptStore().Get(ctx, passiveCheckKind, identifier)
	if err != nil || !ok {
		return false, 0, err
	}
	now := time.Now()
	if now.After(rec.WindowEnd) {
		return false, 0, nil
	}
	if rec.Count >= maxPassiveChecks {
		return true, rec.WindowEnd.Sub(now), nil
	}
	return false, 0, nil
}

// RecordPassiveCheck increments the request counter for an identifier,
// starting a new window if the previous one has expired.
func RecordPassiveCheck(identifier string) {
	ctx, cancel := storeCtx()
	defer cancel()
	_, _ = attemptStore().Increment(ctx, passiveCheckKind, identifier, passiveCheckWindow)
}
