package middleware

import (
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// GlobalRateLimit is a simple sliding-window rate limiter keyed by client IP.
// It is meant as a defence-in-depth layer on top of the per-endpoint
// login-lockout / forgot-password throttles (rate_limit.go): those protect
// specific auth endpoints, this one caps total API request rate from a single
// IP to prevent resource exhaustion and brute-force enumeration on other
// endpoints.
//
// Design goals:
//   - Zero external dependencies (no Redis in the default stack).
//   - Lock-per-bucket (not global lock) so hot paths don't serialize.
//   - Automatic expiry: buckets with no recent traffic are removed by a
//     periodic sweep, bounding memory growth regardless of attacker diversity.
//
// Limits (tuneable via New):
//   - maxRequests per window per IP.
//   - window duration.
//
// When the limit is exceeded the handler returns 429 Too Many Requests with a
// Retry-After header indicating how long until the window resets.
//
// Usage in main.go:
//
//	r.Use(mw.GlobalRateLimit(300, time.Minute))   // 300 req/min per IP
type ipBucket struct {
	mu        sync.Mutex
	count     int
	windowEnd time.Time
}

type globalRateLimiter struct {
	maxRequests int
	window      time.Duration

	mu      sync.Mutex
	buckets map[string]*ipBucket
}

// GlobalRateLimit returns a gin middleware that limits each client IP to
// maxRequests within the given window. Exempt paths (e.g. "/health") can be
// skipped by the caller by not registering the middleware on those routes.
func GlobalRateLimit(maxRequests int, window time.Duration) gin.HandlerFunc {
	rl := &globalRateLimiter{
		maxRequests: maxRequests,
		window:      window,
		buckets:     make(map[string]*ipBucket),
	}

	// Background sweep: remove stale buckets every window to bound memory.
	go func() {
		ticker := time.NewTicker(window)
		defer ticker.Stop()
		for range ticker.C {
			rl.mu.Lock()
			now := time.Now()
			for ip, b := range rl.buckets {
				b.mu.Lock()
				if now.After(b.windowEnd) {
					delete(rl.buckets, ip)
				}
				b.mu.Unlock()
			}
			rl.mu.Unlock()
		}
	}()

	return func(c *gin.Context) {
		ip := c.ClientIP()

		rl.mu.Lock()
		b, ok := rl.buckets[ip]
		if !ok {
			b = &ipBucket{}
			rl.buckets[ip] = b
		}
		rl.mu.Unlock()

		b.mu.Lock()
		now := time.Now()
		if now.After(b.windowEnd) {
			// Start a fresh window.
			b.count = 0
			b.windowEnd = now.Add(rl.window)
		}
		b.count++
		over := b.count > rl.maxRequests
		retryAfter := int(b.windowEnd.Sub(now).Seconds()) + 1
		b.mu.Unlock()

		if over {
			c.Header("Retry-After", itoa(retryAfter))
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
				"error": "too many requests — please slow down",
			})
			return
		}
		c.Next()
	}
}

// itoa is a minimal int-to-string without importing strconv (avoids
// dependency on the fmt package for a hot path).
func itoa(n int) string {
	if n <= 0 {
		return "1"
	}
	buf := make([]byte, 0, 10)
	for n > 0 {
		buf = append([]byte{byte('0' + n%10)}, buf...)
		n /= 10
	}
	return string(buf)
}
