package middleware

import (
	"net"
	"net/url"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

// CORS returns a configured CORS middleware.
//
// An origin is allowed if it is in the explicitly configured list, or — only
// when allowPrivateNetworks is set (i.e. outside production) — if it is a
// loopback or private-LAN address on any port; this lets the app be opened
// via localhost or the machine's LAN IP (e.g. from a phone) without
// hardcoding an address that changes with DHCP. In production only the
// explicit allowlist counts.
func CORS(allowedOrigins []string, allowPrivateNetworks bool) gin.HandlerFunc {
	cfg := cors.Config{
		AllowOriginFunc: func(origin string) bool {
			return IsAllowedOrigin(origin, allowedOrigins, allowPrivateNetworks)
		},
		AllowMethods:     []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "X-Request-ID", "X-Forwarded-For", "Idempotency-Key"},
		ExposeHeaders:    []string{"Content-Length", "X-Request-ID"},
		AllowCredentials: true,
		MaxAge:           12 * time.Hour,
	}
	return cors.New(cfg)
}

// IsAllowedOrigin reports whether origin is allowed to make credentialed
// cross-origin requests: either it's in the explicit allowlist, or —
// only when allowPrivateNetworks is set (i.e. outside production) — it's a
// loopback/private-LAN address on any port. Shared by the CORS middleware
// above, the CSRF Origin check (csrf.go), and the WebSocket upgrader's
// CheckOrigin (internal/realtime/hub.go) so the three can't drift apart.
func IsAllowedOrigin(origin string, allowedOrigins []string, allowPrivateNetworks bool) bool {
	for _, o := range allowedOrigins {
		if o == origin {
			return true
		}
	}
	return allowPrivateNetworks && isLocalOrPrivateOrigin(origin)
}

// isLocalOrPrivateOrigin reports whether origin points at localhost or a
// private (RFC 1918 / loopback) IP address — safe to allow during development.
func isLocalOrPrivateOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}
