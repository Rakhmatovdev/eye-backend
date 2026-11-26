package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// SecurityHeaders sets defensive response headers on every request. The API
// serves JSON only, so the headers mainly stop a response from ever being
// interpreted as something else (sniffing, framing) or cached by shared
// infrastructure.
//
// HSTS is set unconditionally (even on HTTP): RFC 6797 §8.1 says UAs must
// ignore HSTS on non-HTTPS responses, so sending it over plain HTTP is
// harmless for local dev but means TLS deployments don't need a separate
// production-only code path.
func SecurityHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		h := c.Writer.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		// HSTS: 1 year, include subdomains. Browsers ignore this on plain
		// HTTP (RFC 6797 §8.1), so it only activates when served over TLS.
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		// CSP for a pure JSON API: no document content, block everything.
		// This stops any misconfigured client from rendering API responses
		// as HTML. The API never serves HTML intentionally.
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		// Permissions-Policy: opt out of browser features the API never needs.
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		// X-Content-Type-Options is already set, but add Cross-Origin headers
		// for defence-in-depth in browsers that support them.
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		c.Next()
	}
}

// BodySizeLimit caps the request body at max bytes, except on routes listed
// in overrides (matched against c.FullPath(), e.g.
// "/api/v1/entities/:id/attachments"), which get their own limit instead.
// Without some limit, any endpoint that binds JSON would buffer an
// arbitrarily large body into memory; without the override mechanism, a
// single small global limit sized for JSON bodies (see its call site in
// cmd/api/main.go) would also silently cap legitimate file uploads — since
// gin resolves the route (and so c.FullPath()) before running any
// middleware, even one registered engine-wide via r.Use(), this check is
// reliable regardless of where BodySizeLimit sits in the chain.
func BodySizeLimit(max int64, overrides map[string]int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		limit := max
		if o, ok := overrides[c.FullPath()]; ok {
			limit = o
		}
		if c.Request.Body != nil {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		}
		c.Next()
	}
}
