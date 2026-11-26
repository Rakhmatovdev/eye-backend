package middleware

import (
	"mime"
	"net/http"

	"intelligence-platform/pkg/errors"

	"github.com/gin-gonic/gin"
)

// CSRFProtect defends the now-cookie-based session against cross-site
// request forgery: bearer-in-header auth was immune to CSRF by construction
// (a cross-site page can't read another origin's Authorization header to
// forge one), but a cookie auto-attaches regardless of which site triggered
// the request, so mutating endpoints need an explicit check once auth moves
// to cookies.
//
// Two checks, both required, applied to every mutating (non-GET/HEAD/OPTIONS)
// request:
//
//   - Origin header must be present and in the allowlist — fails CLOSED if
//     Origin is missing entirely, since nothing in this stack has a
//     legitimate reason to omit it on a state-changing browser request.
//   - Content-Type must be application/json or multipart/form-data — every
//     other content type a plain HTML <form> can submit without a CORS
//     preflight (application/x-www-form-urlencoded, text/plain) is rejected.
//     multipart/form-data *is* one of those no-preflight form enctypes too
//     (used by the entity bulk-import file upload, POST
//     /entities/import/preview), so allowing it relies entirely on the Origin
//     check above rather than on Content-Type ever gating it: a cross-site
//     <form enctype="multipart/form-data"> submission still carries the
//     attacker's real Origin header (browsers set Origin on cross-origin
//     POSTs regardless of enctype), which the allowlist above already fails
//     closed on. So multipart doesn't reopen anything the Origin check wasn't
//     already covering — it's admitted here purely to unblock the file-upload
//     endpoint, not because it's inherently as safe as JSON.
//
// Together these cover both ambient-cookie replay against authenticated
// endpoints and login-CSRF (forced authentication) against the public
// login/forgot-password/reset-password endpoints, which is why this is wired
// on both route groups in cmd/api/main.go rather than only the authenticated
// one.
func CSRFProtect(allowedOrigins []string, allowPrivateNetworks bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			c.Next()
			return
		}

		origin := c.GetHeader("Origin")
		if origin == "" || !IsAllowedOrigin(origin, allowedOrigins, allowPrivateNetworks) {
			errors.Abort(c, errors.WithDetail(errors.ErrForbidden, "missing or disallowed Origin header"))
			return
		}

		// A bodyless request (e.g. POST /auth/refresh, which reads the
		// refresh token from a cookie rather than a JSON body) has nothing
		// to check the content type of — the Origin check above is what's
		// protecting it. Content-Type only matters when there's a body an
		// attacker might be trying to smuggle as a "simple" cross-site form
		// submission.
		if c.Request.ContentLength > 0 {
			mediaType, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
			if err != nil || (mediaType != "application/json" && mediaType != "multipart/form-data") {
				errors.Abort(c, errors.WithDetail(errors.ErrForbidden, "Content-Type must be application/json or multipart/form-data"))
				return
			}
		}

		c.Next()
	}
}
