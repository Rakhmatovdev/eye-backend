package middleware

import (
	"context"
	stderrors "errors"
	"fmt"
	"net/http"
	"strings"

	"intelligence-platform/pkg/errors"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// Cookie names for the access/refresh tokens (see SetAuthCookies/ClearAuthCookies
// in internal/auth/handler.go for where these are issued/cleared). AccessTokenCookiePath
// is "/" so the cookie reaches GET /ws (outside /api/v1); RefreshTokenCookiePath is
// scoped to just the auth routes since nothing else needs it.
const (
	AccessTokenCookieName  = "access_token"
	RefreshTokenCookieName = "refresh_token"
	AccessTokenCookiePath  = "/"
	RefreshTokenCookiePath = "/api/v1/auth"
)

type Claims struct {
	UserID         string `json:"user_id"`
	Email          string `json:"email"`
	Role           string `json:"role"`
	ClearanceLevel int    `json:"clearance_level"`
	// SessionID ties this token pair to one row in internal/auth's sessions
	// collection (one per logged-in device) — present on both the access and
	// refresh token of a pair, generated once at login and carried unchanged
	// across refreshes. Access tokens carry it too (even though Auth/WSAuth
	// never do a DB lookup with it) purely so GET /auth/sessions can flag
	// "this is the session you're currently looking at from" without an
	// extra round trip.
	SessionID string `json:"session_id,omitempty"`
	jwt.RegisteredClaims
}

// ErrInactiveAccessSession distinguishes a revoked, expired, or otherwise
// invalid live session from an infrastructure failure while checking it.
// Callers fail closed in both cases, but only the former is a normal 401.
var ErrInactiveAccessSession = stderrors.New("access session is no longer active")

// AccessSessionValidator verifies the server-side state associated with an
// otherwise valid access token. JWT signature validation alone cannot make a
// logout, password change, suspension, or role change effective immediately.
type AccessSessionValidator interface {
	ValidateAccessSession(context.Context, *Claims) error
}

const (
	ContextKeyUserID         = "user_id"
	ContextKeyEmail          = "email"
	ContextKeyRole           = "role"
	ContextKeyClearanceLevel = "clearance_level"
	ContextKeySessionID      = "session_id"
	ContextKeyClaims         = "claims"
)

// ParseToken validates a JWT access token string and returns its claims. It
// is the single source of truth for JWT verification, shared by the
// Authorization-header Auth middleware and the query-param WSAuth middleware
// so token parsing logic never has to be duplicated.
func ParseToken(jwtSecret, tokenStr string) (*Claims, error) {
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (interface{}, error) {
		return []byte(jwtSecret), nil
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer("intelligence-platform"),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !token.Valid || claims.UserID == "" || claims.Subject != claims.UserID || claims.SessionID == "" {
		return nil, fmt.Errorf("invalid or expired token")
	}
	return claims, nil
}

func setClaimsOnContext(c *gin.Context, claims *Claims) {
	c.Set(ContextKeyUserID, claims.UserID)
	c.Set(ContextKeyEmail, claims.Email)
	c.Set(ContextKeyRole, claims.Role)
	c.Set(ContextKeyClearanceLevel, claims.ClearanceLevel)
	c.Set(ContextKeySessionID, claims.SessionID)
	c.Set(ContextKeyClaims, claims)
}

// Auth returns a middleware that validates the JWT access token carried in
// the HttpOnly access_token cookie (see SetAuthCookies in internal/auth).
func Auth(jwtSecret string) gin.HandlerFunc {
	return func(c *gin.Context) {
		tokenStr, err := c.Cookie(AccessTokenCookieName)
		if err != nil || tokenStr == "" {
			errors.Abort(c, errors.ErrUnauthorized)
			return
		}

		claims, err := ParseToken(jwtSecret, tokenStr)
		if err != nil {
			errors.Abort(c, errors.WithDetail(errors.ErrUnauthorized, "invalid or expired token"))
			return
		}

		setClaimsOnContext(c, claims)

		c.Next()
	}
}

// ActiveSession makes server-side revocation immediate. It must run after
// Auth/WSAuth, which place the parsed claims in the Gin context.
func ActiveSession(validator AccessSessionValidator) gin.HandlerFunc {
	return func(c *gin.Context) {
		claimsValue, ok := c.Get(ContextKeyClaims)
		claims, claimsOK := claimsValue.(*Claims)
		if !ok || !claimsOK || claims == nil {
			errors.Abort(c, errors.WithDetail(errors.ErrUnauthorized, "missing access token claims"))
			return
		}

		if err := validator.ValidateAccessSession(c.Request.Context(), claims); err != nil {
			if stderrors.Is(err, ErrInactiveAccessSession) {
				errors.Abort(c, errors.WithDetail(errors.ErrUnauthorized, "session expired, revoked, or account access changed"))
				return
			}
			errors.Internal(c, err)
			c.Abort()
			return
		}

		c.Next()
	}
}

// WSAuth validates the JWT access token carried in the HttpOnly access_token
// cookie on the WebSocket upgrade request. Browsers attach cookies to the
// upgrade handshake the same as any other same-site/cross-site request
// (subject to SameSite), so this reuses the same cookie as Auth rather than
// the old `?token=` query parameter — which is no longer an option anyway
// once the token is HttpOnly (client-side JS can't read it to build the URL).
// Missing/invalid tokens are rejected with 401 before the connection is
// upgraded. Pairs with internal/realtime/hub.go's CheckOrigin, which must
// validate the Origin header for this to be safe — an implicitly-attached
// cookie with no origin check would let any site open an authenticated WS.
func WSAuth(jwtSecret string) gin.HandlerFunc {
	return func(c *gin.Context) {
		tokenStr, err := c.Cookie(AccessTokenCookieName)
		if err != nil || tokenStr == "" {
			errors.Abort(c, errors.WithDetail(errors.ErrUnauthorized, "missing access token cookie"))
			return
		}

		claims, err := ParseToken(jwtSecret, tokenStr)
		if err != nil {
			errors.Abort(c, errors.WithDetail(errors.ErrUnauthorized, "invalid or expired token"))
			return
		}

		setClaimsOnContext(c, claims)

		c.Next()
	}
}

// GetUserID extracts the user ID from the gin context (set by Auth middleware).
func GetUserID(c *gin.Context) string {
	v, _ := c.Get(ContextKeyUserID)
	id, _ := v.(string)
	return id
}

// GetUserRole extracts the role from the gin context.
func GetUserRole(c *gin.Context) string {
	v, _ := c.Get(ContextKeyRole)
	role, _ := v.(string)
	return role
}

func GetClearanceLevel(c *gin.Context) int {
	v, _ := c.Get(ContextKeyClearanceLevel)
	level, _ := v.(int)
	return level
}

// GetSessionID extracts the session ID from the gin context (set by Auth
// middleware) — identifies which row in internal/auth's sessions collection
// the caller's own access token belongs to.
func GetSessionID(c *gin.Context) string {
	v, _ := c.Get(ContextKeySessionID)
	id, _ := v.(string)
	return id
}

// RequireRole aborts if the authenticated user does not have one of the given roles.
func RequireRole(roles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		role := GetUserRole(c)
		for _, r := range roles {
			if strings.EqualFold(role, r) {
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"success": false,
			"error":   gin.H{"message": "insufficient role"},
		})
	}
}
