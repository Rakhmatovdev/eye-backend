package middleware

import (
	"context"
	stderrors "errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// signTestToken builds a signed JWT identical in shape to what auth.Service
// issues, without pulling in the auth package (would be an import cycle).
func signTestToken(t *testing.T, secret string, claims Claims) string {
	t.Helper()
	if claims.UserID != "" {
		if claims.Subject == "" {
			claims.Subject = claims.UserID
		}
		if claims.SessionID == "" {
			claims.SessionID = "session-1"
		}
	}
	if claims.Issuer == "" {
		claims.Issuer = "intelligence-platform"
	}
	if claims.ExpiresAt == nil {
		claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(15 * time.Minute))
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	s, err := tok.SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("failed to sign test token: %v", err)
	}
	return s
}

// TestRequireRole covers the actual RBAC gate used for every admin-only
// ("🔒") route registered in cmd/api/main.go (userAdminMW := mw.RequireRole
// ("admin")). It reads the role via GetUserRole, which pulls it from the
// gin context key set by the Auth middleware (ContextKeyRole) — so we seed
// that key directly instead of going through a real JWT/DB flow.
func TestRequireRole(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("non-admin gets 403", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/admin-only", nil)
		c.Set(ContextKeyRole, "analyst")

		RequireRole("admin")(c)

		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", w.Code)
		}
		if !c.IsAborted() {
			t.Fatal("context should be aborted for a non-admin role")
		}
	})

	t.Run("admin passes", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/admin-only", nil)
		c.Set(ContextKeyRole, "admin")

		RequireRole("admin")(c)

		if c.IsAborted() {
			t.Fatal("context should not be aborted for the admin role")
		}
		if w.Code != http.StatusOK {
			t.Fatalf("expected recorder to remain untouched (200 default), got %d", w.Code)
		}
	})

	t.Run("role match is case-insensitive", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/admin-only", nil)
		c.Set(ContextKeyRole, "Admin")

		RequireRole("admin")(c)

		if c.IsAborted() {
			t.Fatal("role matching should be case-insensitive")
		}
	})
}

func TestGetUserIDAndRole(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)

	if id := GetUserID(c); id != "" {
		t.Fatalf("expected empty user id when unset, got %q", id)
	}
	if role := GetUserRole(c); role != "" {
		t.Fatalf("expected empty role when unset, got %q", role)
	}

	c.Set(ContextKeyUserID, "u1")
	c.Set(ContextKeyRole, "analyst")

	if id := GetUserID(c); id != "u1" {
		t.Fatalf("expected u1, got %q", id)
	}
	if role := GetUserRole(c); role != "analyst" {
		t.Fatalf("expected analyst, got %q", role)
	}
}

func TestParseToken(t *testing.T) {
	const secret = "test-secret-at-least-32-characters-long"

	t.Run("valid token", func(t *testing.T) {
		claims := Claims{
			UserID: "u1",
			Email:  "u1@example.com",
			Role:   "analyst",
			RegisteredClaims: jwt.RegisteredClaims{
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(15 * time.Minute)),
			},
		}
		tokenStr := signTestToken(t, secret, claims)

		got, err := ParseToken(secret, tokenStr)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if got.UserID != "u1" || got.Role != "analyst" {
			t.Fatalf("unexpected claims: %+v", got)
		}
	})

	t.Run("wrong secret", func(t *testing.T) {
		tokenStr := signTestToken(t, secret, Claims{UserID: "u1"})
		if _, err := ParseToken("a-completely-different-secret-value", tokenStr); err == nil {
			t.Fatal("expected error for token signed with a different secret")
		}
	})

	t.Run("expired token", func(t *testing.T) {
		claims := Claims{
			UserID: "u1",
			RegisteredClaims: jwt.RegisteredClaims{
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(-1 * time.Hour)),
			},
		}
		tokenStr := signTestToken(t, secret, claims)
		if _, err := ParseToken(secret, tokenStr); err == nil {
			t.Fatal("expected error for expired token")
		}
	})

	t.Run("garbage token", func(t *testing.T) {
		if _, err := ParseToken(secret, "not-a-jwt"); err == nil {
			t.Fatal("expected error for malformed token")
		}
	})

	t.Run("rejects token without required expiry", func(t *testing.T) {
		tok := jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{
			UserID: "u1", SessionID: "s1",
			RegisteredClaims: jwt.RegisteredClaims{Subject: "u1", Issuer: "intelligence-platform"},
		})
		raw, err := tok.SignedString([]byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseToken(secret, raw); err == nil {
			t.Fatal("expected token without expiry to be rejected")
		}
	})

	t.Run("rejects wrong issuer and incomplete identity", func(t *testing.T) {
		for _, claims := range []Claims{
			{UserID: "u1", SessionID: "s1", RegisteredClaims: jwt.RegisteredClaims{Subject: "u1", Issuer: "other"}},
			{UserID: "u1", RegisteredClaims: jwt.RegisteredClaims{Subject: "u1", Issuer: "intelligence-platform"}},
			{UserID: "u1", SessionID: "s1", RegisteredClaims: jwt.RegisteredClaims{Subject: "someone-else", Issuer: "intelligence-platform"}},
		} {
			claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Minute))
			tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
			raw, err := tok.SignedString([]byte(secret))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseToken(secret, raw); err == nil {
				t.Fatalf("expected incomplete claims to be rejected: %+v", claims)
			}
		}
	})
}

type accessSessionValidatorFunc func(context.Context, *Claims) error

func (fn accessSessionValidatorFunc) ValidateAccessSession(ctx context.Context, claims *Claims) error {
	return fn(ctx, claims)
}

func TestActiveSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	validClaims := &Claims{UserID: "u1", SessionID: "s1"}

	t.Run("active session passes", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		c.Set(ContextKeyClaims, validClaims)
		ActiveSession(accessSessionValidatorFunc(func(_ context.Context, got *Claims) error {
			if got != validClaims {
				t.Fatal("middleware did not forward parsed claims")
			}
			return nil
		}))(c)
		if c.IsAborted() {
			t.Fatalf("active session was rejected with %d", w.Code)
		}
	})

	t.Run("revoked session gets 401", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		c.Set(ContextKeyClaims, validClaims)
		ActiveSession(accessSessionValidatorFunc(func(context.Context, *Claims) error {
			return ErrInactiveAccessSession
		}))(c)
		if !c.IsAborted() || w.Code != http.StatusUnauthorized {
			t.Fatalf("expected revoked session to get 401, got %d", w.Code)
		}
	})

	t.Run("database error fails closed as 500", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		c.Set(ContextKeyClaims, validClaims)
		ActiveSession(accessSessionValidatorFunc(func(context.Context, *Claims) error {
			return stderrors.New("database unavailable")
		}))(c)
		if !c.IsAborted() || w.Code != http.StatusInternalServerError {
			t.Fatalf("expected validator failure to fail closed with 500, got %d", w.Code)
		}
	})
}

// TestWSAuth covers the /ws query-param auth gate (§ contract: WS
// /ws?token=<access_token>, invalid/missing token -> 401 before upgrade).
// TestAuth covers the header-based middleware's replacement: reading the
// access token from the access_token HttpOnly cookie instead of an
// Authorization header (see setAuthCookies in internal/auth/handler.go for
// where it's issued).
func TestAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const secret = "test-secret-at-least-32-characters-long"

	t.Run("missing cookie rejected with 401", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)

		Auth(secret)(c)

		if !c.IsAborted() {
			t.Fatal("expected context to be aborted when the access_token cookie is missing")
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", w.Code)
		}
	})

	t.Run("invalid cookie rejected with 401", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		c.Request.AddCookie(&http.Cookie{Name: AccessTokenCookieName, Value: "garbage"})

		Auth(secret)(c)

		if !c.IsAborted() {
			t.Fatal("expected context to be aborted for an invalid cookie")
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", w.Code)
		}
	})

	t.Run("valid cookie passes and sets context", func(t *testing.T) {
		tokenStr := signTestToken(t, secret, Claims{
			UserID: "u1",
			Role:   "analyst",
			RegisteredClaims: jwt.RegisteredClaims{
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(15 * time.Minute)),
			},
		})

		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		c.Request.AddCookie(&http.Cookie{Name: AccessTokenCookieName, Value: tokenStr})

		Auth(secret)(c)

		if c.IsAborted() {
			t.Fatal("expected context not to be aborted for a valid cookie")
		}
		if GetUserID(c) != "u1" {
			t.Fatalf("expected user id to be set on context, got %q", GetUserID(c))
		}
	})
}

func TestWSAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const secret = "test-secret-at-least-32-characters-long"

	t.Run("missing cookie rejected with 401", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/ws", nil)

		WSAuth(secret)(c)

		if !c.IsAborted() {
			t.Fatal("expected context to be aborted when the access_token cookie is missing")
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", w.Code)
		}
	})

	t.Run("invalid cookie rejected with 401", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/ws", nil)
		c.Request.AddCookie(&http.Cookie{Name: AccessTokenCookieName, Value: "garbage"})

		WSAuth(secret)(c)

		if !c.IsAborted() {
			t.Fatal("expected context to be aborted for an invalid cookie")
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", w.Code)
		}
	})

	t.Run("valid cookie passes and sets context", func(t *testing.T) {
		tokenStr := signTestToken(t, secret, Claims{
			UserID: "u1",
			Role:   "analyst",
			RegisteredClaims: jwt.RegisteredClaims{
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(15 * time.Minute)),
			},
		})

		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/ws", nil)
		c.Request.AddCookie(&http.Cookie{Name: AccessTokenCookieName, Value: tokenStr})

		WSAuth(secret)(c)

		if c.IsAborted() {
			t.Fatal("expected context not to be aborted for a valid cookie")
		}
		if GetUserID(c) != "u1" {
			t.Fatalf("expected user id to be set on context, got %q", GetUserID(c))
		}
	})
}
