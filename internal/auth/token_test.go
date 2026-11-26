package auth

import (
	"testing"

	"intelligence-platform/pkg/middleware"

	"github.com/golang-jwt/jwt/v5"
)

func TestGenerateTokenPair(t *testing.T) {
	s := &Service{jwtSecret: "access-key", jwtRefreshSecret: "refresh-key"}
	u := &User{ID: "u1", Email: "a@b.c", Role: "admin", ClearanceLevel: 5}

	tp, err := s.generateTokenPair(u, "sess-1")
	if err != nil {
		t.Fatalf("generate failed: %v", err)
	}
	if tp.AccessToken == "" || tp.RefreshToken == "" {
		t.Fatal("tokens must be non-empty")
	}
	if tp.SessionID != "sess-1" {
		t.Fatalf("expected TokenPair.SessionID to echo the given session id, got %q", tp.SessionID)
	}
	second, err := s.generateTokenPair(u, "sess-1")
	if err != nil {
		t.Fatal(err)
	}
	if second.RefreshToken == tp.RefreshToken {
		t.Fatal("refresh rotation must be unique even within the same second")
	}

	claims := &middleware.Claims{}
	tok, err := jwt.ParseWithClaims(tp.AccessToken, claims, func(*jwt.Token) (interface{}, error) {
		return []byte("access-key"), nil
	})
	if err != nil || !tok.Valid {
		t.Fatalf("access token should be valid: %v", err)
	}
	if claims.UserID != "u1" || claims.Role != "admin" || claims.ClearanceLevel != 5 {
		t.Fatalf("claims mismatch: %+v", claims)
	}
	if claims.SessionID != "sess-1" {
		t.Fatalf("expected access token claims to carry the session id, got %q", claims.SessionID)
	}

	// Refresh token must carry the same session id too — Refresh() looks
	// this up to find the matching sessions-collection row.
	refreshClaims := &middleware.Claims{}
	if _, err := jwt.ParseWithClaims(tp.RefreshToken, refreshClaims, func(*jwt.Token) (interface{}, error) {
		return []byte("refresh-key"), nil
	}); err != nil {
		t.Fatalf("refresh token should be valid: %v", err)
	}
	if refreshClaims.SessionID != "sess-1" {
		t.Fatalf("expected refresh token claims to carry the session id, got %q", refreshClaims.SessionID)
	}

	// Access token must not validate against the refresh key.
	bad, err := jwt.ParseWithClaims(tp.AccessToken, &middleware.Claims{}, func(*jwt.Token) (interface{}, error) {
		return []byte("refresh-key"), nil
	})
	if err == nil && bad.Valid {
		t.Fatal("access token must not validate with the refresh secret")
	}
}
