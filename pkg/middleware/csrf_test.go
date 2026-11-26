package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestCSRFProtect(t *testing.T) {
	gin.SetMode(gin.TestMode)
	allowed := []string{"https://app.example.com"}

	run := func(method, origin, contentType string, body string) (*httptest.ResponseRecorder, *gin.Context) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		var reqBody *strings.Reader
		if body != "" {
			reqBody = strings.NewReader(body)
			c.Request = httptest.NewRequest(method, "/api/v1/entities", reqBody)
			c.Request.ContentLength = int64(len(body))
		} else {
			c.Request = httptest.NewRequest(method, "/api/v1/entities", nil)
		}
		if origin != "" {
			c.Request.Header.Set("Origin", origin)
		}
		if contentType != "" {
			c.Request.Header.Set("Content-Type", contentType)
		}
		CSRFProtect(allowed, false)(c)
		return w, c
	}

	t.Run("GET requests are never blocked, even with no Origin", func(t *testing.T) {
		_, c := run(http.MethodGet, "", "", "")
		if c.IsAborted() {
			t.Fatal("expected GET to pass through untouched")
		}
	})

	t.Run("mutating request with matching Origin and JSON content-type passes", func(t *testing.T) {
		_, c := run(http.MethodPost, "https://app.example.com", "application/json", `{"a":1}`)
		if c.IsAborted() {
			t.Fatal("expected a same-allowlist JSON POST to pass")
		}
	})

	t.Run("mutating request with no Origin is rejected (fail closed)", func(t *testing.T) {
		w, c := run(http.MethodPost, "", "application/json", `{"a":1}`)
		if !c.IsAborted() {
			t.Fatal("expected a POST with no Origin header to be rejected")
		}
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", w.Code)
		}
	})

	t.Run("mutating request from a disallowed Origin is rejected", func(t *testing.T) {
		w, c := run(http.MethodPost, "https://evil.example.com", "application/json", `{"a":1}`)
		if !c.IsAborted() {
			t.Fatal("expected a POST from an unlisted Origin to be rejected")
		}
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", w.Code)
		}
	})

	t.Run("mutating request with a non-JSON content-type is rejected (blocks form-based CSRF)", func(t *testing.T) {
		w, c := run(http.MethodPost, "https://app.example.com", "text/plain", `{"a":1}`)
		if !c.IsAborted() {
			t.Fatal("expected a non-JSON-content-type POST to be rejected")
		}
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", w.Code)
		}
	})

	t.Run("mutating request with multipart/form-data content-type passes (file upload)", func(t *testing.T) {
		_, c := run(http.MethodPost, "https://app.example.com", "multipart/form-data; boundary=X", "--X--")
		if c.IsAborted() {
			t.Fatal("expected multipart/form-data from an allowlisted Origin to pass")
		}
	})

	t.Run("multipart/form-data from a disallowed Origin is still rejected", func(t *testing.T) {
		w, c := run(http.MethodPost, "https://evil.example.com", "multipart/form-data; boundary=X", "--X--")
		if !c.IsAborted() {
			t.Fatal("expected multipart/form-data from an unlisted Origin to be rejected")
		}
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", w.Code)
		}
	})

	t.Run("mutating request with form-urlencoded content-type is rejected (classic HTML-form CSRF)", func(t *testing.T) {
		w, c := run(http.MethodPost, "https://app.example.com", "application/x-www-form-urlencoded", "a=1")
		if !c.IsAborted() {
			t.Fatal("expected a form-urlencoded POST to be rejected")
		}
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", w.Code)
		}
	})

	t.Run("content-type with a charset suffix is still accepted", func(t *testing.T) {
		_, c := run(http.MethodPost, "https://app.example.com", "application/json; charset=utf-8", `{"a":1}`)
		if c.IsAborted() {
			t.Fatal("expected application/json;charset=utf-8 to be accepted")
		}
	})

	t.Run("bodyless mutating request (e.g. refresh) skips the content-type check", func(t *testing.T) {
		_, c := run(http.MethodPost, "https://app.example.com", "", "")
		if c.IsAborted() {
			t.Fatal("expected a bodyless POST with a valid Origin to pass despite no Content-Type")
		}
	})

	t.Run("private-network origin allowed only when enabled", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/entities", nil)
		c.Request.Header.Set("Origin", "http://localhost:3000")

		CSRFProtect(allowed, true)(c)
		if c.IsAborted() {
			t.Fatal("expected localhost origin to pass when private networks are allowed")
		}

		w2 := httptest.NewRecorder()
		c2, _ := gin.CreateTestContext(w2)
		c2.Request = httptest.NewRequest(http.MethodPost, "/api/v1/entities", nil)
		c2.Request.Header.Set("Origin", "http://localhost:3000")

		CSRFProtect(allowed, false)(c2)
		if !c2.IsAborted() {
			t.Fatal("expected localhost origin to be rejected when private networks are disallowed")
		}
	})
}
