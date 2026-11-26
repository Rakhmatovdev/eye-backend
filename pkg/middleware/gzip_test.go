package middleware_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	mw "intelligence-platform/pkg/middleware"

	"github.com/gin-gonic/gin"
)

func TestGzipMiddleware_Compressed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(mw.Gzip())
	r.GET("/large-data", func(c *gin.Context) {
		c.String(http.StatusOK, "This is a large string repeated multiple times to ensure compression works efficiently. This is a large string repeated multiple times to ensure compression works efficiently.")
	})

	rec := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/large-data", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding: gzip, got %s", rec.Header().Get("Content-Encoding"))
	}

	// Decompress and verify
	gz, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("failed to create gzip reader: %v", err)
	}
	defer gz.Close()

	decompressed, err := io.ReadAll(gz)
	if err != nil {
		t.Fatalf("failed to read decompressed data: %v", err)
	}
	if !bytes.Contains(decompressed, []byte("large string repeated")) {
		t.Fatalf("decompressed data does not match original content")
	}
}

func TestGzipMiddleware_NoGzipHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(mw.Gzip())
	r.GET("/plain", func(c *gin.Context) {
		c.String(http.StatusOK, "Hello plain world")
	})

	rec := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/plain", nil)
	// No Accept-Encoding header
	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") == "gzip" {
		t.Fatalf("did not expect Content-Encoding: gzip")
	}
	if rec.Body.String() != "Hello plain world" {
		t.Fatalf("expected uncompressed text, got: %s", rec.Body.String())
	}
}
