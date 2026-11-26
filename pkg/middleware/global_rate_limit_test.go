package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	mw "intelligence-platform/pkg/middleware"

	"github.com/gin-gonic/gin"
)

func TestGlobalRateLimit_AllowsUnderLimit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(mw.GlobalRateLimit(5, time.Minute))
	r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

	for i := 0; i < 5; i++ {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/test", nil)
		req.RemoteAddr = "1.2.3.4:1234"
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: want 200, got %d", i+1, rec.Code)
		}
	}
}

func TestGlobalRateLimit_BlocksOverLimit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(mw.GlobalRateLimit(3, time.Minute))
	r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/test", nil)
		req.RemoteAddr = "5.6.7.8:9999"
		r.ServeHTTP(rec, req)
	}
	// 4th request must be rejected.
	rec := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/test", nil)
	req.RemoteAddr = "5.6.7.8:9999"
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("want 429, got %d", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("want Retry-After header, got none")
	}
}

func TestGlobalRateLimit_SeparateBucketsPerIP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(mw.GlobalRateLimit(2, time.Minute))
	r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

	for _, ip := range []string{"10.0.0.1:1", "10.0.0.2:1"} {
		for i := 0; i < 2; i++ {
			rec := httptest.NewRecorder()
			req, _ := http.NewRequest(http.MethodGet, "/test", nil)
			req.RemoteAddr = ip
			r.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("ip %s request %d: want 200, got %d", ip, i+1, rec.Code)
			}
		}
	}
}

func TestGlobalRateLimit_ResetsAfterWindow(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	// Very short window for the test.
	r.Use(mw.GlobalRateLimit(1, 50*time.Millisecond))
	r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

	send := func(wantCode int) {
		rec := httptest.NewRecorder()
		req, _ := http.NewRequest(http.MethodGet, "/test", nil)
		req.RemoteAddr = "9.9.9.9:1"
		r.ServeHTTP(rec, req)
		if rec.Code != wantCode {
			t.Fatalf("want %d, got %d", wantCode, rec.Code)
		}
	}

	send(http.StatusOK)
	send(http.StatusTooManyRequests)
	time.Sleep(60 * time.Millisecond) // let the window expire
	send(http.StatusOK)              // fresh window → allowed again
}
