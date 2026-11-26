package monitoring

import (
	"github.com/gin-gonic/gin"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestRequestMetricsStatusAndConcurrency(t *testing.T) {
	gin.SetMode(gin.TestMode)
	m := NewRequestMetrics()
	r := gin.New()
	r.Use(m.Middleware(), gin.Recovery())
	r.GET("/ok", func(c *gin.Context) { c.Status(200) })
	r.GET("/denied", func(c *gin.Context) { c.AbortWithStatus(403) })
	r.GET("/panic", func(c *gin.Context) { panic("test") })
	for _, path := range []string{"/ok", "/denied", "/panic"} {
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/ok", nil))
		}()
	}
	wg.Wait()
	s := m.Snapshot()
	if s.Requests != 103 || s.ServerErrors != 1 || s.ClientErrors != 1 || s.InFlight != 0 {
		t.Fatalf("metrics: %+v", s)
	}
	if s.P50MS > s.P95MS || s.P95MS > s.P99MS {
		t.Fatalf("percentiles: %+v", s)
	}
}
func TestRequestMetricsBoundedRecentPercentiles(t *testing.T) {
	m := NewRequestMetrics()
	for i := 0; i < 2048; i++ {
		m.mu.Lock()
		m.inFlight++
		m.mu.Unlock()
		m.record(200, time.Duration(i)*time.Millisecond)
	}
	s := m.Snapshot()
	if s.SampleCount != 1024 || s.Requests != 2048 || s.P50MS != 1535 || s.P99MS != 2037 {
		t.Fatalf("recent window: %+v", s)
	}
}
