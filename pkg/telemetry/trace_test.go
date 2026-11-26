package telemetry

import (
	"context"
	"github.com/gin-gonic/gin"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTraceCorrelatesSpansWithoutStoringPathsOrQueryValues(t *testing.T) {
	for {
		select {
		case <-Queue():
			continue
		default:
			goto drained
		}
	}
drained:
	r := gin.New()
	r.Use(Middleware())
	r.GET("/entities/:id", func(c *gin.Context) {
		Record(c.Request.Context(), "mongo", "find", 2*time.Millisecond, false)
		c.Status(200)
	})
	req := httptest.NewRequest("GET", "/entities/private-id?secret=do-not-store", nil)
	req.Header.Set("X-Request-ID", "parent-123")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	trace := <-Queue()
	if trace.ID != w.Header().Get("X-Request-ID") || trace.ParentID != "parent-123" || trace.Route != "/entities/:id" || len(trace.Spans) != 1 || strings.Contains(trace.Route, "private") {
		t.Fatal(trace)
	}
	ctx, finish := Begin(context.Background(), "invalid\nheader", "WORKER", "test")
	for i := 0; i < 70; i++ {
		Record(ctx, "mongo", "find", time.Millisecond, false)
	}
	finish(200)
	trace = <-Queue()
	if trace.ParentID != "" || len(trace.Spans) != 64 || !trace.Truncated {
		t.Fatal(trace)
	}
}
