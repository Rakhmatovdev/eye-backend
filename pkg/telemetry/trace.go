package telemetry

import (
	"context"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/event"
	"sync"
	"time"
)

type Span struct {
	Component  string  `json:"component" bson:"component"`
	Operation  string  `json:"operation" bson:"operation"`
	DurationMS float64 `json:"duration_ms" bson:"duration_ms"`
	Failed     bool    `json:"failed" bson:"failed"`
}
type Trace struct {
	ID         string    `json:"id" bson:"_id"`
	ParentID   string    `json:"parent_id,omitempty" bson:"parent_id,omitempty"`
	Method     string    `json:"method" bson:"method"`
	Route      string    `json:"route" bson:"route"`
	Status     int       `json:"status" bson:"status"`
	DurationMS float64   `json:"duration_ms" bson:"duration_ms"`
	At         time.Time `json:"at" bson:"at"`
	Spans      []Span    `json:"spans" bson:"spans"`
	Truncated  bool      `json:"truncated" bson:"truncated"`
}
type recorder struct {
	mu    sync.Mutex
	trace Trace
}
type contextKey struct{}

var queue = make(chan Trace, 512)
var dropped struct {
	sync.Mutex
	count uint64
}

func Queue() <-chan Trace { return queue }
func Dropped() uint64     { dropped.Lock(); defer dropped.Unlock(); return dropped.count }
func ID(ctx context.Context) string {
	if r, ok := ctx.Value(contextKey{}).(*recorder); ok {
		return r.trace.ID
	}
	return ""
}
func ValidID(s string) bool {
	if len(s) < 1 || len(s) > 100 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
func Begin(ctx context.Context, parent, method, route string) (context.Context, func(int)) {
	if !ValidID(parent) {
		parent = ""
	}
	start := time.Now()
	r := &recorder{trace: Trace{ID: uuid.NewString(), ParentID: parent, Method: method, Route: route, At: start.UTC(), Spans: []Span{}}}
	return context.WithValue(ctx, contextKey{}, r), func(status int) {
		r.mu.Lock()
		r.trace.Status = status
		r.trace.DurationMS = float64(time.Since(start).Microseconds()) / 1000
		t := r.trace
		t.Spans = append([]Span{}, r.trace.Spans...)
		r.mu.Unlock()
		select {
		case queue <- t:
		default:
			dropped.Lock()
			dropped.count++
			dropped.Unlock()
		}
	}
}
func Record(ctx context.Context, component, operation string, duration time.Duration, failed bool) {
	r, ok := ctx.Value(contextKey{}).(*recorder)
	if !ok {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.trace.Spans) >= 64 {
		r.trace.Truncated = true
		return
	}
	r.trace.Spans = append(r.trace.Spans, Span{component, operation, float64(duration.Microseconds()) / 1000, failed})
}
func Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx, finish := Begin(c.Request.Context(), c.GetHeader("X-Request-ID"), c.Request.Method, "http")
		c.Request = c.Request.WithContext(ctx)
		c.Header("X-Request-ID", ID(ctx))
		c.Next()
		if r, ok := ctx.Value(contextKey{}).(*recorder); ok {
			r.mu.Lock()
			r.trace.Route = c.FullPath()
			if r.trace.Route == "" {
				r.trace.Route = "unmatched"
			}
			r.mu.Unlock()
		}
		finish(c.Writer.Status())
	}
}
func MongoMonitor() *event.CommandMonitor {
	return &event.CommandMonitor{Succeeded: func(ctx context.Context, e *event.CommandSucceededEvent) {
		Record(ctx, "mongo", e.CommandName, e.Duration, false)
	}, Failed: func(ctx context.Context, e *event.CommandFailedEvent) {
		Record(ctx, "mongo", e.CommandName, e.Duration, true)
	}}
}
