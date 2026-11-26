package monitoring

import (
	"context"
	"math"
	"sort"
	"sync"
	"time"

	apperrors "intelligence-platform/pkg/errors"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/readpref"
)

// One bounded buffer per API process. No URLs, query values or user IDs are
// stored; route templates keep cardinality independent of entity count.
type RequestMetrics struct {
	mu           sync.Mutex
	started      time.Time
	total        uint64
	serverErrors uint64
	clientErrors uint64
	inFlight     int
	samples      []float64
	next         int
}

func NewRequestMetrics() *RequestMetrics {
	return &RequestMetrics{started: time.Now(), samples: make([]float64, 0, 1024)}
}
func (m *RequestMetrics) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.URL.Path == "/ws" {
			c.Next()
			return
		}
		started := time.Now()
		m.mu.Lock()
		m.inFlight++
		m.mu.Unlock()
		defer func() { m.record(c.Writer.Status(), time.Since(started)) }()
		c.Next()
	}
}
func (m *RequestMetrics) record(status int, duration time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inFlight--
	m.total++
	if status >= 500 {
		m.serverErrors++
	} else if status >= 400 {
		m.clientErrors++
	}
	ms := float64(duration) / float64(time.Millisecond)
	if len(m.samples) < 1024 {
		m.samples = append(m.samples, ms)
	} else {
		m.samples[m.next] = ms
		m.next = (m.next + 1) % 1024
	}
}

type APIMetrics struct {
	Requests          uint64    `json:"requests"`
	ServerErrors      uint64    `json:"server_errors"`
	ClientErrors      uint64    `json:"client_errors"`
	ErrorRate         float64   `json:"error_rate"`
	RequestsPerSecond float64   `json:"requests_per_second"`
	InFlight          int       `json:"in_flight"`
	P50MS             float64   `json:"p50_ms"`
	P95MS             float64   `json:"p95_ms"`
	P99MS             float64   `json:"p99_ms"`
	SampleCount       int       `json:"sample_count"`
	Since             time.Time `json:"since"`
}

func (m *RequestMetrics) Snapshot() APIMetrics {
	m.mu.Lock()
	out := APIMetrics{Requests: m.total, ServerErrors: m.serverErrors, ClientErrors: m.clientErrors, InFlight: m.inFlight, SampleCount: len(m.samples), Since: m.started}
	values := append([]float64(nil), m.samples...)
	m.mu.Unlock()
	if out.Requests > 0 {
		out.ErrorRate = round2(100 * float64(out.ServerErrors) / float64(out.Requests))
	}
	out.RequestsPerSecond = round2(float64(out.Requests) / math.Max(time.Since(out.Since).Seconds(), 1))
	sort.Float64s(values)
	percentile := func(p float64) float64 {
		if len(values) == 0 {
			return 0
		}
		return round2(values[int(math.Ceil(p*float64(len(values))))-1])
	}
	out.P50MS, out.P95MS, out.P99MS = percentile(.5), percentile(.95), percentile(.99)
	return out
}

type Operations struct {
	CheckedAt    time.Time         `json:"checked_at"`
	Scope        string            `json:"scope"`
	API          APIMetrics        `json:"api"`
	Database     string            `json:"database"`
	Jobs         map[string]int64  `json:"jobs"`
	Integrations map[string]string `json:"integrations"`
}

func OperationsHandler(db *mongo.Database, metrics *RequestMetrics, integrations map[string]string) gin.HandlerFunc {
	return func(c *gin.Context) {
		out := Operations{CheckedAt: time.Now().UTC(), Scope: "current_api_process", API: metrics.Snapshot(), Database: "down", Integrations: integrations}
		ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
		defer cancel()
		if err := db.Client().Ping(ctx, readpref.Primary()); err == nil {
			out.Database = "up"
			cur, err := db.Collection("background_jobs").Aggregate(ctx, mongo.Pipeline{{{Key: "$group", Value: bson.M{"_id": "$status", "count": bson.M{"$sum": 1}}}}})
			if err == nil {
				var rows []struct {
					Status string `bson:"_id"`
					Count  int64  `bson:"count"`
				}
				err = cur.All(ctx, &rows)
				cur.Close(ctx)
				if err == nil {
					out.Jobs = map[string]int64{}
					for _, r := range rows {
						out.Jobs[r.Status] = r.Count
					}
				}
			}
			if err != nil {
				out.Database = "degraded"
			}
		}
		apperrors.OK(c, out)
	}
}
