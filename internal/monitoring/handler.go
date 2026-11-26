package monitoring

import (
	"context"
	"intelligence-platform/pkg/errors"
	"time"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/readpref"
)

type Handler struct {
	svc  *Service
	hist *History
	db   *mongo.Database
}

func NewHandler(svc *Service, hist *History, db ...*mongo.Database) *Handler {
	h := &Handler{svc: svc, hist: hist}
	if len(db) > 0 {
		h.db = db[0]
	}
	return h
}

func (h *Handler) GetMetrics(c *gin.Context) {
	metrics := h.svc.GetMetrics()
	errors.OK(c, metrics)
}

// GetMetricsHistory returns the buffered metrics time series, oldest-first,
// so the admin panel can draw charts (GET /monitoring/metrics/history).
func (h *Handler) GetMetricsHistory(c *gin.Context) {
	errors.OK(c, h.hist.Snapshot())
}

func (h *Handler) GetServices(c *gin.Context) {
	services := []ServiceStatus{{Name: "API", Status: "up"}, {Name: "MongoDB", Status: "unknown"}}
	if h.db != nil {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
		defer cancel()
		services[1].Status = "down"
		if h.db.Client().Ping(ctx, readpref.Primary()) == nil {
			services[1].Status = "up"
		}
	}
	errors.OK(c, services)
}

func (h *Handler) GetDataSources(c *gin.Context) {
	errors.OK(c, h.svc.GetDataSources())
}
