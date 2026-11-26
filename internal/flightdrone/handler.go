package flightdrone

import (
	"net/http"
	"strconv"

	"intelligence-platform/pkg/errors"

	"github.com/gin-gonic/gin"
)

type Handler struct {
	svc *FlightDroneService
}

func NewHandler(svc *FlightDroneService) *Handler {
	return &Handler{svc: svc}
}

// IngestADSB handles POST /api/v1/telemetry/flights/ingest
func (h *Handler) IngestADSB(c *gin.Context) {
	var req struct {
		Tracks []FlightTelemetry `json:"tracks"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	count, err := h.svc.IngestADSB(c.Request.Context(), req.Tracks)
	if err != nil {
		errors.FailMsg(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"inserted": count})
}

// LiveFlights handles GET /api/v1/telemetry/flights/live
func (h *Handler) LiveFlights(c *gin.Context) {
	minLat, _ := strconv.ParseFloat(c.DefaultQuery("min_lat", "37.0"), 64)
	maxLat, _ := strconv.ParseFloat(c.DefaultQuery("max_lat", "46.0"), 64)
	minLon, _ := strconv.ParseFloat(c.DefaultQuery("min_lon", "56.0"), 64)
	maxLon, _ := strconv.ParseFloat(c.DefaultQuery("max_lon", "74.0"), 64)

	flights, err := h.svc.GetLiveFlights(c.Request.Context(), minLat, minLon, maxLat, maxLon)
	if err != nil {
		errors.FailMsg(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": flights, "count": len(flights)})
}

// SeedDemo handles POST /api/v1/telemetry/flights/seed-demo
func (h *Handler) SeedDemo(c *gin.Context) {
	if err := h.svc.SeedDemoFlights(c.Request.Context()); err != nil {
		errors.FailMsg(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "flights demo data seeded"})
}
