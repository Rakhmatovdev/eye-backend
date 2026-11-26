package telecom

import (
	"net/http"
	"strconv"
	"time"

	"intelligence-platform/pkg/errors"

	"github.com/gin-gonic/gin"
)

type Handler struct {
	svc *TelecomService
}

func NewHandler(svc *TelecomService) *Handler {
	return &Handler{svc: svc}
}

// IngestCDR handles POST /api/v1/telecom/cdr/ingest
func (h *Handler) IngestCDR(c *gin.Context) {
	var req struct {
		Records []CDRRecord `json:"records"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	count, err := h.svc.IngestCDRBatch(c.Request.Context(), req.Records)
	if err != nil {
		errors.FailMsg(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"inserted": count})
}

// SeedDemo handles POST /api/v1/telecom/seed-demo
func (h *Handler) SeedDemo(c *gin.Context) {
	if err := h.svc.SeedDemoData(c.Request.Context()); err != nil {
		errors.FailMsg(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "telecom demo data seeded"})
}

// GeoFenceDump handles POST /api/v1/telecom/bts/geofence-dump
func (h *Handler) GeoFenceDump(c *gin.Context) {
	var q GeoFenceDumpQuery
	if err := c.ShouldBindJSON(&q); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	if q.FromTime.IsZero() {
		q.FromTime = time.Now().Add(-2 * time.Hour)
	}
	if q.ToTime.IsZero() {
		q.ToTime = time.Now()
	}
	records, err := h.svc.GeoFenceDump(c.Request.Context(), q)
	if err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": records, "count": len(records)})
}

// SIMSwaps handles GET /api/v1/telecom/anomalies/sim-swaps
func (h *Handler) SIMSwaps(c *gin.Context) {
	msisdn := c.Query("msisdn")
	imei := c.Query("imei")
	anomalies, err := h.svc.DetectSIMSwaps(c.Request.Context(), msisdn, imei)
	if err != nil {
		errors.FailMsg(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"anomalies": anomalies})
}

// TopContacts handles GET /api/v1/telecom/contacts/top
func (h *Handler) TopContacts(c *gin.Context) {
	msisdn := c.Query("msisdn")
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "10"))
	contacts, err := h.svc.AnalyzeTopContacts(c.Request.Context(), msisdn, limit)
	if err != nil {
		errors.FailMsg(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"contacts": contacts})
}
