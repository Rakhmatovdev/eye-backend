package forensics

import (
	"net/http"
	"strconv"

	"intelligence-platform/pkg/errors"

	"github.com/gin-gonic/gin"
)

type Handler struct {
	cryptoSvc *CryptoForensicsService
	voiceSvc  *VoiceForensicsService
}

func NewHandler(cryptoSvc *CryptoForensicsService, voiceSvc *VoiceForensicsService) *Handler {
	return &Handler{cryptoSvc: cryptoSvc, voiceSvc: voiceSvc}
}

// TraceCrypto handles GET /api/v1/forensics/crypto/trace
func (h *Handler) TraceCrypto(c *gin.Context) {
	address := c.Query("address")
	network := CryptoNetwork(c.DefaultQuery("network", "ETH"))
	maxHops, _ := strconv.Atoi(c.DefaultQuery("max_hops", "3"))

	res, err := h.cryptoSvc.TraceMultiHop(c.Request.Context(), address, network, maxHops)
	if err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": res})
}

// IngestCryptoTxs handles POST /api/v1/forensics/crypto/ingest
func (h *Handler) IngestCryptoTxs(c *gin.Context) {
	var req struct {
		Transactions []CryptoTransaction `json:"transactions"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	count, err := h.cryptoSvc.IngestTransactions(c.Request.Context(), req.Transactions)
	if err != nil {
		errors.FailMsg(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"inserted": count})
}

// SeedScenario handles POST /api/v1/forensics/crypto/seed-demo
func (h *Handler) SeedScenario(c *gin.Context) {
	if err := h.cryptoSvc.SeedDemoScenario(c.Request.Context()); err != nil {
		errors.FailMsg(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "demo scenario seeded"})
}

// ScanKeywords handles POST /api/v1/forensics/voice/keyword-scan
func (h *Handler) ScanKeywords(c *gin.Context) {
	var req struct {
		Text string `json:"text"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	hits := h.voiceSvc.ScanCriticalKeywords(req.Text)
	c.JSON(http.StatusOK, gin.H{"hits": hits, "count": len(hits)})
}

// MatchVoiceprint handles POST /api/v1/forensics/voice/match-voiceprint
func (h *Handler) MatchVoiceprint(c *gin.Context) {
	var req struct {
		Sample1 []float64 `json:"sample1"`
		Sample2 []float64 `json:"sample2"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	sim := h.voiceSvc.MatchVoiceprint(req.Sample1, req.Sample2)
	c.JSON(http.StatusOK, gin.H{
		"similarity": sim,
		"is_match":   sim >= 0.82,
	})
}
