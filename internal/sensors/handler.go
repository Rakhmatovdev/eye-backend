package sensors

import (
	stderrors "errors"
	"net/http"
	"strconv"

	"intelligence-platform/pkg/errors"
	"intelligence-platform/pkg/pagination"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/mongo"
)

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

// List godoc - GET /api/v1/sensors?type=&status=
func (h *Handler) List(c *gin.Context) {
	list, err := h.svc.List(c.Request.Context(), c.Query("type"), c.Query("status"))
	if err != nil {
		errors.Internal(c, err)
		return
	}
	errors.OK(c, list)
}

// Get godoc - GET /api/v1/sensors/:id
func (h *Handler) Get(c *gin.Context) {
	out, err := h.svc.Get(c.Request.Context(), c.Param("id"))
	if err != nil {
		errors.Fail(c, errors.ErrNotFound)
		return
	}
	errors.OK(c, out)
}

// Detections godoc - GET /api/v1/sensors/detections?sensor_id=&entity_id=&limit=&page=
func (h *Handler) Detections(c *gin.Context) {
	sensorID := c.Query("sensor_id")
	entityID := c.Query("entity_id")

	if pageStr := c.Query("page"); pageStr != "" {
		pg, _ := pagination.Parse(pageStr, c.Query("limit"))
		list, total, err := h.svc.DetectionsPaginated(c.Request.Context(), sensorID, entityID, pg)
		if err != nil {
			errors.Internal(c, err)
			return
		}
		errors.OKWithMeta(c, list, pg.ToMeta(total))
		return
	}

	limit, _ := strconv.ParseInt(c.Query("limit"), 10, 64)
	list, err := h.svc.Detections(c.Request.Context(), sensorID, entityID, limit)
	if err != nil {
		errors.Internal(c, err)
		return
	}
	errors.OK(c, list)
}

// Create godoc - POST /api/v1/sensors (admin)
func (h *Handler) Create(c *gin.Context) {
	var in SensorInput
	if err := c.ShouldBindJSON(&in); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	out, err := h.svc.Create(c.Request.Context(), in)
	if err != nil {
		if stderrors.Is(err, ErrInvalidSensor) {
			errors.FailMsg(c, http.StatusBadRequest, err.Error())
			return
		}
		errors.Internal(c, err)
		return
	}
	errors.Created(c, out)
}

// Update godoc - PUT /api/v1/sensors/:id (admin)
func (h *Handler) Update(c *gin.Context) {
	var in SensorInput
	if err := c.ShouldBindJSON(&in); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	out, err := h.svc.Update(c.Request.Context(), c.Param("id"), in)
	if err != nil {
		if stderrors.Is(err, ErrInvalidSensor) {
			errors.FailMsg(c, http.StatusBadRequest, err.Error())
			return
		}
		if stderrors.Is(err, mongo.ErrNoDocuments) {
			errors.Fail(c, errors.ErrNotFound)
		} else {
			errors.Internal(c, err)
		}
		return
	}
	errors.OK(c, out)
}

// Delete godoc - DELETE /api/v1/sensors/:id (admin)
func (h *Handler) Delete(c *gin.Context) {
	if err := h.svc.Delete(c.Request.Context(), c.Param("id")); err != nil {
		if stderrors.Is(err, mongo.ErrNoDocuments) {
			errors.Fail(c, errors.ErrNotFound)
			return
		}
		errors.Internal(c, err)
		return
	}
	errors.OK(c, gin.H{"deleted": c.Param("id")})
}

// Stats godoc - GET /api/v1/sensors/stats
func (h *Handler) Stats(c *gin.Context) {
	st, err := h.svc.Stats(c.Request.Context())
	if err != nil {
		errors.Internal(c, err)
		return
	}
	errors.OK(c, st)
}

// Ingest godoc - POST /api/v1/sensors/:id/ingest
func (h *Handler) Ingest(c *gin.Context) {
	var req IngestDetectionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	det, err := h.svc.IngestDetection(c.Request.Context(), c.Param("id"), req)
	if err != nil {
		if stderrors.Is(err, mongo.ErrNoDocuments) {
			errors.Fail(c, errors.ErrNotFound)
			return
		}
		errors.Internal(c, err)
		return
	}
	errors.Created(c, det)
}

// Stream godoc - GET /api/v1/sensors/:id/stream
func (h *Handler) Stream(c *gin.Context) {
	info, err := h.svc.GetStreamInfo(c.Request.Context(), c.Param("id"))
	if err != nil {
		if stderrors.Is(err, mongo.ErrNoDocuments) {
			errors.Fail(c, errors.ErrNotFound)
			return
		}
		errors.Internal(c, err)
		return
	}
	errors.OK(c, info)
}

// Snapshot godoc - GET /api/v1/sensors/:id/snapshot
func (h *Handler) Snapshot(c *gin.Context) {
	sen, err := h.svc.Get(c.Request.Context(), c.Param("id"))
	if err != nil {
		errors.Fail(c, errors.ErrNotFound)
		return
	}
	dets, _ := h.svc.Detections(c.Request.Context(), sen.ID, "", 1)
	var latest *Detection
	if len(dets) > 0 {
		latest = dets[0]
	}

	frame := h.svc.GenerateSnapshot(sen, latest)
	c.Data(http.StatusOK, "image/svg+xml; charset=utf-8", frame)
}

// RecognizePlate godoc - POST /api/v1/sensors/lpr/recognize
func (h *Handler) RecognizePlate(c *gin.Context) {
	var req RecognizePlateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := h.svc.RecognizePlate(c.Request.Context(), req.Plate)
	if err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	errors.OK(c, resp)
}

// MatchFace godoc - POST /api/v1/sensors/face/match
func (h *Handler) MatchFace(c *gin.Context) {
	var req FaceMatchRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := h.svc.MatchFace(c.Request.Context(), req.Embedding, req.Threshold)
	if err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	errors.OK(c, resp)
}
