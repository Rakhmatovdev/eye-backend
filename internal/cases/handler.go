package cases

import (
	"bytes"
	stderrors "errors"
	"intelligence-platform/internal/classification"
	"intelligence-platform/pkg/csvsafe"
	"net/http"
	"strings"
	"time"

	"intelligence-platform/pkg/errors"
	mw "intelligence-platform/pkg/middleware"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/mongo"
)

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

func (h *Handler) Access(write bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		admin := strings.EqualFold(mw.GetUserRole(c), "admin")
		var err error
		if write {
			err = h.svc.CanWrite(c.Request.Context(), c.Param("id"), mw.GetUserID(c), mw.GetClearanceLevel(c), admin)
		} else {
			err = h.svc.CanRead(c.Request.Context(), c.Param("id"), mw.GetUserID(c), mw.GetClearanceLevel(c), admin)
		}
		if err != nil {
			caseError(c, err)
			c.Abort()
			return
		}
		c.Next()
	}
}

func (h *Handler) Create(c *gin.Context) {
	var req CreateCaseRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}

	userID := mw.GetUserID(c)
	if !strings.EqualFold(mw.GetUserRole(c), "admin") && !classification.CanRead(mw.GetClearanceLevel(c), req.Classification) {
		errors.FailMsg(c, http.StatusForbidden, "insufficient clearance for case classification")
		return
	}
	res, err := h.svc.Create(c.Request.Context(), userID, req)
	if err != nil {
		caseError(c, err)
		return
	}

	errors.Created(c, res)
}

func (h *Handler) List(c *gin.Context) {
	userID := mw.GetUserID(c)
	list, err := h.svc.List(c.Request.Context(), userID, mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"))
	if err != nil {
		caseError(c, err)
		return
	}

	errors.OK(c, list)
}

func (h *Handler) Get(c *gin.Context) {
	id := c.Param("id")
	res, err := h.svc.Get(c.Request.Context(), id)
	if err != nil {
		caseError(c, err)
		return
	}

	errors.OK(c, res)
}

// Update godoc - PATCH /api/v1/cases/:id {title?,description?,status?}
func (h *Handler) Update(c *gin.Context) {
	id := c.Param("id")
	var req UpdateCaseRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}

	res, err := h.svc.Update(c.Request.Context(), id, req)
	if err != nil {
		if stderrors.Is(err, mongo.ErrNoDocuments) {
			errors.Fail(c, errors.ErrNotFound)
			return
		}
		caseError(c, err)
		return
	}

	errors.OK(c, res)
}

// Delete godoc - DELETE /api/v1/cases/:id
func (h *Handler) Delete(c *gin.Context) {
	id := c.Param("id")
	if err := h.svc.Delete(c.Request.Context(), id); err != nil {
		if stderrors.Is(err, mongo.ErrNoDocuments) {
			errors.Fail(c, errors.ErrNotFound)
			return
		}
		caseError(c, err)
		return
	}

	errors.OK(c, gin.H{"message": "case deleted"})
}

// RemoveEntity godoc - DELETE /api/v1/cases/:id/entities/:entity_id
func (h *Handler) RemoveEntity(c *gin.Context) {
	id := c.Param("id")
	entityID := c.Param("entity_id")
	if err := h.svc.RemoveEntity(c.Request.Context(), id, entityID); err != nil {
		if stderrors.Is(err, mongo.ErrNoDocuments) {
			errors.Fail(c, errors.ErrNotFound)
			return
		}
		caseError(c, err)
		return
	}

	errors.OK(c, gin.H{"message": "entity removed from case"})
}

func (h *Handler) GetEntities(c *gin.Context) {
	id := c.Param("id")
	list, err := h.svc.GetEntitiesAccessible(c.Request.Context(), id, mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"))
	if err != nil {
		caseError(c, err)
		return
	}

	errors.OK(c, list)
}

// GetReport godoc - GET /api/v1/cases/:id/report
// Assembles a full case dossier as markdown: case meta, linked entities each
// with a mini-summary, and a merged timeline, for inline rendering.
func (h *Handler) GetReport(c *gin.Context) {
	id := c.Param("id")
	md, err := h.svc.GenerateReportWithAccess(c.Request.Context(), id, mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"))
	if err != nil {
		if stderrors.Is(err, mongo.ErrNoDocuments) {
			errors.Fail(c, errors.ErrNotFound)
			return
		}
		caseError(c, err)
		return
	}

	errors.OK(c, gin.H{
		"markdown":     md,
		"generated_at": time.Now(),
		"subject_id":   id,
	})
}

// GetReportPDF godoc - GET /api/v1/cases/:id/report/pdf
// Same dossier as GetReport, rendered as a downloadable PDF file. Fully
// rendered in memory before any header is written, so a fetch error still
// comes back as a clean JSON error rather than a truncated file.
func (h *Handler) GetReportPDF(c *gin.Context) {
	id := c.Param("id")
	data, err := h.svc.GenerateReportPDFWithAccess(c.Request.Context(), id, mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"))
	if err != nil {
		if stderrors.Is(err, mongo.ErrNoDocuments) {
			errors.Fail(c, errors.ErrNotFound)
			return
		}
		caseError(c, err)
		return
	}

	c.Header("Content-Disposition", "attachment; filename="+id+"-report.pdf")
	c.Data(http.StatusOK, "application/pdf", data)
}

// GetReportCSV godoc - GET /api/v1/cases/:id/report/csv
// Same dossier as GetReport, rendered as a sectioned CSV file. Buffered
// fully before any header is written — same reasoning as GetReportPDF.
func (h *Handler) GetReportCSV(c *gin.Context) {
	id := c.Param("id")
	var buf bytes.Buffer
	if err := h.svc.GenerateReportCSVWithAccess(c.Request.Context(), id, mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"), &buf); err != nil {
		if stderrors.Is(err, mongo.ErrNoDocuments) {
			errors.Fail(c, errors.ErrNotFound)
			return
		}
		caseError(c, err)
		return
	}

	c.Header("Content-Disposition", "attachment; filename="+id+"-report.csv")
	c.Data(http.StatusOK, "text/csv", buf.Bytes())
}

// ExportCSV godoc - GET /api/v1/cases/export.csv
// Unfiltered case list export — mirrors audit's Export handler (stdlib
// encoding/csv streamed straight to the response).
func (h *Handler) ExportCSV(c *gin.Context) {
	userID := mw.GetUserID(c)
	list, err := h.svc.List(c.Request.Context(), userID, mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"))
	if err != nil {
		caseError(c, err)
		return
	}

	c.Header("Content-Disposition", "attachment; filename=cases.csv")
	c.Header("Content-Type", "text/csv")

	writer := csvsafe.NewWriter(c.Writer)
	defer writer.Flush()

	writer.Write([]string{"ID", "Title", "Status", "Priority", "Classification", "Owner ID", "Created At", "Updated At"})
	for _, cs := range list {
		writer.Write([]string{
			cs.ID,
			cs.Title,
			cs.Status,
			cs.Priority,
			cs.Classification,
			cs.OwnerID,
			cs.CreatedAt.Format(time.RFC3339),
			cs.UpdatedAt.Format(time.RFC3339),
		})
	}
}

func (h *Handler) AddEntity(c *gin.Context) {
	id := c.Param("id")
	var req AddEntityRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}

	userID := mw.GetUserID(c)
	err := h.svc.AddEntityWithClearance(c.Request.Context(), id, req.EntityID, userID, mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"))
	if err != nil {
		caseError(c, err)
		return
	}

	errors.OK(c, gin.H{"message": "entity added to case"})
}

// Keep missing resources, invalid input and infrastructure failures distinct.
func caseError(c *gin.Context, err error) {
	if stderrors.Is(err, ErrCaseChanged) {
		errors.FailMsg(c, http.StatusConflict, err.Error())
	} else if stderrors.Is(err, ErrInvalidTitle) {
		errors.FailMsg(c, http.StatusBadRequest, err.Error())
	} else if stderrors.Is(err, mongo.ErrNoDocuments) {
		errors.Fail(c, errors.ErrNotFound)
	} else {
		errors.Internal(c, err)
	}
}
