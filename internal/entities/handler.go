package entities

import (
	"bytes"
	"errors"
	"intelligence-platform/pkg/csvsafe"
	"net/http"
	"strconv"
	"strings"
	"time"

	"intelligence-platform/internal/classification"
	apperrors "intelligence-platform/pkg/errors"
	mw "intelligence-platform/pkg/middleware"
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

func (h *Handler) Access(write bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		admin := strings.EqualFold(mw.GetUserRole(c), "admin")
		err := h.svc.CheckClearance(c.Request.Context(), c.Param("id"), mw.GetClearanceLevel(c), admin)
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				apperrors.Fail(c, apperrors.ErrNotFound)
			} else {
				apperrors.Internal(c, err)
			}
			c.Abort()
			return
		}
		c.Next()
	}
}

func (h *Handler) CreateEntity(c *gin.Context) {
	var req CreateEntityRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	if !strings.EqualFold(mw.GetUserRole(c), "admin") && !classification.CanRead(mw.GetClearanceLevel(c), req.Classification) {
		apperrors.FailMsg(c, http.StatusForbidden, "insufficient clearance for entity classification")
		return
	}

	e, err := h.svc.CreateEntity(c.Request.Context(), req)
	if err != nil {
		apperrors.Internal(c, err)
		return
	}

	apperrors.Created(c, e)
}

func (h *Handler) GetEntity(c *gin.Context) {
	id := c.Param("id")
	e, err := h.svc.GetEntity(c.Request.Context(), id)
	if err != nil {
		apperrors.Fail(c, apperrors.ErrNotFound)
		return
	}

	apperrors.OK(c, e)
}

// ListEntities godoc - GET /api/v1/entities?search=&type=&page=&limit=
func (h *Handler) ListEntities(c *gin.Context) {
	search := c.Query("search")
	entType := c.Query("type")

	pg, ok := pagination.Parse(c.Query("page"), c.Query("limit"))
	var pgPtr *pagination.Params
	if ok {
		pgPtr = &pg
	}

	list, total, err := h.svc.ListEntitiesAccessible(c.Request.Context(), search, entType, c.Query("classification"), mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"), pgPtr)
	if err != nil {
		apperrors.Internal(c, err)
		return
	}

	if ok {
		apperrors.OKWithMeta(c, list, pg.ToMeta(total))
		return
	}
	apperrors.OK(c, list)
}

// UpdateEntity godoc - PUT /api/v1/entities/:id
func (h *Handler) UpdateEntity(c *gin.Context) {
	id := c.Param("id")
	var req UpdateEntityRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	if req.Classification != nil && !strings.EqualFold(mw.GetUserRole(c), "admin") && !classification.CanRead(mw.GetClearanceLevel(c), *req.Classification) {
		apperrors.FailMsg(c, http.StatusForbidden, "insufficient clearance for entity classification")
		return
	}

	e, err := h.svc.UpdateEntity(c.Request.Context(), id, req)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			apperrors.Fail(c, apperrors.ErrNotFound)
			return
		}
		apperrors.Internal(c, err)
		return
	}

	apperrors.OK(c, e)
}

// DeleteEntity godoc - DELETE /api/v1/entities/:id
func (h *Handler) DeleteEntity(c *gin.Context) {
	id := c.Param("id")
	if err := h.svc.DeleteEntity(c.Request.Context(), id); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			apperrors.Fail(c, apperrors.ErrNotFound)
			return
		}
		apperrors.Internal(c, err)
		return
	}

	apperrors.OK(c, gin.H{"message": "entity deleted"})
}

func (h *Handler) MergeEntity(c *gin.Context) {
	var req MergeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	result, err := h.svc.MergeEntity(c.Request.Context(), c.Param("id"), req, mw.GetUserID(c))
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidMerge):
			apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		case errors.Is(err, ErrMergeTooLarge):
			apperrors.FailMsg(c, http.StatusRequestEntityTooLarge, err.Error())
		case errors.Is(err, ErrMergeConflict):
			apperrors.FailMsg(c, http.StatusConflict, err.Error())
		case errors.Is(err, mongo.ErrNoDocuments):
			apperrors.Fail(c, apperrors.ErrNotFound)
		default:
			apperrors.Internal(c, err)
		}
		return
	}
	apperrors.OK(c, result)
}

func (h *Handler) UndoMerge(c *gin.Context) {
	var req UndoMergeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	err := h.svc.UndoMerge(c.Request.Context(), c.Param("id"), mw.GetUserID(c), req.Reason)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidMerge):
			apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		case errors.Is(err, ErrMergeConflict):
			apperrors.FailMsg(c, http.StatusConflict, err.Error())
		case errors.Is(err, mongo.ErrNoDocuments):
			apperrors.Fail(c, apperrors.ErrNotFound)
		default:
			apperrors.Internal(c, err)
		}
		return
	}
	apperrors.OK(c, gin.H{"merge_id": c.Param("id"), "status": "undone"})
}

func (h *Handler) MergeHistory(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	rows, err := h.svc.MergeHistory(c.Request.Context(), limit)
	if err != nil {
		apperrors.Internal(c, err)
		return
	}
	apperrors.OK(c, rows)
}

func (h *Handler) ResolutionCandidates(c *gin.Context) {
	minConf := 0.65
	if q := c.Query("min_confidence"); q != "" {
		if v, err := strconv.ParseFloat(q, 64); err == nil && v >= 0.0 && v <= 1.0 {
			minConf = v
		}
	}
	candidates, err := h.svc.FindResolutionCandidates(c.Request.Context(), c.Param("id"), minConf)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			apperrors.Fail(c, apperrors.ErrNotFound)
			return
		}
		apperrors.Internal(c, err)
		return
	}
	apperrors.OK(c, candidates)
}

func (h *Handler) CreateRelationship(c *gin.Context) {
	var req CreateRelationshipRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}
	admin := strings.EqualFold(mw.GetUserRole(c), "admin")
	if err := h.svc.CheckClearance(c.Request.Context(), req.EntityIDFrom, mw.GetClearanceLevel(c), admin); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			apperrors.Fail(c, apperrors.ErrNotFound)
		} else {
			apperrors.Internal(c, err)
		}
		return
	}
	if err := h.svc.CheckClearance(c.Request.Context(), req.EntityIDTo, mw.GetClearanceLevel(c), admin); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			apperrors.Fail(c, apperrors.ErrNotFound)
		} else {
			apperrors.Internal(c, err)
		}
		return
	}

	r, err := h.svc.CreateRelationship(c.Request.Context(), req)
	if err != nil {
		if errors.Is(err, ErrInvalidRelationshipEvidence) {
			apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, mongo.ErrNoDocuments) {
			apperrors.Fail(c, apperrors.ErrNotFound)
			return
		}
		apperrors.Internal(c, err)
		return
	}

	apperrors.Created(c, r)
}

// DeleteRelationship godoc - DELETE /api/v1/entities/relationship/:id
func (h *Handler) DeleteRelationship(c *gin.Context) {
	id := c.Param("id")
	if err := h.svc.DeleteRelationship(c.Request.Context(), id, mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin")); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			apperrors.Fail(c, apperrors.ErrNotFound)
			return
		}
		apperrors.Internal(c, err)
		return
	}

	apperrors.OK(c, gin.H{"message": "relationship deleted"})
}

func (h *Handler) Expand(c *gin.Context) {
	var req ExpandRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}

	admin := strings.EqualFold(mw.GetUserRole(c), "admin")
	nodes, edges, err := h.svc.ExpandAccessible(c.Request.Context(), req.NodeID, mw.GetClearanceLevel(c), admin)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			apperrors.Fail(c, apperrors.ErrNotFound)
			return
		}
		apperrors.Internal(c, err)
		return
	}

	apperrors.OK(c, gin.H{
		"nodes": nodes,
		"edges": edges,
	})
}

func (h *Handler) FindPath(c *gin.Context) {
	var req PathRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}

	admin := strings.EqualFold(mw.GetUserRole(c), "admin")
	nodes, edges, err := h.svc.FindPathAccessible(c.Request.Context(), req.StartID, req.EndID, mw.GetClearanceLevel(c), admin)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			apperrors.Fail(c, apperrors.ErrNotFound)
			return
		}
		apperrors.Internal(c, err)
		return
	}

	apperrors.OK(c, gin.H{
		"nodes": nodes,
		"edges": edges,
	})
}

// ShortestPath godoc - GET /api/v1/graph/shortest-path?from=&to=
// The canonical GET form of the BFS path search (POST /graph/path,
// FindPath above, is kept working for existing callers). Response includes
// `length`, the number of hops (edges) on the path.
func (h *Handler) ShortestPath(c *gin.Context) {
	from := c.Query("from")
	to := c.Query("to")
	if from == "" || to == "" {
		apperrors.FailMsg(c, http.StatusBadRequest, "from and to query params are required")
		return
	}

	admin := strings.EqualFold(mw.GetUserRole(c), "admin")
	nodes, edges, err := h.svc.FindPathAccessible(c.Request.Context(), from, to, mw.GetClearanceLevel(c), admin)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			apperrors.Fail(c, apperrors.ErrNotFound)
			return
		}
		apperrors.Internal(c, err)
		return
	}

	apperrors.OK(c, gin.H{
		"nodes":  nodes,
		"edges":  edges,
		"length": len(edges),
	})
}

// CommonNeighbors godoc - GET /api/v1/graph/common-neighbors?a=&b=
// Returns the entities directly connected to both a and b.
func (h *Handler) CommonNeighbors(c *gin.Context) {
	a := c.Query("a")
	b := c.Query("b")
	if a == "" || b == "" {
		apperrors.FailMsg(c, http.StatusBadRequest, "a and b query params are required")
		return
	}

	admin := strings.EqualFold(mw.GetUserRole(c), "admin")
	ents, err := h.svc.CommonNeighborsAccessible(c.Request.Context(), a, b, mw.GetClearanceLevel(c), admin)
	if err != nil {
		apperrors.Internal(c, err)
		return
	}

	apperrors.OK(c, gin.H{
		"entities": ents,
		"count":    len(ents),
	})
}

// GetReport godoc - GET /api/v1/entities/:id/report
// Assembles a full analyst dossier as markdown for inline rendering.
func (h *Handler) GetReport(c *gin.Context) {
	id := c.Param("id")
	md, err := h.svc.GenerateReportWithAccess(c.Request.Context(), id, mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"))
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			apperrors.Fail(c, apperrors.ErrNotFound)
			return
		}
		apperrors.Internal(c, err)
		return
	}

	apperrors.OK(c, gin.H{
		"markdown":     md,
		"generated_at": time.Now(),
		"subject_id":   id,
	})
}

// GetReportPDF godoc - GET /api/v1/entities/:id/report/pdf
// Same dossier as GetReport, rendered as a downloadable PDF file. Fully
// rendered in memory before any header is written, so a fetch error still
// comes back as a clean JSON error rather than a truncated file.
func (h *Handler) GetReportPDF(c *gin.Context) {
	id := c.Param("id")
	data, err := h.svc.GenerateReportPDFWithAccess(c.Request.Context(), id, mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"))
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			apperrors.Fail(c, apperrors.ErrNotFound)
			return
		}
		apperrors.Internal(c, err)
		return
	}

	c.Header("Content-Disposition", "attachment; filename="+id+"-report.pdf")
	c.Data(http.StatusOK, "application/pdf", data)
}

// GetReportCSV godoc - GET /api/v1/entities/:id/report/csv
// Same dossier as GetReport, rendered as a sectioned CSV file. Buffered
// fully before any header is written — same reasoning as GetReportPDF.
func (h *Handler) GetReportCSV(c *gin.Context) {
	id := c.Param("id")
	var buf bytes.Buffer
	if err := h.svc.GenerateReportCSVWithAccess(c.Request.Context(), id, mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"), &buf); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			apperrors.Fail(c, apperrors.ErrNotFound)
			return
		}
		apperrors.Internal(c, err)
		return
	}

	c.Header("Content-Disposition", "attachment; filename="+id+"-report.csv")
	c.Data(http.StatusOK, "text/csv", buf.Bytes())
}

// ExportCSV godoc - GET /api/v1/entities/export.csv?search=&type=
// Same filters as ListEntities, but unpaginated — mirrors audit's Export
// handler (stdlib encoding/csv streamed straight to the response).
func (h *Handler) ExportCSV(c *gin.Context) {
	search := c.Query("search")
	entType := c.Query("type")

	list, _, err := h.svc.ListEntitiesAccessible(c.Request.Context(), search, entType, c.Query("classification"), mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"), nil)
	if err != nil {
		apperrors.Internal(c, err)
		return
	}

	c.Header("Content-Disposition", "attachment; filename=entities.csv")
	c.Header("Content-Type", "text/csv")

	writer := csvsafe.NewWriter(c.Writer)
	defer writer.Flush()

	writer.Write([]string{"ID", "Type", "Label", "Classification", "Source ID", "Created At", "Updated At"})
	for _, e := range list {
		writer.Write([]string{
			e.ID,
			e.Type,
			labelOf(e),
			e.Classification,
			e.SourceID,
			e.CreatedAt.Format(time.RFC3339),
			e.UpdatedAt.Format(time.RFC3339),
		})
	}
}

// QualityOverview returns live ontology data-quality indicators for admins.
func (h *Handler) QualityOverview(c *gin.Context) {
	result, err := h.svc.QualityOverview(c.Request.Context())
	if err != nil {
		apperrors.Internal(c, err)
		return
	}
	apperrors.OK(c, result)
}

// PreviewImport godoc - POST /api/v1/entities/import/preview (admin-only)
// Accepts a multipart file upload (field "file", CSV/JSON/XLSX) and returns
// the parsed rows annotated with dedupe suggestions. No database writes.
func (h *Handler) PreviewImport(c *gin.Context) {
	fileHeader, err := c.FormFile("file")
	if err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, `file is required (multipart field "file")`)
		return
	}
	data, err := readImportFile(fileHeader)
	if err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}

	var (
		rows []ImportEntityRow
		rels []ImportRelationshipRow
		errs []string
	)
	if strings.HasSuffix(strings.ToLower(fileHeader.Filename), ".json") {
		rows, rels, errs = ParseImportJSON(bytes.NewReader(data))
	} else if c.PostForm("mapping") != "" || strings.HasSuffix(strings.ToLower(fileHeader.Filename), ".xlsx") {
		mapping, parseErr := parseMapping(c.PostForm("mapping"))
		if parseErr != nil {
			apperrors.FailMsg(c, http.StatusBadRequest, parseErr.Error())
			return
		}
		table, parseErr := parseImportTable(fileHeader.Filename, data, c.PostForm("sheet"))
		if parseErr != nil {
			apperrors.FailMsg(c, http.StatusBadRequest, parseErr.Error())
			return
		}
		rows, errs, parseErr = mapImportTable(table, mapping)
		if parseErr != nil {
			apperrors.FailMsg(c, http.StatusBadRequest, parseErr.Error())
			return
		}
	} else {
		rows, errs = ParseImportCSV(bytes.NewReader(data))
	}
	if len(rows) > importRowLimit {
		apperrors.FailMsg(c, http.StatusBadRequest, "maximum 10000 rows")
		return
	}
	// Both parsers return a nil slice for "no relationships" (CSV always;
	// JSON when the file has none or fails to decode at all) — normalize to
	// `[]` here so the JSON response is never `null` for a field the
	// frontend always calls .map/.length on.
	if rels == nil {
		rels = []ImportRelationshipRow{}
	}

	preview, err := h.svc.PreviewImport(c.Request.Context(), rows)
	if err != nil {
		apperrors.Internal(c, err)
		return
	}

	apperrors.OK(c, ImportPreviewResult{Entities: preview, Relationships: rels, Errors: errs})
}

// CommitImport godoc - POST /api/v1/entities/import/commit (admin-only)
// Applies the admin-confirmed per-row create/merge/skip decisions from the
// preview step, then resolves and creates relationships.
func (h *Handler) CommitImport(c *gin.Context) {
	var req ImportCommitRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
		return
	}

	result, err := h.svc.CommitImport(c.Request.Context(), req)
	if err != nil {
		apperrors.Internal(c, err)
		return
	}

	apperrors.OK(c, result)
}

// GraphStats godoc - GET /api/v1/graph/stats
// Returns the top-10 most connected entities plus total node/edge counts.
func (h *Handler) GraphStats(c *gin.Context) {
	top, totalNodes, totalEdges, err := h.svc.GraphStatsAccessible(c.Request.Context(), mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"))
	if err != nil {
		apperrors.Internal(c, err)
		return
	}

	apperrors.OK(c, gin.H{
		"top_connected": top,
		"total_nodes":   totalNodes,
		"total_edges":   totalEdges,
	})
}
