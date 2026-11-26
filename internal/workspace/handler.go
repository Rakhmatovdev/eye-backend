package workspace

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/mongo"
	"intelligence-platform/internal/workflow"
	apperrors "intelligence-platform/pkg/errors"
	mw "intelligence-platform/pkg/middleware"
)

type Handler struct{ svc *Service }

func NewHandler(s *Service) *Handler { return &Handler{s} }
func actor(c *gin.Context) Actor {
	return Actor{mw.GetUserID(c), mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin")}
}
func result(c *gin.Context, value any, err error) {
	if err == nil {
		apperrors.OK(c, value)
		return
	}
	switch {
	case errors.Is(err, ErrInvalid), errors.Is(err, workflow.ErrInvalidWorkItem):
		apperrors.FailMsg(c, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrForbidden), errors.Is(err, workflow.ErrForbidden):
		apperrors.FailMsg(c, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrConflict):
		apperrors.FailMsg(c, http.StatusConflict, "The record changed. Reload and retry.")
	case errors.Is(err, ErrBriefUnavailable):
		apperrors.FailMsg(c, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, mongo.ErrNoDocuments):
		apperrors.Fail(c, apperrors.ErrNotFound)
	default:
		apperrors.Internal(c, err)
	}
}
func bind(c *gin.Context, in any) bool {
	if err := c.ShouldBindJSON(in); err != nil {
		apperrors.FailMsg(c, http.StatusBadRequest, "invalid workspace input")
		return false
	}
	return true
}
func (h *Handler) Context(c *gin.Context) {
	v, e := h.svc.Context(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) Evidence(c *gin.Context) {
	v, e := h.svc.Evidence(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) AddEvidence(c *gin.Context) {
	var in EvidenceInput
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.AddEvidence(c.Request.Context(), c.Param("id"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) Comments(c *gin.Context) {
	v, e := h.svc.Comments(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) AddComment(c *gin.Context) {
	var in CommentInput
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.AddComment(c.Request.Context(), c.Param("id"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) Reports(c *gin.Context) {
	v, e := h.svc.Reports(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) AddReport(c *gin.Context) {
	var in ReportInput
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.AddReport(c.Request.Context(), c.Param("id"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) ReviewReport(c *gin.Context) {
	var in ReviewInput
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.ReviewReport(c.Request.Context(), c.Param("id"), c.Param("reportId"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) ReportPDF(c *gin.Context) {
	r, err := h.svc.Report(c.Request.Context(), c.Param("id"), c.Param("reportId"), actor(c))
	if err != nil {
		result(c, nil, err)
		return
	}
	redactions := strings.Split(c.Query("redact"), ",")
	opts := PDFOptions{Watermark: strings.TrimSpace(c.Query("watermark"))}
	for _, item := range redactions {
		switch strings.TrimSpace(item) {
		case "personal":
			opts.Personal = true
		case "locations":
			opts.Locations = true
		case "sources":
			opts.Sources = true
		case "files":
			opts.Files = true
		case "authors":
			opts.Authors = true
		case "hashes":
			opts.Hashes = true
		case "all":
			opts = PDFOptions{Personal: true, Locations: true, Sources: true, Files: true, Authors: true, Hashes: true}
		}
	}
	data, err := BuildPDFWithOptions(*r, opts)
	if err != nil {
		result(c, nil, err)
		return
	}
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=koz-report-v%d.pdf", r.Version))
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/pdf", data)
}
func (h *Handler) GraphViews(c *gin.Context) {
	v, e := h.svc.GraphViews(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) AddGraphView(c *gin.Context) {
	var in GraphViewInput
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.AddGraphView(c.Request.Context(), c.Param("id"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) DeleteGraphView(c *gin.Context) {
	e := h.svc.DeleteGraphView(c.Request.Context(), c.Param("id"), c.Param("viewId"), actor(c))
	if e == nil {
		result(c, gin.H{"message": "graph view deleted"}, nil)
	} else {
		result(c, nil, e)
	}
}
func (h *Handler) AnalyzeCase(c *gin.Context) {
	var in AnalysisInput
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.AnalyzeCase(c.Request.Context(), c.Param("id"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) NotificationPreferences(c *gin.Context) {
	v, e := h.svc.NotificationPreferences(c.Request.Context(), actor(c))
	result(c, v, e)
}
func (h *Handler) SaveNotificationPreferences(c *gin.Context) {
	var in NotificationPreferences
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.SaveNotificationPreferences(c.Request.Context(), actor(c), in)
	result(c, v, e)
}
func (h *Handler) Preferences(c *gin.Context) {
	v, e := h.svc.Preferences(c.Request.Context(), actor(c))
	result(c, v, e)
}
func (h *Handler) SavePreferences(c *gin.Context) {
	var in Preferences
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.SavePreferences(c.Request.Context(), actor(c), in)
	result(c, v, e)
}
func (h *Handler) Notifications(c *gin.Context) {
	v, e := h.svc.Notifications(c.Request.Context(), actor(c))
	result(c, v, e)
}
func (h *Handler) UpdateNotification(c *gin.Context) {
	var in NotificationInput
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.UpdateNotification(c.Request.Context(), c.Param("notificationId"), actor(c), in)
	result(c, v, e)
}

func (h *Handler) Register(r *gin.RouterGroup) {
	r.GET("/cases/:id/brief-analytics/:briefId/matrix", h.BriefMatrix)
	r.GET("/cases/:id/brief-analytics/:briefId/matrix/export.csv", h.ExportBriefMatrixCSV)
	r.GET("/cases/:id/brief-versions", h.BriefVersions)
	r.POST("/cases/:id/brief-versions/compare", h.CompareBriefVersions)
	r.GET("/cases/:id/data-quality", h.graphPermission("read"), h.DataQuality)
	r.GET("/cases/:id/data-quality/export.csv", h.graphPermission("read"), h.ExportDataQualityCSV)
	r.PUT("/cases/:id/data-quality/issues/:issueId", h.graphPermission("read"), h.SaveQualityDecision)
	r.PUT("/cases/:id/data-quality/monitoring", h.graphPermission("read"), h.SaveQualityMonitor)
	r.PUT("/cases/:id/brief-analytics/:briefId/matrix/:requirementId", h.SaveMatrixRecord)
	r.GET("/cases/:id/brief-analytics/:briefId/matrix/:requirementId/history", h.MatrixHistory)
	r.GET("/cases/:id/brief-analytics/:briefId/comparison", h.graphPermission("read"), h.CompareBrief)
	r.GET("/cases/:id/brief-analytics/:briefId/explanation/:requirementId", h.graphPermission("read"), h.ExplainBrief)
	r.GET("/cases/:id/analytics-sources", h.AnalyticsSources)
	r.POST("/cases/:id/analytics-sources", h.CreateAnalyticsSource)
	r.POST("/cases/:id/analytics-sources/:sourceId/observations", h.AddAnalyticsObservation)
	r.POST("/cases/:id/analytics-sources/:sourceId/import", h.ImportAnalyticsSource)
	r.POST("/cases/:id/analytics-sources/:sourceId/refresh", h.RefreshAnalyticsSource)
	r.DELETE("/cases/:id/analytics-sources/:sourceId", h.DeleteAnalyticsSource)
	r.GET("/cases/:id/brief-analytics/:briefId/monitoring", h.graphPermission("read"), h.AnalyticsMonitor)
	r.PUT("/cases/:id/brief-analytics/:briefId/monitoring", h.graphPermission("read"), h.SaveAnalyticsMonitor)
	r.POST("/cases/:id/brief-analytics/:briefId/capture", h.graphPermission("read"), h.CaptureAnalytics)
	r.GET("/cases/:id/brief-analytics/:briefId/history", h.graphPermission("read"), h.AnalyticsHistory)
	r.GET("/cases/:id/brief-analytics", h.Briefs)
	r.POST("/cases/:id/brief-analytics", h.CreateBrief)
	r.PATCH("/cases/:id/brief-analytics/:briefId", h.UpdateBrief)
	r.GET("/cases/:id/brief-analytics/:briefId/live", h.graphPermission("read"), h.LiveBrief)
	r.GET("/cases/:id/graph-neighborhood", h.graphPermission("read"), h.Neighborhood)
	r.GET("/cases/:id/cross-case-links", h.graphPermission("read"), h.CrossCase)
	r.GET("/cases/:id/archive", h.Archive)
	r.GET("/cases/:id/graph", h.graphPermission("read"), h.CaseGraph)
	r.GET("/cases/:id/link-suggestions", h.graphPermission("read"), h.LinkSuggestions)
	r.POST("/cases/:id/link-suggestions/accept", h.graphPermission("write"), h.AcceptLink)
	r.GET("/cases/:id/deadline", h.Deadline)
	r.PUT("/cases/:id/deadline", h.SaveDeadline)
	r.GET("/cases/:id/report-draft", h.ReportDraft)
	r.GET("/cases/:id/presence", h.Presence)
	r.PUT("/workspace/presence/:id", h.TouchPresence)
	r.DELETE("/workspace/presence/:id", h.LeavePresence)
	r.GET("/cases/:id/diagnostics", h.Diagnostics)
	r.POST("/cases/:id/conflicts/:conflictId/review", h.ReviewConflict)
	r.GET("/cases/:id/timeline", h.Timeline)
	r.GET("/cases/:id/access", h.Access)
	r.GET("/cases/:id/evidence/:evidenceId/verify", h.VerifyEvidence)
	r.GET("/workspace/case-templates", h.Templates)
	r.GET("/cases/:id/research", h.Research)
	r.PUT("/cases/:id/research", h.SaveResearch)
	r.POST("/cases/:id/apply-template", h.ApplyTemplate)
	r.GET("/cases/:id/entity-watches", h.EntityWatches)
	r.PUT("/cases/:id/entity-watches/:entityId", h.CaptureEntity)
	r.DELETE("/cases/:id/entity-watches/:entityId", h.DeleteEntityWatch)
	r.GET("/cases/:id/workspace", h.Context)
	r.GET("/cases/:id/evidence", h.Evidence)
	r.POST("/cases/:id/evidence", h.AddEvidence)
	r.GET("/cases/:id/comments", h.Comments)
	r.POST("/cases/:id/comments", h.AddComment)
	r.GET("/cases/:id/report-versions", h.Reports)
	r.POST("/cases/:id/report-versions", h.AddReport)
	r.POST("/cases/:id/report-versions/:reportId/review", h.ReviewReport)
	r.GET("/cases/:id/report-versions/:reportId/pdf", h.ReportPDF)
	r.GET("/cases/:id/graph-views", h.GraphViews)
	r.POST("/cases/:id/graph-views", h.AddGraphView)
	r.DELETE("/cases/:id/graph-views/:viewId", h.DeleteGraphView)
	r.POST("/cases/:id/analyze", h.AnalyzeCase)
	r.GET("/workspace/preferences", h.Preferences)
	r.PUT("/workspace/preferences", h.SavePreferences)
	r.GET("/workspace/notifications", h.Notifications)
	r.PATCH("/workspace/notifications/:notificationId", h.UpdateNotification)
	r.GET("/workspace/notification-preferences", h.NotificationPreferences)
	r.PUT("/workspace/notification-preferences", h.SaveNotificationPreferences)

	// Enterprise Analytics: Graph Intelligence, Spatio-Temporal Co-Travel & ACH
	r.GET("/cases/:id/graph/analytics", h.GraphAnalytics)
	r.GET("/cases/:id/graph/k-paths", h.KShortestPaths)
	r.GET("/cases/:id/co-travel", h.CoTravel)
	r.GET("/cases/:id/pattern-of-life", h.PatternOfLife)
	r.GET("/cases/:id/ach", h.GetACH)
	r.GET("/cases/:id/ach/export.csv", h.ExportACHCSV)
	r.PUT("/cases/:id/ach", h.SaveACH)
}

func (h *Handler) GraphAnalytics(c *gin.Context) {
	v, e := h.svc.CaseGraphAnalytics(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}

func (h *Handler) KShortestPaths(c *gin.Context) {
	fromID := strings.TrimSpace(c.Query("from"))
	toID := strings.TrimSpace(c.Query("to"))
	if fromID == "" || toID == "" {
		apperrors.FailMsg(c, http.StatusBadRequest, "from and to entity ids are required")
		return
	}
	k, _ := strconv.Atoi(c.DefaultQuery("k", "3"))
	v, e := h.svc.CaseKShortestPaths(c.Request.Context(), c.Param("id"), fromID, toID, k, actor(c))
	result(c, v, e)
}

func (h *Handler) CoTravel(c *gin.Context) {
	dist, _ := strconv.ParseFloat(c.DefaultQuery("max_distance_meters", "100"), 64)
	timeWin, _ := strconv.ParseFloat(c.DefaultQuery("max_time_minutes", "15"), 64)
	v, e := h.svc.CaseCoTravel(c.Request.Context(), c.Param("id"), dist, timeWin, actor(c))
	result(c, v, e)
}

func (h *Handler) PatternOfLife(c *gin.Context) {
	v, e := h.svc.CasePatternOfLife(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}

func (h *Handler) GetACH(c *gin.Context) {
	m, res, e := h.svc.GetCaseACH(c.Request.Context(), c.Param("id"), actor(c))
	if e != nil {
		result(c, nil, e)
		return
	}
	apperrors.OK(c, gin.H{"matrix": m, "analysis": res})
}

func (h *Handler) SaveACH(c *gin.Context) {
	var m ACHMatrix
	if !bind(c, &m) {
		return
	}
	res, e := h.svc.SaveCaseACH(c.Request.Context(), c.Param("id"), &m, actor(c))
	result(c, res, e)
}

func (h *Handler) ExportACHCSV(c *gin.Context) {
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=case-%s-ach.csv", c.Param("id")))
	c.Header("Cache-Control", "no-store")
	if err := h.svc.ExportACHCSV(c.Request.Context(), c.Param("id"), actor(c), c.Writer); err != nil {
		result(c, nil, err)
	}
}
