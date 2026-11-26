package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/attachments"
	"intelligence-platform/internal/classification"
)

var ErrBriefUnavailable = errors.New("TZ text is unavailable: use TXT, Markdown or DOCX; PDF/images require configured extraction tools")
var briefMetrics = map[string]string{
	"entities_total": "count", "people_total": "count", "organizations_total": "count",
	"relationships_total": "count", "evidence_total": "count", "evidence_assessed_pct": "percent",
	"tasks_completed_pct": "percent", "tasks_overdue": "count", "events_24h": "count",
	"external": "number",
}

type BriefRequirement struct {
	ID       string   `json:"id" bson:"id"`
	Text     string   `json:"text" bson:"text"`
	Line     int      `json:"line" bson:"line"`
	Metric   string   `json:"metric" bson:"metric"`
	Target   *float64 `json:"target,omitempty" bson:"target,omitempty"`
	Operator string   `json:"operator" bson:"operator"`
	SourceID string   `json:"source_id,omitempty" bson:"source_id,omitempty"`
}
type AnalyticsBrief struct {
	ID             string             `json:"id" bson:"_id"`
	CaseID         string             `json:"case_id" bson:"case_id"`
	Title          string             `json:"title" bson:"title"`
	Classification string             `json:"classification" bson:"classification"`
	AttachmentID   string             `json:"attachment_id" bson:"attachment_id"`
	Filename       string             `json:"filename" bson:"filename"`
	FileSHA256     string             `json:"file_sha256" bson:"file_sha256"`
	TextSHA256     string             `json:"text_sha256" bson:"text_sha256"`
	Requirements   []BriefRequirement `json:"requirements" bson:"requirements"`
	Omitted        int                `json:"omitted" bson:"omitted"`
	Engine         string             `json:"engine" bson:"engine"`
	Published      bool               `json:"published" bson:"published"`
	Revision       int                `json:"revision" bson:"revision"`
	CreatedBy      string             `json:"created_by" bson:"created_by"`
	UpdatedBy      string             `json:"updated_by" bson:"updated_by"`
	CreatedAt      time.Time          `json:"created_at" bson:"created_at"`
	UpdatedAt      time.Time          `json:"updated_at" bson:"updated_at"`
}
type BriefInput struct {
	AttachmentID string `json:"attachment_id"`
	Title        string `json:"title"`
}
type BriefMapping struct {
	ID       string   `json:"id"`
	Metric   string   `json:"metric"`
	Target   *float64 `json:"target"`
	Operator string   `json:"operator"`
	SourceID string   `json:"source_id"`
}
type BriefUpdate struct {
	Revision  int            `json:"revision"`
	Published bool           `json:"published"`
	Mappings  []BriefMapping `json:"mappings"`
}
type BriefKPI struct {
	BriefRequirement
	Value      *float64   `json:"value"`
	Unit       string     `json:"unit"`
	Status     string     `json:"status"`
	Reason     string     `json:"reason,omitempty"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
}
type BriefBucket struct {
	Label string `json:"label" bson:"_id"`
	Count int64  `json:"count" bson:"count"`
}
type BriefLive struct {
	PlanID          string             `json:"plan_id"`
	Revision        int                `json:"revision"`
	At              time.Time          `json:"at"`
	RefreshSeconds  int                `json:"refresh_seconds"`
	KPIs            []BriefKPI         `json:"kpis"`
	EntityTypes     []BriefBucket      `json:"entity_types"`
	TaskStatuses    []BriefBucket      `json:"task_statuses"`
	EventHours      []BriefBucket      `json:"event_hours"`
	Partial         bool               `json:"partial"`
	Scope           string             `json:"scope"`
	SourceAvailable bool               `json:"source_available"`
	Factors         map[string]float64 `json:"factors"`
}

func briefContains(text string, words ...string) bool {
	for _, word := range words {
		if strings.Contains(text, word) {
			return true
		}
	}
	return false
}
func suggestBriefMetric(text string) string {
	text = strings.ToLower(text)
	pct := strings.Contains(text, "%") || briefContains(text, "percent", "foiz", "процент")
	if briefContains(text, "task", "vazifa", "задач") {
		if briefContains(text, "overdue", "kechik", "просроч") {
			return "tasks_overdue"
		}
		if pct && briefContains(text, "complet", "bajar", "выполн", "заверш") {
			return "tasks_completed_pct"
		}
	}
	if briefContains(text, "evidence", "dalil", "доказатель") {
		if pct && briefContains(text, "assess", "baholan", "оцен") {
			return "evidence_assessed_pct"
		}
		if !pct {
			return "evidence_total"
		}
	}
	if !pct && briefContains(text, "relationship", "bog‘lanish", "bog'lanish", "aloqa", "связ") {
		return "relationships_total"
	}
	if !pct && briefContains(text, "organization", "tashkilot", "организац") {
		return "organizations_total"
	}
	if !pct && briefContains(text, "person", "people", "shaxs", "шахс", "людей", "лиц ") {
		return "people_total"
	}
	if !pct && briefContains(text, "entit", "obyekt", "ob’yekt", "объект") {
		return "entities_total"
	}
	if !pct && briefContains(text, "event", "hodisa", "событи") && briefContains(text, "24", "last day", "sutka", "сутк") {
		return "events_24h"
	}
	return ""
}

var briefThreshold = regexp.MustCompile(`(?i)(>=|<=|≥|≤|at least|at most|kamida|ko‘pi bilan|ko'pi bilan|не менее|не более)\s*([0-9]+(?:[.,][0-9]+)?)\s*(%|percent|foiz|процент|ta\b|entities|people|organizations|relationships|evidence|events|tasks|obyekt|shaxs|tashkilot|dalil|hodisa|vazifa|объект|событи|задач)?`)
var briefNumberedLine = regexp.MustCompile(`^\d+[.)]`)

func briefTarget(text, metric string) (*float64, string) {
	hits := briefThreshold.FindAllStringSubmatch(text, -1)
	if len(hits) != 1 || metric == "" {
		return nil, "gte"
	}
	m := hits[0]
	isPct := briefContains(strings.ToLower(m[3]), "%", "percent", "foiz", "процент")
	if (briefMetrics[metric] == "percent") != isPct || m[3] == "" {
		return nil, "gte"
	}
	n, err := strconv.ParseFloat(strings.ReplaceAll(m[2], ",", "."), 64)
	if err != nil || n > 1e9 || (isPct && n > 100) {
		return nil, "gte"
	}
	op := "gte"
	if briefContains(strings.ToLower(m[1]), "<=", "≤", "at most", "bilan", "не более") {
		op = "lte"
	}
	return &n, op
}
func parseBrief(text string) ([]BriefRequirement, int, error) {
	if !validText(text, 32000) {
		return nil, 0, fmt.Errorf("%w: TZ must contain 1–32,000 characters", ErrInvalid)
	}
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	rows := []BriefRequirement{}
	seen := map[string]bool{}
	for line, raw := range strings.Split(text, "\n") {
		cleaned := strings.TrimSpace(raw)
		if len([]rune(cleaned)) < 8 || seen[cleaned] {
			continue
		}
		lower := strings.ToLower(cleaned)
		if suggestBriefMetric(cleaned) != "" || briefContains(lower, "kpi", "talab", "kerak", "lozim", "shart", "require", "must", "should", "требован", "должен", "необходимо") || strings.HasPrefix(cleaned, "-") || strings.HasPrefix(cleaned, "•") || briefNumberedLine.MatchString(cleaned) {
			seen[cleaned] = true
			if len([]rune(cleaned)) > 800 {
				return nil, 0, fmt.Errorf("%w: requirement at line %d exceeds 800 characters; split it into lines", ErrInvalid, line+1)
			}
			metric := suggestBriefMetric(cleaned)
			target, op := briefTarget(cleaned, metric)
			rows = append(rows, BriefRequirement{ID: fmt.Sprintf("req-%d", line+1), Text: cleaned, Line: line + 1, Metric: metric, Target: target, Operator: op})
		}
	}
	if len(rows) == 0 {
		return nil, 0, fmt.Errorf("%w: no requirement lines found; use separate numbered requirement lines", ErrInvalid)
	}
	return rows, 0, nil
}

func (s *Service) CreateBrief(ctx context.Context, id string, a Actor, in BriefInput) (*AnalyticsBrief, error) {
	c, err := s.access(ctx, id, a, true)
	if err != nil {
		return nil, err
	}
	if !validText(in.Title, 200) || in.AttachmentID == "" {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 95*time.Second)
	defer cancel()
	att, err := s.files.Get(ctx, attachments.SubjectCase, id, in.AttachmentID)
	if err != nil {
		return nil, err
	}
	if att.Size > 8<<20 {
		return nil, fmt.Errorf("%w: TZ file exceeds 8 MiB", ErrInvalid)
	}
	// Re-extract from the exact stored file rather than trusting a replaceable text cache.
	txt, err := s.files.ExtractText(ctx, attachments.SubjectCase, id, in.AttachmentID)
	if errors.Is(err, attachments.ErrTextExtractionUnavailable) {
		return nil, ErrBriefUnavailable
	}
	if err != nil {
		return nil, err
	}
	requirements, omitted, err := parseBrief(txt.Text)
	if err != nil {
		return nil, err
	}
	checksum := sha256.Sum256([]byte(txt.Text))
	now := time.Now().UTC()
	plan := &AnalyticsBrief{ID: uuid.NewString(), CaseID: id, Title: strings.TrimSpace(in.Title), Classification: c.Classification, AttachmentID: att.ID, Filename: att.Filename, FileSHA256: att.SHA256, TextSHA256: hex.EncodeToString(checksum[:]), Requirements: requirements, Omitted: omitted, Engine: "rules-v1", Revision: 1, CreatedBy: a.ID, UpdatedBy: a.ID, CreatedAt: now, UpdatedAt: now}
	_, err = s.db.Collection("case_analytics_briefs").InsertOne(ctx, plan)
	return plan, err
}
func (s *Service) Briefs(ctx context.Context, id string, a Actor) ([]AnalyticsBrief, error) {
	if _, err := s.access(ctx, id, a, false); err != nil {
		return nil, err
	}
	cur, err := s.db.Collection("case_analytics_briefs").Find(ctx, scoped(id, a), options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}, {Key: "_id", Value: 1}}).SetLimit(20))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	rows := []AnalyticsBrief{}
	err = cur.All(ctx, &rows)
	return rows, err
}
func (s *Service) brief(ctx context.Context, id, planID string, a Actor, write bool) (*AnalyticsBrief, error) {
	if _, err := s.access(ctx, id, a, write); err != nil {
		return nil, err
	}
	f := scoped(id, a)
	f["_id"] = planID
	var plan AnalyticsBrief
	err := s.db.Collection("case_analytics_briefs").FindOne(ctx, f).Decode(&plan)
	return &plan, err
}
func (s *Service) UpdateBrief(ctx context.Context, id, planID string, a Actor, in BriefUpdate) (*AnalyticsBrief, error) {
	plan, err := s.brief(ctx, id, planID, a, true)
	if err != nil {
		return nil, err
	}
	if in.Revision != plan.Revision {
		return nil, ErrConflict
	}
	if len(in.Mappings) != len(plan.Requirements) {
		return nil, ErrInvalid
	}
	mappings := map[string]BriefMapping{}
	for _, row := range in.Mappings {
		minimum := float64(0)
		if _, exists := mappings[row.ID]; exists {
			return nil, ErrInvalid
		}
		if row.Metric != "" && briefMetrics[row.Metric] == "" {
			return nil, ErrInvalid
		}
		if row.Metric == "external" {
			source, e := s.analyticsSource(ctx, id, row.SourceID, a)
			if e != nil {
				return nil, e
			}
			if row.Target != nil && source.Unit == "percent" && *row.Target > 100 {
				return nil, ErrInvalid
			}
			if source.Unit == "number" {
				minimum = -1e9
			}
		} else if row.SourceID != "" {
			return nil, ErrInvalid
		}
		if row.Operator != "gte" && row.Operator != "lte" {
			return nil, ErrInvalid
		}
		if row.Target != nil && (row.Metric == "" || math.IsNaN(*row.Target) || math.IsInf(*row.Target, 0) || *row.Target < minimum || *row.Target > 1e9 || (briefMetrics[row.Metric] == "percent" && *row.Target > 100)) {
			return nil, ErrInvalid
		}
		mappings[row.ID] = row
	}
	for _, row := range plan.Requirements {
		if _, ok := mappings[row.ID]; !ok {
			return nil, ErrInvalid
		}
	}
	if err = s.archiveBrief(ctx, *plan); err != nil {
		return nil, err
	}
	for index, row := range plan.Requirements {
		mapping := mappings[row.ID]
		plan.Requirements[index].Metric = mapping.Metric
		plan.Requirements[index].Target = mapping.Target
		plan.Requirements[index].Operator = mapping.Operator
		plan.Requirements[index].SourceID = mapping.SourceID
	}
	plan.Revision++
	plan.Published = in.Published
	plan.UpdatedBy = a.ID
	plan.UpdatedAt = time.Now().UTC()
	f := scoped(id, a)
	f["_id"] = planID
	f["revision"] = in.Revision
	result, err := s.db.Collection("case_analytics_briefs").ReplaceOne(ctx, f, plan)
	if err != nil {
		return nil, err
	}
	if result.MatchedCount != 1 {
		return nil, ErrConflict
	}
	return plan, nil
}

func (h *Handler) CreateBrief(c *gin.Context) {
	var in BriefInput
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.CreateBrief(c.Request.Context(), c.Param("id"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) Briefs(c *gin.Context) {
	v, e := h.svc.Briefs(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) UpdateBrief(c *gin.Context) {
	var in BriefUpdate
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.UpdateBrief(c.Request.Context(), c.Param("id"), c.Param("briefId"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) LiveBrief(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	v, e := h.svc.LiveBrief(c.Request.Context(), c.Param("id"), c.Param("briefId"), actor(c))
	result(c, v, e)
}

// The catalogue is fixed: document text never becomes executable MongoDB queries.
func (s *Service) LiveBrief(ctx context.Context, id, planID string, a Actor) (*BriefLive, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	plan, err := s.brief(ctx, id, planID, a, false)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	out := &BriefLive{PlanID: plan.ID, Revision: plan.Revision, At: now, RefreshSeconds: 5, KPIs: []BriefKPI{}, EntityTypes: []BriefBucket{}, TaskStatuses: []BriefBucket{}, EventHours: []BriefBucket{}, Scope: "visible_case_records"}
	_, sourceErr := s.files.Get(ctx, attachments.SubjectCase, id, plan.AttachmentID)
	if sourceErr != nil && !errors.Is(sourceErr, mongo.ErrNoDocuments) {
		return nil, sourceErr
	}
	out.SourceAvailable = sourceErr == nil
	if !plan.Published {
		return out, nil
	}
	values, err := s.briefValues(ctx, id, a, now, out)
	if err != nil {
		return nil, err
	}
	out.Factors = map[string]float64{}
	for _, key := range []string{"factor_tasks_total", "factor_tasks_completed", "factor_evidence_assessed", "evidence_total", "entities_total", "people_total", "organizations_total", "relationships_total", "tasks_overdue", "events_24h"} {
		if value, ok := values[key]; ok {
			out.Factors[key] = value
		}
	}
	for _, req := range plan.Requirements {
		kpi := BriefKPI{BriefRequirement: req, Unit: briefMetrics[req.Metric], Status: "no_data"}
		if req.Metric == "external" {
			source, e := s.analyticsSource(ctx, id, req.SourceID, a)
			if errors.Is(e, mongo.ErrNoDocuments) {
				kpi.Reason = "source_missing"
			} else if e != nil {
				return nil, e
			} else {
				kpi.Unit = source.Unit
				kpi.ObservedAt = source.ObservedAt
				if source.Value == nil {
					kpi.Reason = "source_empty"
				} else if source.ObservedAt == nil || source.ObservedAt.Before(now.Add(-time.Duration(source.FreshnessMinutes)*time.Minute)) {
					kpi.Reason = "source_stale"
				} else {
					v := *source.Value
					kpi.Value = &v
					kpi.Status = "tracking"
				}
			}
		} else if req.Metric == "" {
			kpi.Reason = "unmapped"
		} else if value, ok := values[req.Metric]; ok {
			v := value
			kpi.Value = &v
			kpi.Status = "tracking"
		} else if out.Partial && (req.Metric == "events_24h" || req.Metric == "relationships_total") {
			kpi.Reason = "scope_limit"
		} else {
			kpi.Reason = "empty_denominator"
		}
		if kpi.Value != nil && req.Target != nil {
			kpi.Status = "met"
			if (req.Operator == "gte" && *kpi.Value < *req.Target) || (req.Operator == "lte" && *kpi.Value > *req.Target) {
				kpi.Status = "gap"
			}
		}
		out.KPIs = append(out.KPIs, kpi)
	}
	return out, nil
}
func (s *Service) briefValues(ctx context.Context, id string, a Actor, now time.Time, out *BriefLive) (map[string]float64, error) {
	values := map[string]float64{}
	clearance := bson.M{}
	if !a.Admin {
		clearance["entity.classification"] = bson.M{"$in": classification.AllowedLabels(a.Clearance)}
	}
	pipe := []bson.M{{"$match": bson.M{"case_id": id}}, {"$group": bson.M{"_id": "$entity_id"}}, {"$lookup": bson.M{"from": "entities", "localField": "_id", "foreignField": "_id", "as": "entity"}}, {"$unwind": "$entity"}, {"$match": clearance}, {"$facet": bson.M{"ids": bson.A{bson.M{"$limit": 5001}, bson.M{"$project": bson.M{"_id": 1}}}, "types": bson.A{bson.M{"$group": bson.M{"_id": bson.M{"$ifNull": bson.A{"$entity.type", "unknown"}}, "count": bson.M{"$sum": 1}}}, bson.M{"$sort": bson.M{"_id": 1}}}}}}
	cur, err := s.db.Collection("case_entities").Aggregate(ctx, pipe)
	if err != nil {
		return nil, err
	}
	var entityRows []struct {
		IDs []struct {
			ID string `bson:"_id"`
		} `bson:"ids"`
		Types []BriefBucket `bson:"types"`
	}
	err = cur.All(ctx, &entityRows)
	cur.Close(ctx)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	values["entities_total"] = 0
	values["people_total"] = 0
	values["organizations_total"] = 0
	if len(entityRows) > 0 {
		out.EntityTypes = entityRows[0].Types
		for _, row := range entityRows[0].IDs {
			ids = append(ids, row.ID)
		}
		for _, row := range out.EntityTypes {
			values["entities_total"] += float64(row.Count)
			if row.Label == "person" {
				values["people_total"] += float64(row.Count)
			}
			if row.Label == "organization" {
				values["organizations_total"] += float64(row.Count)
			}
		}
	}
	out.Partial = len(ids) > 5000
	evidenceFilter := scoped(id, a)
	n, err := s.db.Collection("case_evidence").CountDocuments(ctx, evidenceFilter)
	if err != nil {
		return nil, err
	}
	values["evidence_total"] = float64(n)
	values["factor_evidence_assessed"] = 0
	if n > 0 {
		evidenceFilter["reliability"] = bson.M{"$in": bson.A{"low", "medium", "high"}}
		assessed, e := s.db.Collection("case_evidence").CountDocuments(ctx, evidenceFilter)
		if e != nil {
			return nil, e
		}
		values["evidence_assessed_pct"] = 100 * float64(assessed) / float64(n)
		values["factor_evidence_assessed"] = float64(assessed)
	}
	tasks, err := s.db.Collection("case_work_items").Aggregate(ctx, []bson.M{{"$match": bson.M{"case_id": id}}, {"$group": bson.M{"_id": "$status", "count": bson.M{"$sum": 1}}}, {"$sort": bson.M{"_id": 1}}})
	if err != nil {
		return nil, err
	}
	err = tasks.All(ctx, &out.TaskStatuses)
	tasks.Close(ctx)
	if err != nil {
		return nil, err
	}
	var total, completed int64
	for _, row := range out.TaskStatuses {
		total += row.Count
		if row.Label == "completed" {
			completed = row.Count
		}
	}
	if total > 0 {
		values["tasks_completed_pct"] = 100 * float64(completed) / float64(total)
	}
	values["factor_tasks_total"] = float64(total)
	values["factor_tasks_completed"] = float64(completed)
	overdue, err := s.db.Collection("case_work_items").CountDocuments(ctx, bson.M{"case_id": id, "status": bson.M{"$ne": "completed"}, "due_at": bson.M{"$type": "date", "$lt": now}})
	if err != nil {
		return nil, err
	}
	values["tasks_overdue"] = float64(overdue)
	if !out.Partial {
		relationships, e := s.db.Collection("relationships").CountDocuments(ctx, bson.M{"entity_id_from": bson.M{"$in": ids}, "entity_id_to": bson.M{"$in": ids}})
		if e != nil {
			return nil, e
		}
		values["relationships_total"] = float64(relationships)
		eventFilter := bson.M{"entity_id": bson.M{"$in": ids}, "timestamp": bson.M{"$gte": now.Add(-24 * time.Hour), "$lte": now}}
		events, e := s.db.Collection("events").Aggregate(ctx, []bson.M{{"$match": eventFilter}, {"$group": bson.M{"_id": bson.M{"$dateToString": bson.M{"format": "%Y-%m-%dT%H:00:00Z", "date": "$timestamp", "timezone": "UTC"}}, "count": bson.M{"$sum": 1}}}, {"$sort": bson.M{"_id": 1}}})
		if e != nil {
			return nil, e
		}
		e = events.All(ctx, &out.EventHours)
		events.Close(ctx)
		if e != nil {
			return nil, e
		}
		values["events_24h"] = 0
		for _, row := range out.EventHours {
			values["events_24h"] += float64(row.Count)
		}
	}
	return values, nil
}
