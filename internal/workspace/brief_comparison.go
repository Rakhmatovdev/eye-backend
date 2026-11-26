package workspace

import (
	"context"
	"errors"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/classification"
	"strconv"
	"time"
)

type ComparisonPeriod struct {
	Start    time.Time              `json:"start"`
	End      time.Time              `json:"end"`
	Samples  int64                  `json:"samples"`
	SampleID string                 `json:"sample_id,omitempty"`
	SampleAt *time.Time             `json:"sample_at,omitempty"`
	Point    *AnalyticsHistoryPoint `json:"-"`
}
type KPIComparison struct {
	RequirementID   string   `json:"requirement_id"`
	Text            string   `json:"text"`
	Metric          string   `json:"metric"`
	Unit            string   `json:"unit"`
	Before          *float64 `json:"before"`
	After           *float64 `json:"after"`
	Delta           *float64 `json:"delta"`
	RelativePercent *float64 `json:"relative_percent"`
	DeltaUnit       string   `json:"delta_unit"`
	State           string   `json:"state"`
	BeforeStatus    string   `json:"before_status"`
	AfterStatus     string   `json:"after_status"`
}
type BriefComparison struct {
	Revision int              `json:"revision"`
	Days     int              `json:"days"`
	At       time.Time        `json:"at"`
	Before   ComparisonPeriod `json:"before"`
	After    ComparisonPeriod `json:"after"`
	Rows     []KPIComparison  `json:"rows"`
}
type ExplanationFactor struct {
	Key    string  `json:"key"`
	Before float64 `json:"before"`
	After  float64 `json:"after"`
	Delta  float64 `json:"delta"`
}
type ExplanationRecord struct {
	ID         string     `json:"id" bson:"id"`
	Kind       string     `json:"kind" bson:"kind"`
	Title      string     `json:"title" bson:"title"`
	Action     string     `json:"action" bson:"action"`
	At         time.Time  `json:"at" bson:"at"`
	Value      *float64   `json:"value,omitempty" bson:"value,omitempty"`
	ObservedAt *time.Time `json:"observed_at,omitempty" bson:"observed_at,omitempty"`
}
type BriefExplanation struct {
	Comparison         KPIComparison       `json:"comparison"`
	BeforeAt           time.Time           `json:"before_at"`
	AfterAt            time.Time           `json:"after_at"`
	Mechanism          string              `json:"mechanism"`
	Factors            []ExplanationFactor `json:"factors"`
	Records            []ExplanationRecord `json:"records"`
	Limited            bool                `json:"limited"`
	CausalityConfirmed bool                `json:"causality_confirmed"`
	LegacyFactors      bool                `json:"legacy_factors"`
}

func pointKPI(point *AnalyticsHistoryPoint, id string) *BriefKPI {
	if point == nil {
		return nil
	}
	for _, k := range point.KPIs {
		if k.ID == id {
			row := k
			return &row
		}
	}
	return nil
}
func compareKPI(req BriefRequirement, before, after *AnalyticsHistoryPoint) KPIComparison {
	row := KPIComparison{RequirementID: req.ID, Text: req.Text, Metric: req.Metric, State: "no_data", BeforeStatus: "no_data", AfterStatus: "no_data"}
	b, c := pointKPI(before, req.ID), pointKPI(after, req.ID)
	if b != nil {
		row.Before = b.Value
		row.Unit = b.Unit
		row.BeforeStatus = b.Status
	}
	if c != nil {
		row.After = c.Value
		row.Unit = c.Unit
		row.AfterStatus = c.Status
	}
	if b == nil || c == nil || b.Value == nil || c.Value == nil {
		return row
	}
	if b.Metric != c.Metric || b.SourceID != c.SourceID || b.Unit != c.Unit {
		row.State = "not_comparable"
		return row
	}
	delta := *c.Value - *b.Value
	row.Delta = &delta
	row.DeltaUnit = c.Unit
	if c.Unit == "percent" {
		row.DeltaUnit = "percentage_points"
	}
	if *b.Value > 0 {
		relative := 100 * delta / (*b.Value)
		row.RelativePercent = &relative
	}
	row.State = "same"
	if delta > 0 {
		row.State = "up"
	} else if delta < 0 {
		row.State = "down"
	}
	return row
}
func (s *Service) comparisonPeriod(ctx context.Context, id string, plan *AnalyticsBrief, a Actor, start, end time.Time) (ComparisonPeriod, error) {
	period := ComparisonPeriod{Start: start, End: end}
	f := bson.M{"case_id": id, "plan_id": plan.ID, "revision": plan.Revision, "user_id": a.ID, "scope": analyticsScope(a), "at": bson.M{"$gte": start, "$lt": end}}
	n, err := s.db.Collection("case_analytics_history").CountDocuments(ctx, f)
	if err != nil {
		return period, err
	}
	period.Samples = n
	if n == 0 {
		return period, nil
	}
	var point AnalyticsHistoryPoint
	err = s.db.Collection("case_analytics_history").FindOne(ctx, f, options.FindOne().SetSort(bson.D{{Key: "at", Value: -1}, {Key: "_id", Value: 1}})).Decode(&point)
	if err != nil {
		return period, err
	}
	period.SampleID = point.ID
	period.SampleAt = &point.At
	period.Point = &point
	return period, nil
}
func (s *Service) CompareBrief(ctx context.Context, id, planID string, a Actor, days int) (*BriefComparison, error) {
	if days != 1 && days != 7 && days != 30 {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	plan, err := s.brief(ctx, id, planID, a, false)
	if err != nil {
		return nil, err
	}
	if err = s.analyticsPermission(ctx, a); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	middle := now.Add(-time.Duration(days) * 24 * time.Hour)
	start := middle.Add(-time.Duration(days) * 24 * time.Hour)
	before, err := s.comparisonPeriod(ctx, id, plan, a, start, middle)
	if err != nil {
		return nil, err
	}
	after, err := s.comparisonPeriod(ctx, id, plan, a, middle, now)
	if err != nil {
		return nil, err
	}
	out := &BriefComparison{Revision: plan.Revision, Days: days, At: now, Before: before, After: after, Rows: []KPIComparison{}}
	for _, req := range plan.Requirements {
		out.Rows = append(out.Rows, compareKPI(req, before.Point, after.Point))
	}
	return out, nil
}
func (s *Service) explanationPoint(ctx context.Context, id string, plan *AnalyticsBrief, a Actor, pointID string) (*AnalyticsHistoryPoint, error) {
	var point AnalyticsHistoryPoint
	err := s.db.Collection("case_analytics_history").FindOne(ctx, bson.M{"_id": pointID, "case_id": id, "plan_id": plan.ID, "revision": plan.Revision, "user_id": a.ID, "scope": analyticsScope(a), "at": bson.M{"$gte": time.Now().UTC().Add(-90 * 24 * time.Hour), "$lte": time.Now().UTC()}}).Decode(&point)
	return &point, err
}
func (s *Service) ExplainBrief(ctx context.Context, id, planID, reqID, beforeID, afterID string, a Actor) (*BriefExplanation, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	plan, err := s.brief(ctx, id, planID, a, false)
	if err != nil {
		return nil, err
	}
	if err = s.analyticsPermission(ctx, a); err != nil {
		return nil, err
	}
	if !knownRequirement(plan, reqID) || beforeID == "" || afterID == "" {
		return nil, ErrInvalid
	}
	before, err := s.explanationPoint(ctx, id, plan, a, beforeID)
	if err != nil {
		return nil, err
	}
	after, err := s.explanationPoint(ctx, id, plan, a, afterID)
	if err != nil {
		return nil, err
	}
	if !after.At.After(before.At) || after.At.Sub(before.At) > 60*24*time.Hour {
		return nil, ErrInvalid
	}
	req := BriefRequirement{}
	for _, r := range plan.Requirements {
		if r.ID == reqID {
			req = r
		}
	}
	out := &BriefExplanation{Comparison: compareKPI(req, before, after), BeforeAt: before.At, AfterAt: after.At, Mechanism: "snapshot_change", Factors: []ExplanationFactor{}, Records: []ExplanationRecord{}}
	keys := []string{req.Metric}
	switch req.Metric {
	case "tasks_completed_pct":
		out.Mechanism = "ratio_change"
		keys = []string{"factor_tasks_completed", "factor_tasks_total"}
	case "evidence_assessed_pct":
		out.Mechanism = "ratio_change"
		keys = []string{"factor_evidence_assessed", "evidence_total"}
	case "events_24h":
		out.Mechanism = "rolling_window"
	case "tasks_overdue":
		out.Mechanism = "deadline_and_status"
	case "external":
		out.Mechanism = "external_observation"
		keys = nil
	}
	for _, key := range keys {
		b, bok := before.Factors[key]
		c, cok := after.Factors[key]
		if bok && cok {
			out.Factors = append(out.Factors, ExplanationFactor{key, b, c, c - b})
		} else {
			out.LegacyFactors = true
		}
	}
	err = s.explanationRecords(ctx, id, a, req, before.At, after.At, out)
	return out, err
}
func (s *Service) explanationRows(ctx context.Context, collection string, pipe []bson.M, out *BriefExplanation) error {
	pipe = append(pipe, bson.M{"$sort": bson.D{{Key: "at", Value: -1}, {Key: "id", Value: 1}}}, bson.M{"$limit": 31})
	cur, err := s.db.Collection(collection).Aggregate(ctx, pipe)
	if err != nil {
		return err
	}
	defer cur.Close(ctx)
	rows := []ExplanationRecord{}
	if err = cur.All(ctx, &rows); err != nil {
		return err
	}
	if len(rows) > 30 {
		rows = rows[:30]
		out.Limited = true
	}
	out.Records = rows
	return nil
}
func (s *Service) explanationIDs(ctx context.Context, id string, a Actor) ([]string, bool, error) {
	match := bson.M{}
	if !a.Admin {
		match["entity.classification"] = bson.M{"$in": classification.AllowedLabels(a.Clearance)}
	}
	pipe := []bson.M{{"$match": bson.M{"case_id": id}}, {"$group": bson.M{"_id": "$entity_id"}}, {"$lookup": bson.M{"from": "entities", "localField": "_id", "foreignField": "_id", "as": "entity"}}, {"$unwind": "$entity"}, {"$match": match}, {"$limit": 5001}, {"$project": bson.M{"_id": 1}}}
	cur, err := s.db.Collection("case_entities").Aggregate(ctx, pipe)
	if err != nil {
		return nil, false, err
	}
	defer cur.Close(ctx)
	var rows []struct {
		ID string `bson:"_id"`
	}
	err = cur.All(ctx, &rows)
	if err != nil {
		return nil, false, err
	}
	if len(rows) > 5000 {
		return nil, true, nil
	}
	ids := []string{}
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	return ids, false, nil
}
func (s *Service) explanationRecords(ctx context.Context, id string, a Actor, req BriefRequirement, start, end time.Time, out *BriefExplanation) error {
	date := bson.M{"$gt": start, "$lte": end}
	project := func(kind, at, title, action string) bson.M {
		return bson.M{"$project": bson.M{"_id": 0, "id": "$_id", "kind": bson.M{"$literal": kind}, "at": at, "title": title, "action": bson.M{"$literal": action}}}
	}
	switch req.Metric {
	case "tasks_completed_pct", "tasks_overdue":
		return s.explanationRows(ctx, "case_work_items", []bson.M{{"$match": bson.M{"case_id": id, "history": bson.M{"$elemMatch": bson.M{"at": date}}}}, {"$unwind": "$history"}, {"$match": bson.M{"history.at": date}}, {"$project": bson.M{"_id": 0, "id": "$_id", "kind": bson.M{"$literal": "task"}, "at": "$history.at", "title": "$title", "action": "$history.action"}}}, out)
	case "evidence_total", "evidence_assessed_pct":
		f := scoped(id, a)
		f["created_at"] = date
		return s.explanationRows(ctx, "case_evidence", []bson.M{{"$match": f}, project("evidence", "$created_at", "$title", "created")}, out)
	case "entities_total", "people_total", "organizations_total":
		match := bson.M{}
		if !a.Admin {
			match["entity.classification"] = bson.M{"$in": classification.AllowedLabels(a.Clearance)}
		}
		if req.Metric == "people_total" {
			match["entity.type"] = "person"
		}
		if req.Metric == "organizations_total" {
			match["entity.type"] = "organization"
		}
		title := bson.M{"$convert": bson.M{"input": bson.M{"$ifNull": bson.A{"$entity.properties.name", bson.M{"$ifNull": bson.A{"$entity.properties.label", "$entity.type"}}}}, "to": "string", "onError": "$entity.type", "onNull": "$entity.type"}}
		return s.explanationRows(ctx, "case_entities", []bson.M{{"$match": bson.M{"case_id": id, "created_at": date}}, {"$lookup": bson.M{"from": "entities", "localField": "entity_id", "foreignField": "_id", "as": "entity"}}, {"$unwind": "$entity"}, {"$match": match}, {"$project": bson.M{"_id": 0, "id": "$entity._id", "kind": bson.M{"$literal": "entity"}, "at": "$created_at", "title": title, "action": bson.M{"$literal": "linked"}}}}, out)
	case "external":
		_, err := s.analyticsSource(ctx, id, req.SourceID, a)
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil
		}
		if err != nil {
			return err
		}
		return s.explanationRows(ctx, "case_analytics_observations", []bson.M{{"$match": bson.M{"case_id": id, "source_id": req.SourceID, "imported_at": date}}, {"$project": bson.M{"_id": 0, "id": "$_id", "kind": bson.M{"$literal": "source"}, "title": bson.M{"$literal": "External observation"}, "at": "$imported_at", "observed_at": "$observed_at", "value": "$value", "action": bson.M{"$literal": "observed"}}}}, out)
	case "relationships_total", "events_24h":
		ids, limited, err := s.explanationIDs(ctx, id, a)
		if err != nil {
			return err
		}
		if limited {
			out.Limited = true
			return nil
		}
		if req.Metric == "relationships_total" {
			return s.explanationRows(ctx, "relationships", []bson.M{{"$match": bson.M{"entity_id_from": bson.M{"$in": ids}, "entity_id_to": bson.M{"$in": ids}, "created_at": date}}, project("relationship", "$created_at", "$type", "created")}, out)
		}
		return s.explanationRows(ctx, "events", []bson.M{{"$match": bson.M{"entity_id": bson.M{"$in": ids}, "timestamp": date}}, project("event", "$timestamp", "$title", "event_time")}, out)
	}
	return nil
}
func (h *Handler) CompareBrief(c *gin.Context) {
	days, e := strconv.Atoi(c.DefaultQuery("days", "1"))
	if e != nil {
		result(c, nil, ErrInvalid)
		return
	}
	v, e := h.svc.CompareBrief(c.Request.Context(), c.Param("id"), c.Param("briefId"), actor(c), days)
	result(c, v, e)
}
func (h *Handler) ExplainBrief(c *gin.Context) {
	v, e := h.svc.ExplainBrief(c.Request.Context(), c.Param("id"), c.Param("briefId"), c.Param("requirementId"), c.Query("before_id"), c.Query("after_id"), actor(c))
	result(c, v, e)
}
