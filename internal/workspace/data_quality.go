package workspace

import (
	"context"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/classification"
	"intelligence-platform/pkg/csvsafe"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type QualityIssue struct {
	Classification string           `json:"-"`
	Key            string           `json:"key"`
	Target         string           `json:"target"`
	Fingerprint    string           `json:"fingerprint"`
	Decision       *QualityDecision `json:"decision,omitempty"`
	Kind           string           `json:"kind"`
	ID             string           `json:"id"`
	Title          string           `json:"title"`
	Count          int              `json:"count"`
	IDs            []string         `json:"ids,omitempty"`
}
type DataQuality struct {
	Monitor             *QualityMonitor `json:"monitor,omitempty"`
	CanWrite            bool            `json:"can_write"`
	Participants        []Participant   `json:"participants"`
	At                  time.Time       `json:"at"`
	EntitiesScanned     int             `json:"entities_scanned"`
	EvidenceScanned     int             `json:"evidence_scanned"`
	SourcesScanned      int             `json:"sources_scanned"`
	MissingLabels       int             `json:"missing_labels"`
	DuplicateGroups     int             `json:"duplicate_groups"`
	UnassessedEvidence  int64           `json:"unassessed_evidence"`
	StaleSources        int             `json:"stale_sources"`
	MissingSources      int             `json:"missing_sources"`
	UnresolvedConflicts int             `json:"unresolved_conflicts"`
	Issues              []QualityIssue  `json:"issues"`
	Limited             bool            `json:"limited"`
}
type qualityEntity struct {
	Classification string `bson:"classification"`
	ID             string `bson:"_id"`
	Type           string `bson:"type"`
	Label          string `bson:"label"`
}

func entityQuality(rows []qualityEntity, out *DataQuality) {
	groups := map[string][]qualityEntity{}
	for _, r := range rows {
		label := strings.TrimSpace(r.Label)
		if label == "" {
			out.MissingLabels++
			out.Issues = append(out.Issues, QualityIssue{Kind: "missing_label", ID: r.ID, Title: r.Type, Count: 1, Classification: r.Classification})
			continue
		}
		key := r.Type + ":" + normalizedClaim(label)
		groups[key] = append(groups[key], r)
	}
	keys := []string{}
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		g := groups[key]
		if len(g) < 2 {
			continue
		}
		out.DuplicateGroups++
		if len(g) > 20 {
			out.Limited = true
		}
		ids := []string{}
		for _, r := range g {
			if len(ids) < 20 {
				ids = append(ids, r.ID)
			}
		}
		label := g[0].Classification
		for _, r := range g {
			label = higherClassification(label, r.Classification)
		}
		out.Issues = append(out.Issues, QualityIssue{Kind: "duplicate_candidate", ID: g[0].ID, Title: g[0].Label, Count: len(g), IDs: ids, Classification: label})
	}
}
func (s *Service) DataQuality(ctx context.Context, id string, a Actor) (*DataQuality, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	caseData, e := s.access(ctx, id, a, false)
	if e != nil {
		return nil, e
	}
	if e := s.analyticsPermission(ctx, a); e != nil {
		return nil, e
	}
	out := &DataQuality{At: time.Now().UTC(), Issues: []QualityIssue{}}
	match := bson.M{}
	if !a.Admin {
		match["entity.classification"] = bson.M{"$in": classification.AllowedLabels(a.Clearance)}
	}
	label := bson.M{"$convert": bson.M{"input": bson.M{"$ifNull": bson.A{"$entity.properties.name", "$entity.properties.label"}}, "to": "string", "onError": "", "onNull": ""}}
	pipe := []bson.M{{"$match": bson.M{"case_id": id}}, {"$group": bson.M{"_id": "$entity_id"}}, {"$lookup": bson.M{"from": "entities", "localField": "_id", "foreignField": "_id", "as": "entity"}}, {"$unwind": "$entity"}, {"$match": match}, {"$sort": bson.D{{Key: "_id", Value: 1}}}, {"$limit": 2001}, {"$project": bson.M{"_id": 1, "type": "$entity.type", "label": label, "classification": "$entity.classification"}}}
	cur, e := s.db.Collection("case_entities").Aggregate(ctx, pipe)
	if e != nil {
		return nil, e
	}
	defer cur.Close(ctx)
	entities := []qualityEntity{}
	if e = cur.All(ctx, &entities); e != nil {
		return nil, e
	}
	if len(entities) > 2000 {
		entities = entities[:2000]
		out.Limited = true
	}
	out.EntitiesScanned = len(entities)
	entityQuality(entities, out)
	allowed := map[string]bool{}
	for _, r := range entities {
		allowed[r.ID] = true
	}
	f := scoped(id, a)
	cur, e = s.db.Collection("case_evidence").Find(ctx, f, options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}, {Key: "_id", Value: 1}}).SetLimit(501))
	if e != nil {
		return nil, e
	}
	defer cur.Close(ctx)
	evidence := []Evidence{}
	if e = cur.All(ctx, &evidence); e != nil {
		return nil, e
	}
	if len(evidence) > 500 {
		evidence = evidence[:500]
		out.Limited = true
	}
	out.EvidenceScanned = len(evidence)
	for _, ev := range evidence {
		if ev.Reliability != "low" && ev.Reliability != "medium" && ev.Reliability != "high" || ev.Assessment == "disputed" {
			out.Issues = append(out.Issues, QualityIssue{Kind: "unassessed_evidence", ID: ev.ID, Target: ev.ID, Title: ev.Title, Count: 1, Classification: ev.Classification})
		}
	}
	uf := scoped(id, a)
	uf["$or"] = bson.A{bson.M{"reliability": bson.M{"$nin": bson.A{"low", "medium", "high"}}}, bson.M{"assessment": "disputed"}}
	out.UnassessedEvidence, e = s.db.Collection("case_evidence").CountDocuments(ctx, uf)
	if e != nil {
		return nil, e
	}
	conflicts, cut, _ := detectConflicts(evidence, allowed)
	out.Limited = out.Limited || cut
	reviewIDs := []string{}
	for _, c := range conflicts {
		reviewIDs = append(reviewIDs, id+":"+c.ID)
	}
	rf := scoped(id, a)
	rf["_id"] = bson.M{"$in": reviewIDs}
	cur, e = s.db.Collection("case_conflict_reviews").Find(ctx, rf, options.Find().SetProjection(bson.M{"history": 0}))
	if e != nil {
		return nil, e
	}
	defer cur.Close(ctx)
	reviews := []ConflictReview{}
	if e = cur.All(ctx, &reviews); e != nil {
		return nil, e
	}
	byID := map[string]ConflictReview{}
	for _, r := range reviews {
		byID[r.ID] = r
	}
	for _, c := range conflicts {
		r, ok := byID[id+":"+c.ID]
		if ok && r.Fingerprint == c.Fingerprint && (r.Status == "resolved" || r.Status == "dismissed") {
			continue
		}
		out.UnresolvedConflicts++
		out.Issues = append(out.Issues, QualityIssue{Kind: "claim_conflict", ID: c.EntityID, Target: c.ID, Title: c.Field, Count: 2, Classification: c.classification, Fingerprint: c.Fingerprint})
	}
	cur, e = s.db.Collection("case_analytics_sources").Find(ctx, scoped(id, a), options.Find().SetSort(bson.D{{Key: "_id", Value: 1}}).SetLimit(201))
	if e != nil {
		return nil, e
	}
	defer cur.Close(ctx)
	sources := []AnalyticsSource{}
	if e = cur.All(ctx, &sources); e != nil {
		return nil, e
	}
	if len(sources) > 200 {
		sources = sources[:200]
		out.Limited = true
	}
	out.SourcesScanned = len(sources)
	for _, r := range sources {
		kind := ""
		if r.Value == nil || r.ObservedAt == nil {
			out.MissingSources++
			kind = "missing_source_value"
		} else if r.FreshnessMinutes < 1 || r.ObservedAt.Before(out.At.Add(-time.Duration(r.FreshnessMinutes)*time.Minute)) {
			out.StaleSources++
			kind = "stale_source"
		}
		if kind != "" {
			out.Issues = append(out.Issues, QualityIssue{Kind: kind, ID: r.ID, Title: r.Name, Count: 1, Classification: r.Classification})
		}
	}
	if len(out.Issues) > 40 {
		out.Issues = out.Issues[:40]
		out.Limited = true
	}
	for i := range out.Issues {
		r := &out.Issues[i]
		r.Classification = higherClassification(caseData.Classification, r.Classification)
		if r.Target == "" {
			r.Target = r.ID
		}
		r.Key = digest([]any{r.Kind, r.Target})
		if r.Fingerprint == "" {
			r.Fingerprint = digest([]any{r.Kind, r.Target, r.Title, r.Count, r.IDs})
		}
	}
	return out, nil
}
func (h *Handler) DataQuality(c *gin.Context) {
	v, e := h.svc.QualityPanel(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) ExportDataQualityCSV(c *gin.Context) {
	q, err := h.svc.QualityPanel(c.Request.Context(), c.Param("id"), actor(c))
	if err != nil {
		result(c, nil, err)
		return
	}
	names := map[string]string{}
	for _, p := range q.Participants {
		names[p.ID] = p.Name
	}
	c.Header("Content-Disposition", "attachment; filename=case-data-quality.csv")
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Type", "text/csv; charset=utf-8")
	w := csvsafe.NewWriter(c.Writer)
	defer w.Flush()
	_ = w.Write([]string{"Kind", "Target ID", "Title", "Count", "Status", "Assignee", "Notes", "Updated At"})
	for _, issue := range q.Issues {
		status := "open"
		assignee, notes, updatedAt := "", "", ""
		if issue.Decision != nil {
			status = issue.Decision.Status
			if name := names[issue.Decision.AssigneeID]; name != "" {
				assignee = name
			} else {
				assignee = issue.Decision.AssigneeID
			}
			notes = issue.Decision.Notes
			if !issue.Decision.UpdatedAt.IsZero() {
				updatedAt = issue.Decision.UpdatedAt.UTC().Format(time.RFC3339)
			}
		}
		target := issue.Target
		if target == "" {
			target = issue.ID
		}
		_ = w.Write([]string{
			issue.Kind,
			target,
			issue.Title,
			strconv.Itoa(issue.Count),
			status,
			assignee,
			notes,
			updatedAt,
		})
	}
	c.Status(http.StatusOK)
}

