package workspace

import (
	"context"
	"errors"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"strings"
	"time"
)

type QualityDecision struct {
	ID             string    `json:"-" bson:"_id"`
	CaseID         string    `json:"-" bson:"case_id"`
	Classification string    `json:"-" bson:"classification"`
	Key            string    `json:"key" bson:"key"`
	Fingerprint    string    `json:"fingerprint" bson:"fingerprint"`
	Version        int       `json:"version" bson:"version"`
	Status         string    `json:"status" bson:"status"`
	AssigneeID     string    `json:"assignee_id" bson:"assignee_id"`
	Notes          string    `json:"notes" bson:"notes"`
	UpdatedBy      string    `json:"updated_by" bson:"updated_by"`
	UpdatedAt      time.Time `json:"updated_at" bson:"updated_at"`
}
type QualityDecisionInput struct {
	Version     int    `json:"version"`
	Fingerprint string `json:"fingerprint"`
	Status      string `json:"status"`
	AssigneeID  string `json:"assignee_id"`
	Notes       string `json:"notes"`
}
type QualityMonitor struct {
	ID              string     `json:"-" bson:"_id"`
	CaseID          string     `json:"-" bson:"case_id"`
	UserID          string     `json:"-" bson:"user_id"`
	Scope           string     `json:"-" bson:"scope"`
	Enabled         bool       `json:"enabled" bson:"enabled"`
	IntervalMinutes int        `json:"interval_minutes" bson:"interval_minutes"`
	NextAt          time.Time  `json:"next_at" bson:"next_at"`
	LastAt          *time.Time `json:"last_at,omitempty" bson:"last_at,omitempty"`
	LastChangedAt   *time.Time `json:"last_changed_at,omitempty" bson:"last_changed_at,omitempty"`
	Error           string     `json:"error,omitempty" bson:"error"`
	Fingerprint     string     `json:"-" bson:"fingerprint"`
	Lease           string     `json:"-" bson:"lease"`
}

func (s *Service) qualityMonitor(ctx context.Context, id string, a Actor) (*QualityMonitor, error) {
	m := &QualityMonitor{ID: notificationID("quality", id, a.ID), CaseID: id, UserID: a.ID, IntervalMinutes: 1}
	e := s.db.Collection("case_quality_monitors").FindOne(ctx, bson.M{"_id": m.ID}).Decode(m)
	if errors.Is(e, mongo.ErrNoDocuments) {
		e = nil
	}
	return m, e
}
func (s *Service) QualityPanel(ctx context.Context, id string, a Actor) (*DataQuality, error) {
	// Always re-scan with current permissions rather than expose cached private records.
	q, e := s.DataQuality(ctx, id, a)
	if e != nil {
		return nil, e
	}
	c, e := s.Context(ctx, id, a)
	if e != nil {
		return nil, e
	}
	q.CanWrite = c.CanWrite
	q.Participants = c.Participants
	q.Monitor, e = s.qualityMonitor(ctx, id, a)
	if e != nil {
		return nil, e
	}
	keys := []string{}
	for _, r := range q.Issues {
		keys = append(keys, id+":"+r.Key)
	}
	f := scoped(id, a)
	f["_id"] = bson.M{"$in": keys}
	cur, e := s.db.Collection("case_quality_decisions").Find(ctx, f)
	if e != nil {
		return nil, e
	}
	defer cur.Close(ctx)
	rows := []QualityDecision{}
	if e = cur.All(ctx, &rows); e != nil {
		return nil, e
	}
	byKey := map[string]QualityDecision{}
	for _, r := range rows {
		byKey[r.Key] = r
	}
	for i := range q.Issues {
		issue := &q.Issues[i]
		if d, ok := byKey[issue.Key]; ok {
			if d.Fingerprint != issue.Fingerprint {
				d.Status = "open"
				d.Notes = ""
				d.AssigneeID = ""
			}
			issue.Decision = &d
		}
	}
	return q, nil
}
func (s *Service) SaveQualityDecision(ctx context.Context, id, key string, a Actor, in QualityDecisionInput) (*QualityDecision, error) {
	if _, e := s.access(ctx, id, a, true); e != nil {
		return nil, e
	}
	if in.Version < 0 || len([]rune(in.Notes)) > 2000 || (in.Status != "open" && in.Status != "in_progress" && in.Status != "resolved") || (in.Status == "resolved" && strings.TrimSpace(in.Notes) == "") {
		return nil, ErrInvalid
	}
	q, e := s.DataQuality(ctx, id, a)
	if e != nil {
		return nil, e
	}
	var issue *QualityIssue
	for i := range q.Issues {
		if q.Issues[i].Key == key {
			issue = &q.Issues[i]
		}
	}
	if issue == nil {
		return nil, mongo.ErrNoDocuments
	}
	if issue.Fingerprint != in.Fingerprint {
		return nil, ErrConflict
	}
	c, e := s.Context(ctx, id, a)
	if e != nil {
		return nil, e
	}
	if in.AssigneeID != "" {
		ok := false
		for _, p := range c.Participants {
			if p.ID == in.AssigneeID {
				ok = true
			}
		}
		if !ok {
			return nil, ErrInvalid
		}
	}
	current := QualityDecision{}
	e = s.db.Collection("case_quality_decisions").FindOne(ctx, bson.M{"_id": id + ":" + key}).Decode(&current)
	exists := e == nil
	if e != nil && !errors.Is(e, mongo.ErrNoDocuments) {
		return nil, e
	}
	if exists && !visible(current.Classification, a) {
		return nil, mongo.ErrNoDocuments
	}
	if current.Version != in.Version {
		return nil, ErrConflict
	}
	d := &QualityDecision{ID: id + ":" + key, CaseID: id, Key: key, Fingerprint: in.Fingerprint, Classification: higherClassification(issue.Classification, current.Classification), Version: in.Version + 1, Status: in.Status, AssigneeID: in.AssigneeID, Notes: strings.TrimSpace(in.Notes), UpdatedBy: a.ID, UpdatedAt: time.Now().UTC()}
	if !exists {
		_, e = s.db.Collection("case_quality_decisions").InsertOne(ctx, d)
		if mongo.IsDuplicateKeyError(e) {
			e = ErrConflict
		}
	} else {
		var result *mongo.UpdateResult
		result, e = s.db.Collection("case_quality_decisions").ReplaceOne(ctx, bson.M{"_id": d.ID, "version": in.Version}, d)
		if e == nil && result.MatchedCount != 1 {
			e = ErrConflict
		}
	}
	return d, e
}
func (s *Service) SaveQualityMonitor(ctx context.Context, id string, a Actor, enabled bool, minutes int) (*QualityMonitor, error) {
	if _, e := s.access(ctx, id, a, false); e != nil {
		return nil, e
	}
	if e := s.analyticsPermission(ctx, a); e != nil {
		return nil, e
	}
	if minutes < 1 || minutes > 60 {
		return nil, ErrInvalid
	}
	key := notificationID("quality", id, a.ID)
	_, e := s.db.Collection("case_quality_monitors").UpdateOne(ctx, bson.M{"_id": key}, bson.M{"$set": bson.M{"case_id": id, "user_id": a.ID, "scope": analyticsScope(a), "enabled": enabled, "interval_minutes": minutes, "next_at": time.Now().UTC(), "lease": "", "error": ""}}, options.Update().SetUpsert(true))
	if e != nil {
		return nil, e
	}
	return s.qualityMonitor(ctx, id, a)
}
func (s *Service) sweepQualityMonitors(ctx context.Context, now time.Time) {
	for i := 0; i < 10 && ctx.Err() == nil; i++ {
		m := QualityMonitor{}
		token := uuid.NewString()
		e := s.db.Collection("case_quality_monitors").FindOneAndUpdate(ctx, bson.M{"enabled": true, "next_at": bson.M{"$lte": now}}, bson.M{"$set": bson.M{"lease": token, "next_at": now.Add(2 * time.Minute)}}, options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&m)
		if errors.Is(e, mongo.ErrNoDocuments) {
			return
		}
		if e != nil {
			return
		}
		a, e := s.recipient(ctx, m.UserID)
		if e == nil && analyticsScope(a) != m.Scope {
			e = ErrForbidden
		}
		var q *DataQuality
		if e == nil {
			q, e = s.DataQuality(ctx, m.CaseID, a)
		}
		update := bson.M{"next_at": now.Add(time.Duration(m.IntervalMinutes) * time.Minute)}
		if e != nil {
			update["error"] = "Scan unavailable; check current access."
			if errors.Is(e, ErrForbidden) || errors.Is(e, mongo.ErrNoDocuments) {
				update["enabled"] = false
			}
		} else {
			fingerprints := []string{}
			for _, r := range q.Issues {
				fingerprints = append(fingerprints, r.Key+":"+r.Fingerprint)
			}
			fingerprint := digest(fingerprints)
			update["last_at"] = now
			update["error"] = ""
			update["fingerprint"] = fingerprint
			if m.Fingerprint != fingerprint {
				update["last_changed_at"] = now
			}
		}
		_, _ = s.db.Collection("case_quality_monitors").UpdateOne(ctx, bson.M{"_id": m.ID, "lease": token}, bson.M{"$set": update})
	}
}
func (s *Service) runQualityMonitors(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		run, cancel := context.WithTimeout(ctx, 45*time.Second)
		s.sweepQualityMonitors(run, time.Now().UTC())
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (h *Handler) SaveQualityDecision(c *gin.Context) {
	var in QualityDecisionInput
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.SaveQualityDecision(c.Request.Context(), c.Param("id"), c.Param("issueId"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) SaveQualityMonitor(c *gin.Context) {
	var in struct {
		Enabled  bool `json:"enabled"`
		Interval int  `json:"interval_minutes"`
	}
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.SaveQualityMonitor(c.Request.Context(), c.Param("id"), actor(c), in.Enabled, in.Interval)
	result(c, v, e)
}
