package workspace

import (
	"context"
	"fmt"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/workflow"
	"strings"
	"time"
)

type DeadlinePolicy struct {
	CaseID             string     `json:"-" bson:"_id"`
	DueAt              *time.Time `json:"due_at" bson:"due_at"`
	EscalateAfterHours int        `json:"escalate_after_hours" bson:"escalate_after_hours"`
	Enabled            bool       `json:"enabled" bson:"enabled"`
	UpdatedBy          string     `json:"updated_by" bson:"updated_by"`
}

func (s *Service) Deadline(ctx context.Context, id string, a Actor) (*DeadlinePolicy, error) {
	if _, e := s.access(ctx, id, a, false); e != nil {
		return nil, e
	}
	v := &DeadlinePolicy{CaseID: id, EscalateAfterHours: 24}
	e := s.db.Collection("case_deadlines").FindOne(ctx, bson.M{"_id": id}).Decode(v)
	if e == mongo.ErrNoDocuments {
		e = nil
	}
	return v, e
}
func (s *Service) SaveDeadline(ctx context.Context, id string, a Actor, in DeadlinePolicy) (*DeadlinePolicy, error) {
	if _, e := s.access(ctx, id, a, true); e != nil {
		return nil, e
	}
	if in.EscalateAfterHours < 1 || in.EscalateAfterHours > 720 || in.Enabled && in.DueAt == nil {
		return nil, ErrInvalid
	}
	if in.DueAt != nil {
		v := in.DueAt.UTC().Truncate(time.Millisecond)
		in.DueAt = &v
	}
	in.CaseID = id
	in.UpdatedBy = a.ID
	_, e := s.db.Collection("case_deadlines").ReplaceOne(ctx, bson.M{"_id": id}, in, options.Replace().SetUpsert(true))
	return &in, e
}
func (s *Service) sweepEscalations(ctx context.Context, now time.Time) error {
	cur, e := s.db.Collection("case_deadlines").Find(ctx, bson.M{"enabled": true})
	if e != nil {
		return e
	}
	defer cur.Close(ctx)
	for cur.Next(ctx) {
		var policy DeadlinePolicy
		if e = cur.Decode(&policy); e != nil {
			return e
		}
		c, e := s.cases.Get(ctx, policy.CaseID)
		if e == mongo.ErrNoDocuments {
			continue
		}
		if e != nil {
			return e
		}
		if c.Status == "closed" || c.Status == "archived" {
			continue
		}
		recipients := map[string]bool{c.OwnerID: true}
		if c.ProjectID != nil {
			var p struct {
				OwnerID string `bson:"owner_id"`
			}
			if e = s.db.Collection("projects").FindOne(ctx, bson.M{"_id": *c.ProjectID}).Decode(&p); e != nil {
				return e
			}
			recipients[p.OwnerID] = true
			members, e := s.db.Collection("project_members").Find(ctx, bson.M{"project_id": *c.ProjectID, "role": "reviewer"})
			if e != nil {
				return e
			}
			for members.Next(ctx) {
				var p struct {
					UserID string `bson:"user_id"`
				}
				if e = members.Decode(&p); e != nil {
					members.Close(ctx)
					return e
				}
				recipients[p.UserID] = true
			}
			e = members.Err()
			members.Close(ctx)
			if e != nil {
				return e
			}
		}
		send := func(kind, subject, title string, due *time.Time) error {
			for recipient := range recipients {
				if recipient == "" {
					continue
				}
				if e := s.notify(ctx, Notification{ID: notificationID(kind, policy.CaseID, subject, recipient, due.UTC().Format(time.RFC3339Nano)), UserID: recipient, CaseID: policy.CaseID, SubjectID: subject, Kind: kind, Title: title, DueAt: due, Classification: c.Classification, CreatedAt: now}); e != nil {
					return e
				}
			}
			return nil
		}
		if policy.DueAt != nil && !policy.DueAt.After(now.Add(24*time.Hour)) {
			if e = send("case_due", policy.CaseID, c.Title, policy.DueAt); e != nil {
				return e
			}
		}
		tasks, e := s.db.Collection("case_work_items").Find(ctx, bson.M{"case_id": policy.CaseID, "status": bson.M{"$ne": "completed"}, "due_at": bson.M{"$lte": now.Add(-time.Duration(policy.EscalateAfterHours) * time.Hour), "$type": "date"}})
		if e != nil {
			return e
		}
		for tasks.Next(ctx) {
			var task workflow.WorkItem
			if e = tasks.Decode(&task); e != nil {
				tasks.Close(ctx)
				return e
			}
			if e = send("escalation", task.ID, task.Title, task.DueAt); e != nil {
				tasks.Close(ctx)
				return e
			}
		}
		e = tasks.Err()
		tasks.Close(ctx)
		if e != nil {
			return e
		}
	}
	return cur.Err()
}

type ReportDraft struct {
	Summary        string   `json:"summary"`
	EvidenceIDs    []string `json:"evidence_ids"`
	Truncated      bool     `json:"truncated"`
	Classification string   `json:"classification"`
}

func (s *Service) ReportDraft(ctx context.Context, id string, a Actor, locale string) (*ReportDraft, error) {
	c, e := s.access(ctx, id, a, false)
	if e != nil {
		return nil, e
	}
	d, e := s.Diagnostics(ctx, id, a)
	if e != nil {
		return nil, e
	}
	cur, e := s.db.Collection("case_evidence").Find(ctx, scoped(id, a), options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}}).SetLimit(101))
	if e != nil {
		return nil, e
	}
	ev := []Evidence{}
	e = cur.All(ctx, &ev)
	cur.Close(ctx)
	if e != nil {
		return nil, e
	}
	labels := map[string][5]string{"uz": {"Tahlilchi ko‘rib chiqishi uchun draft", "Manbali dalillar", "Ochiq ziddiyatlar", "Bajarilmagan vazifalar", "Qaydlar manba bayonotlari; xulosalarni tahlilchi tekshiradi."}, "ru": {"Черновик для проверки аналитиком", "Доказательства с источниками", "Открытые противоречия", "Незавершённые задачи", "Записи передают утверждения источников; выводы проверяет аналитик."}, "en": {"Draft for analyst review", "Source-grounded evidence", "Open conflicts", "Incomplete tasks", "Records describe source claims; conclusions require analyst review."}}
	copy, ok := labels[locale]
	if !ok {
		copy = labels["en"]
	}
	out := &ReportDraft{EvidenceIDs: []string{}, Classification: c.Classification, Truncated: len(ev) > 100 || d.Truncated}
	if len(ev) > 100 {
		ev = ev[:100]
	}
	var b strings.Builder
	description := []rune(c.Description)
	if len(description) > 4000 {
		description = description[:4000]
		out.Truncated = true
	}
	fmt.Fprintf(&b, "%s\n%s\n\n%s\n\n%s\n", c.Title, copy[0], string(description), copy[1])
	included := map[string]bool{}
	for _, v := range ev {
		entry := fmt.Sprintf("\n[%s] %s\n%s\n%s\n%s / %s\n", v.ID, v.Title, v.Source, v.Conclusion, v.Reliability, v.Assessment)
		if len([]rune(b.String()+entry)) > 13000 {
			out.Truncated = true
			break
		}
		b.WriteString(entry)
		out.EvidenceIDs = append(out.EvidenceIDs, v.ID)
		included[v.ID] = true
		out.Classification = higherClassification(out.Classification, v.Classification)
	}
	fmt.Fprintf(&b, "\n%s\n", copy[2])
	for _, v := range d.Conflicts {
		if v.Status == "open" || v.Status == "confirmed" {
			if !included[v.Sides[0].EvidenceID] || !included[v.Sides[1].EvidenceID] {
				out.Truncated = true
				continue
			}
			line := fmt.Sprintf("%s (%s): %s ↔ %s [%s, %s]\n", v.Field, v.EntityID, v.Sides[0].Claim.Value, v.Sides[1].Claim.Value, v.Sides[0].EvidenceID, v.Sides[1].EvidenceID)
			if len([]rune(b.String()+line)) > 14500 {
				out.Truncated = true
				break
			}
			b.WriteString(line)
		}
	}
	pending, e := s.db.Collection("case_work_items").CountDocuments(ctx, bson.M{"case_id": id, "status": bson.M{"$ne": "completed"}})
	if e != nil {
		return nil, e
	}
	fmt.Fprintf(&b, "\n%s: %d\n\n%s", copy[3], pending, copy[4])
	out.Summary = b.String()
	return out, nil
}
func (h *Handler) Deadline(c *gin.Context) {
	v, e := h.svc.Deadline(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) SaveDeadline(c *gin.Context) {
	var in DeadlinePolicy
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.SaveDeadline(c.Request.Context(), c.Param("id"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) ReportDraft(c *gin.Context) {
	v, e := h.svc.ReportDraft(c.Request.Context(), c.Param("id"), actor(c), c.Query("locale"))
	result(c, v, e)
}
