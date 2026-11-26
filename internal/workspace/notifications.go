package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
	"intelligence-platform/internal/users"
	"intelligence-platform/internal/workflow"
)

func (s *Service) recipient(ctx context.Context, id string) (Actor, error) {
	var u users.User
	err := s.db.Collection("users").FindOne(ctx, bson.M{"_id": id, "status": "active"}).Decode(&u)
	return Actor{u.ID, u.ClearanceLevel, u.Role == "admin"}, err
}
func (s *Service) notify(ctx context.Context, n Notification) error {
	a, err := s.recipient(ctx, n.UserID)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil
	}
	if err != nil {
		return err
	}
	if !visible(n.Classification, a) {
		return nil
	}
	if _, err = s.access(ctx, n.CaseID, a, false); errors.Is(err, mongo.ErrNoDocuments) {
		return nil
	} else if err != nil {
		return err
	}
	_, err = s.db.Collection("workspace_notifications").UpdateOne(ctx, bson.M{"_id": n.ID}, bson.M{"$setOnInsert": n}, options.Update().SetUpsert(true))
	if mongo.IsDuplicateKeyError(err) {
		return nil
	}
	return err
}
func notificationID(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
func (s *Service) deliverMentions(ctx context.Context, c Comment) error {
	for _, p := range c.Mentions {
		if p.ID == c.Author.ID {
			continue
		}
		err := s.notify(ctx, Notification{ID: notificationID("mention", c.ID, p.ID), UserID: p.ID, CaseID: c.CaseID, SubjectID: c.ID, Kind: "mention", Title: c.Author.Name, Classification: c.Classification, CreatedAt: c.CreatedAt})
		if err != nil {
			return err
		}
	}
	_, err := s.db.Collection("case_comments").UpdateOne(ctx, bson.M{"_id": c.ID}, bson.M{"$set": bson.M{"mentions_delivered": true}})
	return err
}

// Run stops with the API context. Persistent deduplication also makes this safe
// when several API replicas run their own timer.
func (s *Service) Run(ctx context.Context) {
	monitorDone, sourceDone, qualityDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() { defer close(qualityDone); s.runQualityMonitors(ctx) }()
	go func() { defer close(monitorDone); s.runAnalyticsMonitors(ctx) }()
	go func() { defer close(sourceDone); s.runAnalyticsSources(ctx) }()
	defer func() { <-monitorDone; <-sourceDone; <-qualityDone }()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		run, cancel := context.WithTimeout(ctx, 50*time.Second)
		if err := s.Sweep(run, time.Now().UTC()); err != nil && ctx.Err() == nil {
			s.log.Warn("workspace reminder sweep", zap.Error(err))
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (s *Service) Sweep(ctx context.Context, now time.Time) error {
	cur, err := s.db.Collection("case_work_items").Find(ctx, bson.M{"status": bson.M{"$ne": "completed"}, "$or": bson.A{bson.M{"due_at": bson.M{"$lte": now.Add(24 * time.Hour), "$type": "date"}}, bson.M{"status": "in_review"}}})
	if err != nil {
		return err
	}
	defer cur.Close(ctx)
	for cur.Next(ctx) {
		var task workflow.WorkItem
		if err = cur.Decode(&task); err != nil {
			return err
		}
		c, err := s.cases.Get(ctx, task.CaseID)
		if errors.Is(err, mongo.ErrNoDocuments) {
			continue
		}
		if err != nil {
			return err
		}
		notices := []Notification{}
		if task.DueAt != nil && !task.DueAt.After(now.Add(24*time.Hour)) {
			kind := "due_soon"
			if !task.DueAt.After(now) {
				kind = "overdue"
			}
			notices = append(notices, Notification{ID: notificationID(kind, task.ID, task.AssigneeID, task.DueAt.UTC().Format(time.RFC3339Nano)), UserID: task.AssigneeID, Kind: kind, DueAt: task.DueAt})
		}
		if task.Status == "in_review" && task.ReviewerID != "" {
			notices = append(notices, Notification{ID: notificationID("review", task.ID, task.ReviewerID, task.UpdatedAt.UTC().Format(time.RFC3339Nano)), UserID: task.ReviewerID, Kind: "review", TaskUpdatedAt: &task.UpdatedAt})
		}
		for _, n := range notices {
			n.CaseID = task.CaseID
			n.SubjectID = task.ID
			n.Title = task.Title
			n.Classification = c.Classification
			n.CreatedAt = now
			if err = s.notify(ctx, n); err != nil {
				return err
			}
		}
	}
	if err = cur.Err(); err != nil {
		return err
	}
	comments, err := s.db.Collection("case_comments").Find(ctx, bson.M{"mentions_delivered": bson.M{"$ne": true}})
	if err != nil {
		return err
	}
	defer comments.Close(ctx)
	for comments.Next(ctx) {
		var c Comment
		if err = comments.Decode(&c); err != nil {
			return err
		}
		if err = s.deliverMentions(ctx, c); err != nil {
			return err
		}
	}
	if err := comments.Err(); err != nil {
		return err
	}
	if err := s.sweepSearchAlerts(ctx, now); err != nil {
		return err
	}
	if err := s.sweepEscalations(ctx, now); err != nil {
		return err
	}
	return s.deliverPending(ctx)
}
func (s *Service) activeNotification(ctx context.Context, n Notification, a Actor, now time.Time) (bool, error) {
	if !visible(n.Classification, a) {
		return false, nil
	}
	if n.Kind == "search_match" {
		return s.activeSearchNotification(ctx, n, a)
	}
	if _, err := s.access(ctx, n.CaseID, a, false); errors.Is(err, mongo.ErrNoDocuments) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if n.Kind == "mention" {
		return true, nil
	}
	if n.Kind == "analytics_gap" || n.Kind == "analytics_stale" || n.Kind == "analytics_recovered" {
		return s.activeAnalyticsNotification(ctx, n, a)
	}
	if n.Kind == "case_due" || n.Kind == "escalation" {
		c, e := s.cases.Get(ctx, n.CaseID)
		if e != nil {
			return false, e
		}
		if c.Status == "closed" || c.Status == "archived" {
			return false, nil
		}
		p, e := s.Deadline(ctx, n.CaseID, a)
		if e != nil {
			return false, e
		}
		if !p.Enabled {
			return false, nil
		}
		if n.Kind == "case_due" {
			return p.DueAt != nil && n.DueAt != nil && p.DueAt.Equal(*n.DueAt) && !p.DueAt.After(now.Add(24*time.Hour)), nil
		}
	}
	var task workflow.WorkItem
	err := s.db.Collection("case_work_items").FindOne(ctx, bson.M{"_id": n.SubjectID, "case_id": n.CaseID}).Decode(&task)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if n.Kind == "review" {
		return task.Status == "in_review" && task.ReviewerID == a.ID && n.TaskUpdatedAt != nil && task.UpdatedAt.Equal(*n.TaskUpdatedAt), nil
	}
	if n.Kind == "escalation" {
		p, e := s.Deadline(ctx, n.CaseID, a)
		return e == nil && task.Status != "completed" && task.DueAt != nil && n.DueAt != nil && task.DueAt.Equal(*n.DueAt) && !task.DueAt.After(now.Add(-time.Duration(p.EscalateAfterHours)*time.Hour)), e
	}
	if task.Status == "completed" || task.AssigneeID != a.ID || task.DueAt == nil || n.DueAt == nil || !task.DueAt.Equal(*n.DueAt) {
		return false, nil
	}
	if n.Kind == "overdue" {
		return !task.DueAt.After(now), nil
	}
	return task.DueAt.After(now) && !task.DueAt.After(now.Add(24*time.Hour)), nil
}
func (s *Service) Notifications(ctx context.Context, a Actor) ([]Notification, error) {
	cur, err := s.db.Collection("workspace_notifications").Find(ctx, bson.M{"user_id": a.ID}, options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	result := []Notification{}
	now := time.Now().UTC()
	for cur.Next(ctx) {
		var n Notification
		if err = cur.Decode(&n); err != nil {
			return nil, err
		}
		active, err := s.activeNotification(ctx, n, a, now)
		if err != nil {
			return nil, err
		}
		if active {
			result = append(result, n)
		}
	}
	return result, cur.Err()
}
func (s *Service) UpdateNotification(ctx context.Context, id string, a Actor, in NotificationInput) (*Notification, error) {
	var n Notification
	if err := s.db.Collection("workspace_notifications").FindOne(ctx, bson.M{"_id": id, "user_id": a.ID}).Decode(&n); err != nil {
		return nil, err
	}
	active, err := s.activeNotification(ctx, n, a, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if !active {
		return nil, mongo.ErrNoDocuments
	}
	set := bson.M{}
	if in.Read != nil {
		set["read"] = *in.Read
	}
	if in.SnoozeHours != nil {
		if *in.SnoozeHours < 0 || *in.SnoozeHours > 168 {
			return nil, ErrInvalid
		}
		if *in.SnoozeHours == 0 {
			set["snoozed_until"] = nil
		} else {
			set["snoozed_until"] = time.Now().UTC().Add(time.Duration(*in.SnoozeHours) * time.Hour)
		}
	}
	if len(set) == 0 {
		return nil, ErrInvalid
	}
	err = s.db.Collection("workspace_notifications").FindOneAndUpdate(ctx, bson.M{"_id": id, "user_id": a.ID}, bson.M{"$set": set}, options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&n)
	return &n, err
}
