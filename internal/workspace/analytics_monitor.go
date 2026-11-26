package workspace

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
	"intelligence-platform/internal/accesscontrol"
)

type AnalyticsMonitor struct {
	ID              string            `json:"-" bson:"_id"`
	CaseID          string            `json:"case_id" bson:"case_id"`
	PlanID          string            `json:"plan_id" bson:"plan_id"`
	UserID          string            `json:"-" bson:"user_id"`
	Enabled         bool              `json:"enabled" bson:"enabled"`
	Alerts          bool              `json:"alerts" bson:"alerts"`
	IntervalMinutes int               `json:"interval_minutes" bson:"interval_minutes"`
	NextAt          time.Time         `json:"next_at" bson:"next_at"`
	LastAt          *time.Time        `json:"last_at,omitempty" bson:"last_at,omitempty"`
	Error           string            `json:"error,omitempty" bson:"error,omitempty"`
	States          map[string]string `json:"-" bson:"states"`
	Scope           string            `json:"-" bson:"scope"`
	Revision        int               `json:"-" bson:"revision"`
	Lease           string            `json:"-" bson:"lease"`
}
type AnalyticsMonitorInput struct {
	Enabled         bool `json:"enabled"`
	Alerts          bool `json:"alerts"`
	IntervalMinutes int  `json:"interval_minutes"`
}
type AnalyticsHistoryPoint struct {
	ID        string             `json:"-" bson:"_id"`
	CaseID    string             `json:"-" bson:"case_id"`
	PlanID    string             `json:"-" bson:"plan_id"`
	UserID    string             `json:"-" bson:"user_id"`
	Scope     string             `json:"-" bson:"scope"`
	Revision  int                `json:"revision" bson:"revision"`
	At        time.Time          `json:"at" bson:"at"`
	KPIs      []BriefKPI         `json:"kpis" bson:"kpis"`
	Factors   map[string]float64 `json:"factors,omitempty" bson:"factors,omitempty"`
	ExpiresAt time.Time          `json:"-" bson:"expires_at"`
}
type AnalyticsHistory struct {
	Points        []AnalyticsHistoryPoint `json:"points"`
	Days          int                     `json:"days"`
	Bucket        string                  `json:"bucket"`
	RetentionDays int                     `json:"retention_days"`
}

func analyticsScope(a Actor) string          { return fmt.Sprintf("%d:%t", a.Clearance, a.Admin) }
func monitorID(planID, userID string) string { return notificationID("brief-monitor", planID, userID) }
func (s *Service) analyticsPermission(ctx context.Context, a Actor) error {
	if a.Admin {
		return nil
	}
	rbac := accesscontrol.NewRBACService(s.db, s.log)
	for _, resource := range []string{"cases", "entities"} {
		ok, err := rbac.HasPermission(ctx, a.ID, resource, "read")
		if err != nil {
			return err
		}
		if !ok {
			return ErrForbidden
		}
	}
	return nil
}
func (s *Service) AnalyticsMonitor(ctx context.Context, id, planID string, a Actor) (*AnalyticsMonitor, error) {
	if _, err := s.brief(ctx, id, planID, a, false); err != nil {
		return nil, err
	}
	row := &AnalyticsMonitor{ID: monitorID(planID, a.ID), CaseID: id, PlanID: planID, UserID: a.ID, IntervalMinutes: 1, States: map[string]string{}}
	err := s.db.Collection("case_analytics_monitors").FindOne(ctx, bson.M{"_id": row.ID}).Decode(row)
	if errors.Is(err, mongo.ErrNoDocuments) {
		err = nil
	}
	return row, err
}
func (s *Service) SaveAnalyticsMonitor(ctx context.Context, id, planID string, a Actor, in AnalyticsMonitorInput) (*AnalyticsMonitor, error) {
	plan, err := s.brief(ctx, id, planID, a, false)
	if err != nil {
		return nil, err
	}
	if err = s.analyticsPermission(ctx, a); err != nil {
		return nil, err
	}
	if in.IntervalMinutes < 1 || in.IntervalMinutes > 60 || (in.Enabled && !plan.Published) {
		return nil, ErrInvalid
	}
	key := monitorID(planID, a.ID)
	now := time.Now().UTC()
	_, err = s.db.Collection("case_analytics_monitors").UpdateOne(ctx, bson.M{"_id": key}, bson.M{"$set": bson.M{"case_id": id, "plan_id": planID, "user_id": a.ID, "enabled": in.Enabled, "alerts": in.Alerts, "interval_minutes": in.IntervalMinutes, "next_at": now, "lease": "", "error": ""}, "$setOnInsert": bson.M{"states": bson.M{}}}, options.Update().SetUpsert(true))
	if err != nil {
		return nil, err
	}
	return s.AnalyticsMonitor(ctx, id, planID, a)
}
func (s *Service) AnalyticsHistory(ctx context.Context, id, planID string, a Actor, days int) (*AnalyticsHistory, error) {
	plan, err := s.brief(ctx, id, planID, a, false)
	if err != nil {
		return nil, err
	}
	if err = s.analyticsPermission(ctx, a); err != nil {
		return nil, err
	}
	if days != 1 && days != 7 && days != 30 {
		return nil, ErrInvalid
	}
	format := "%Y-%m-%dT%H:00:00Z"
	bucket := "hour"
	if days > 1 {
		format = "%Y-%m-%dT00:00:00Z"
		bucket = "day"
	}
	filter := bson.M{"case_id": id, "plan_id": planID, "user_id": a.ID, "scope": analyticsScope(a), "revision": plan.Revision, "at": bson.M{"$gte": time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)}}
	pipe := []bson.M{{"$match": filter}, {"$sort": bson.M{"at": 1}}, {"$group": bson.M{"_id": bson.M{"$dateToString": bson.M{"date": "$at", "format": format, "timezone": "UTC"}}, "point": bson.M{"$last": "$$ROOT"}}}, {"$replaceRoot": bson.M{"newRoot": "$point"}}, {"$sort": bson.M{"at": 1}}, {"$limit": 32}}
	cur, err := s.db.Collection("case_analytics_history").Aggregate(ctx, pipe)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	out := &AnalyticsHistory{Points: []AnalyticsHistoryPoint{}, Days: days, Bucket: bucket, RetentionDays: 90}
	err = cur.All(ctx, &out.Points)
	return out, err
}
func analyticsAlertStatus(k BriefKPI) string {
	if k.Status == "gap" {
		return "gap"
	}
	if k.Status == "no_data" && k.Metric != "" {
		return "stale"
	}
	if k.Value != nil {
		return "ok"
	}
	return "unmapped"
}
func (s *Service) CaptureAnalytics(ctx context.Context, id, planID string, a Actor) (*AnalyticsHistoryPoint, error) {
	if err := s.analyticsPermission(ctx, a); err != nil {
		return nil, err
	}
	monitor, err := s.AnalyticsMonitor(ctx, id, planID, a)
	if err != nil {
		return nil, err
	}
	if !monitor.Enabled {
		return nil, ErrInvalid
	}
	now := time.Now().UTC()
	token := uuid.NewString()
	claimed, err := s.db.Collection("case_analytics_monitors").UpdateOne(ctx, bson.M{"_id": monitor.ID, "enabled": true, "next_at": bson.M{"$lte": now}}, bson.M{"$set": bson.M{"lease": token, "next_at": now.Add(time.Duration(monitor.IntervalMinutes) * time.Minute)}})
	if err != nil {
		return nil, err
	}
	if claimed.ModifiedCount != 1 {
		return nil, ErrConflict
	}
	monitor.Lease = token
	return s.captureAnalytics(ctx, monitor, a, now)
}
func (s *Service) captureAnalytics(ctx context.Context, monitor *AnalyticsMonitor, a Actor, now time.Time) (*AnalyticsHistoryPoint, error) {
	snapshot, err := s.LiveBrief(ctx, monitor.CaseID, monitor.PlanID, a)
	if err != nil {
		return nil, err
	}
	plan, err := s.brief(ctx, monitor.CaseID, monitor.PlanID, a, false)
	if err != nil {
		return nil, err
	}
	if !plan.Published || plan.Revision != snapshot.Revision {
		if !plan.Published {
			return nil, ErrInvalid
		}
		return nil, ErrConflict
	}
	scope := analyticsScope(a)
	slot := now.Truncate(time.Duration(monitor.IntervalMinutes) * time.Minute)
	point := &AnalyticsHistoryPoint{ID: notificationID("brief-point", monitor.ID, strconv.Itoa(plan.Revision), scope, slot.Format(time.RFC3339)), CaseID: monitor.CaseID, PlanID: plan.ID, UserID: a.ID, Scope: scope, Revision: plan.Revision, At: snapshot.At, KPIs: snapshot.KPIs, Factors: snapshot.Factors, ExpiresAt: now.Add(90 * 24 * time.Hour)}
	session, err := s.db.Client().StartSession()
	if err != nil {
		return nil, err
	}
	defer session.EndSession(ctx)
	_, err = session.WithTransaction(ctx, func(sc mongo.SessionContext) (interface{}, error) {
		var current AnalyticsMonitor
		if e := s.db.Collection("case_analytics_monitors").FindOne(sc, bson.M{"_id": monitor.ID, "enabled": true, "lease": monitor.Lease}).Decode(&current); e != nil {
			return nil, e
		}
		// Old revision or clearance states must not affect the new stream.
		old := current.States
		if current.Revision != plan.Revision || current.Scope != scope {
			old = map[string]string{}
		}
		states := map[string]string{}
		for _, k := range snapshot.KPIs {
			status := analyticsAlertStatus(k)
			states[k.ID] = status
			kind := ""
			if status != old[k.ID] {
				if status == "gap" {
					kind = "analytics_gap"
				} else if status == "stale" {
					kind = "analytics_stale"
				} else if status == "ok" && (old[k.ID] == "gap" || old[k.ID] == "stale") {
					kind = "analytics_recovered"
				}
			}
			if current.Alerts && kind != "" {
				title := plan.Title + " · " + k.ID + " · " + status
				n := Notification{ID: notificationID("brief-alert", point.ID, k.ID, kind), UserID: a.ID, CaseID: plan.CaseID, SubjectID: plan.ID, Kind: kind, Title: title, Classification: plan.Classification, CreatedAt: now, DeliveryStatus: "skipped", AnalyticsRevision: plan.Revision, AnalyticsScope: scope}
				if _, e := s.db.Collection("workspace_notifications").UpdateOne(sc, bson.M{"_id": n.ID}, bson.M{"$setOnInsert": n}, options.Update().SetUpsert(true)); e != nil {
					return nil, e
				}
			}
		}
		if _, e := s.db.Collection("case_analytics_history").ReplaceOne(sc, bson.M{"_id": point.ID}, point, options.Replace().SetUpsert(true)); e != nil {
			return nil, e
		}
		_, e := s.db.Collection("case_analytics_monitors").UpdateOne(sc, bson.M{"_id": monitor.ID, "lease": monitor.Lease}, bson.M{"$set": bson.M{"states": states, "scope": scope, "revision": plan.Revision, "last_at": now, "error": ""}})
		return nil, e
	})
	return point, err
}
func (s *Service) activeAnalyticsNotification(ctx context.Context, n Notification, a Actor) (bool, error) {
	if n.AnalyticsScope != analyticsScope(a) {
		return false, nil
	}
	if err := s.analyticsPermission(ctx, a); err != nil {
		if errors.Is(err, ErrForbidden) {
			return false, nil
		}
		return false, err
	}
	plan, err := s.brief(ctx, n.CaseID, n.SubjectID, a, false)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return plan.Published && plan.Revision == n.AnalyticsRevision, nil
}
func (s *Service) runAnalyticsMonitors(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		run, cancel := context.WithTimeout(ctx, 45*time.Second)
		s.sweepAnalyticsMonitors(run, time.Now().UTC())
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (s *Service) sweepAnalyticsMonitors(ctx context.Context, now time.Time) {
	for i := 0; i < 25 && ctx.Err() == nil; i++ {
		var monitor AnalyticsMonitor
		token := uuid.NewString()
		err := s.db.Collection("case_analytics_monitors").FindOneAndUpdate(ctx, bson.M{"enabled": true, "next_at": bson.M{"$lte": now}}, bson.M{"$set": bson.M{"next_at": now.Add(2 * time.Minute), "lease": token}}, options.FindOneAndUpdate().SetSort(bson.D{{Key: "next_at", Value: 1}}).SetReturnDocument(options.After)).Decode(&monitor)
		if errors.Is(err, mongo.ErrNoDocuments) {
			return
		}
		if err != nil {
			s.log.Warn("analytics monitor claim", zap.Error(err))
			return
		}
		a, e := s.recipient(ctx, monitor.UserID)
		if e == nil {
			e = s.analyticsPermission(ctx, a)
		}
		if e == nil {
			_, e = s.captureAnalytics(ctx, &monitor, a, now)
		}
		update := bson.M{"next_at": now.Add(time.Duration(monitor.IntervalMinutes) * time.Minute)}
		if e != nil {
			update["error"] = "Capture unavailable; check access, plan and data sources."
			if errors.Is(e, mongo.ErrNoDocuments) || errors.Is(e, ErrForbidden) || errors.Is(e, ErrInvalid) {
				update["enabled"] = false
			}
		}
		_, _ = s.db.Collection("case_analytics_monitors").UpdateOne(ctx, bson.M{"_id": monitor.ID, "lease": token}, bson.M{"$set": update})
	}
}
func (s *Service) runAnalyticsSources(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		run, cancel := context.WithTimeout(ctx, 45*time.Second)
		now := time.Now().UTC()
		for i := 0; i < 5 && run.Err() == nil; i++ {
			var source AnalyticsSource
			e := s.db.Collection("case_analytics_sources").FindOneAndUpdate(run, bson.M{"kind": "http", "next_at": bson.M{"$lte": now}}, bson.M{"$set": bson.M{"next_at": now.Add(2 * time.Minute)}}, options.FindOneAndUpdate().SetSort(bson.D{{Key: "next_at", Value: 1}}).SetReturnDocument(options.After)).Decode(&source)
			if e != nil {
				break
			}
			a, e := s.recipient(run, source.CreatedBy)
			if e == nil && !a.Admin {
				var ok bool
				ok, e = accesscontrol.NewRBACService(s.db, s.log).HasPermission(run, a.ID, "cases", "write")
				if e == nil && !ok {
					e = ErrForbidden
				}
			}
			if e == nil {
				_, e = s.RefreshAnalyticsSource(run, source.CaseID, source.ID, a)
			}
			next := now.Add(time.Duration(source.PollMinutes) * time.Minute)
			if e != nil {
				_, _ = s.db.Collection("case_analytics_sources").UpdateByID(run, source.ID, bson.M{"$set": bson.M{"last_error": "Scheduled fetch failed; check source owner access and connection."}})
			}
			_, _ = s.db.Collection("case_analytics_sources").UpdateByID(run, source.ID, bson.M{"$set": bson.M{"next_at": next}})
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (h *Handler) AnalyticsMonitor(c *gin.Context) {
	v, e := h.svc.AnalyticsMonitor(c.Request.Context(), c.Param("id"), c.Param("briefId"), actor(c))
	result(c, v, e)
}
func (h *Handler) SaveAnalyticsMonitor(c *gin.Context) {
	var in AnalyticsMonitorInput
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.SaveAnalyticsMonitor(c.Request.Context(), c.Param("id"), c.Param("briefId"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) CaptureAnalytics(c *gin.Context) {
	v, e := h.svc.CaptureAnalytics(c.Request.Context(), c.Param("id"), c.Param("briefId"), actor(c))
	result(c, v, e)
}
func (h *Handler) AnalyticsHistory(c *gin.Context) {
	days, e := strconv.Atoi(c.DefaultQuery("days", "1"))
	if e != nil {
		result(c, nil, ErrInvalid)
		return
	}
	v, e := h.svc.AnalyticsHistory(c.Request.Context(), c.Param("id"), c.Param("briefId"), actor(c), days)
	result(c, v, e)
}
