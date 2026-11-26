package integrations

import (
	"context"
	"errors"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	mw "intelligence-platform/pkg/middleware"
	"time"
)

func validInterval(minutes int) bool { return minutes == 0 || minutes >= 5 && minutes <= 1440 }
func retryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if attempt > 3 {
		attempt = 3
	}
	return time.Minute * time.Duration(1<<uint(attempt-1))
}
func (s *Service) SetSchedule(ctx context.Context, id, owner string, minutes int) (*Connector, error) {
	if !validInterval(minutes) {
		return nil, ErrInvalid
	}
	if err := s.admin(ctx, owner); err != nil {
		return nil, err
	}
	v, err := s.Get(ctx, id, owner)
	if err != nil {
		return nil, err
	}
	if v.Kind != "api" {
		return nil, ErrInvalid
	}
	next := time.Now().UTC()
	// Invalidate any old lease. Preserve an accepted event/job across pause/resume.
	res, err := s.db.Collection("integration_connectors").UpdateOne(ctx, bson.M{"_id": id, "owner": owner}, bson.M{"$set": bson.M{"interval_minutes": minutes, "next_run_at": next, "schedule_lease": "", "schedule_lease_until": next, "sync_attempts": 0}})
	if err != nil {
		return nil, err
	}
	if res.MatchedCount == 0 {
		return nil, mongo.ErrNoDocuments
	}
	return s.Get(ctx, id, owner)
}
func (h *Handler) Schedule(c *gin.Context) {
	var in struct {
		Minutes *int `json:"interval_minutes" binding:"required"`
	}
	if c.ShouldBindJSON(&in) != nil {
		result(c, nil, ErrInvalid)
		return
	}
	v, e := h.s.SetSchedule(c.Request.Context(), c.Param("id"), mw.GetUserID(c), *in.Minutes)
	result(c, v, e)
}

// The lease and event identity survive process restarts and prevent duplicate
// submissions by multiple API replicas. Success means import completion.
func (s *Service) scheduleOne(ctx context.Context, now time.Time) (bool, error) {
	col := s.db.Collection("integration_connectors")
	lease := uuid.NewString()
	filter := bson.M{"kind": "api", "enabled": true, "interval_minutes": bson.M{"$gte": 5}, "next_run_at": bson.M{"$lte": now}, "$or": bson.A{bson.M{"schedule_lease_until": bson.M{"$lte": now}}, bson.M{"schedule_lease_until": bson.M{"$exists": false}}}}
	var c Connector
	err := col.FindOneAndUpdate(ctx, filter, bson.M{"$set": bson.M{"schedule_lease": lease, "schedule_lease_until": now.Add(2 * time.Minute)}}, options.FindOneAndUpdate().SetSort(bson.D{{Key: "next_run_at", Value: 1}}).SetReturnDocument(options.After)).Decode(&c)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	guard := bson.M{"_id": c.ID, "schedule_lease": lease}
	set := bson.M{"schedule_lease_until": now, "schedule_lease": ""}
	finish := func() (bool, error) { _, e := col.UpdateOne(ctx, guard, bson.M{"$set": set}); return true, e }
	fail := func(message string, retry bool) (bool, error) {
		attempts := c.SyncAttempts + 1
		set["sync_attempts"] = attempts
		set["last_sync_error"] = message
		if retry && attempts < 3 {
			set["next_run_at"] = now.Add(retryDelay(attempts))
		} else {
			// A terminal import may be partial. Pause for review rather than replay it.
			set["interval_minutes"] = 0
			set["next_run_at"] = now.Add(time.Duration(c.IntervalMinutes) * time.Minute)
			set["schedule_event_id"] = ""
			set["pending_job_id"] = ""
		}
		return finish()
	}
	if err = s.admin(ctx, c.Owner); err != nil {
		return fail("Connector owner is no longer an active administrator", false)
	}
	if c.PendingJobID != "" {
		job, e := s.jobs.Get(ctx, c.PendingJobID, c.Owner, false)
		if e != nil {
			return fail("Could not inspect import job", true)
		}
		switch job.Status {
		case "queued", "running", "cancel_requested":
			set["next_run_at"] = now.Add(15 * time.Second)
			return finish()
		case "completed":
			if job.Result != nil && len(job.Result.Errors) > 0 {
				return fail("Import completed with errors; review import job", false)
			}
			success := now
			if job.CompletedAt != nil {
				success = *job.CompletedAt
			}
			set["last_success_at"] = success
			set["last_sync_error"] = ""
			set["sync_attempts"] = 0
			set["pending_job_id"] = ""
			set["schedule_event_id"] = ""
			set["next_run_at"] = now.Add(time.Duration(c.IntervalMinutes) * time.Minute)
			return finish()
		default:
			return fail("Import failed or canceled; review import job before resuming", false)
		}
	}
	if c.ScheduleEventID == "" {
		c.ScheduleEventID = "scheduled-" + uuid.NewString()
		res, e := col.UpdateOne(ctx, guard, bson.M{"$set": bson.M{"schedule_event_id": c.ScheduleEventID}})
		if e != nil {
			return true, e
		}
		if res.MatchedCount == 0 {
			return true, nil
		}
	}
	run, e := s.Pull(ctx, c.ID, c.Owner, c.ScheduleEventID)
	if e != nil {
		return fail("Scheduled fetch failed; inspect sync history", true)
	}
	set["pending_job_id"] = run.JobID
	set["last_sync_error"] = ""
	set["next_run_at"] = now.Add(15 * time.Second)
	return finish()
}
func (s *Service) RunScheduler(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			for i := 0; i < 10; i++ {
				task, cancel := context.WithTimeout(ctx, 45*time.Second)
				found, err := s.scheduleOne(task, now.UTC())
				cancel()
				if err != nil || !found {
					break
				}
			}
		}
	}
}
