package jobs

import (
	"context"
	"errors"
	"intelligence-platform/pkg/telemetry"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
)

func (s *Service) owned(j *Job) bson.M {
	return bson.M{"_id": j.ID, "worker_id": s.workerID, "status": bson.M{"$in": bson.A{"running", "cancel_requested"}}, "lease_expires_at": bson.M{"$gt": time.Now().UTC()}}
}

func (s *Service) Run(ctx context.Context) {
	maintenance := time.NewTicker(time.Minute)
	defer maintenance.Stop()
	poll := time.NewTicker(500 * time.Millisecond)
	defer poll.Stop()
	s.maintain(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-maintenance.C:
			s.maintain(ctx)
		case <-poll.C:
			s.runOne(ctx)
		}
	}
}
func (s *Service) maintain(ctx context.Context) {
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := s.reapStale(bounded); err != nil {
		s.log.Error("Job lease recovery failed", zap.Error(err))
	}
	if err := s.cleanupExpired(bounded); err != nil {
		s.log.Error("Export cleanup failed", zap.Error(err))
	}
}

func (s *Service) reapStale(ctx context.Context) error {
	now := time.Now().UTC()
	expires := now.Add(artifactRetention)
	// A newly started replica never invalidates another replica's live lease.
	_, err := s.col().UpdateMany(ctx, bson.M{"status": bson.M{"$in": bson.A{"running", "cancel_requested"}}, "$or": bson.A{bson.M{"lease_expires_at": bson.M{"$lte": now}}, bson.M{"lease_expires_at": bson.M{"$exists": false}}}}, bson.M{"$set": bson.M{"status": "interrupted", "error": "Worker lease expired. Writes may be partial; review before submitting a new import.", "updated_at": now, "completed_at": now, "expires_at": expires}, "$unset": bson.M{"import": "", "export": "", "worker_id": "", "lease_expires_at": ""}})
	return err
}

func (s *Service) runOne(ctx context.Context) {
	now := time.Now().UTC()
	var j Job
	err := s.col().FindOneAndUpdate(ctx, bson.M{"status": "queued"}, bson.M{"$set": bson.M{"status": "running", "worker_id": s.workerID, "lease_expires_at": now.Add(s.leaseDuration), "updated_at": now}}, options.FindOneAndUpdate().SetSort(bson.D{{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}}).SetReturnDocument(options.After)).Decode(&j)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return
	}
	if err != nil {
		s.log.Error("Job claim failed", zap.Error(err))
		return
	}
	traceCtx, finishTrace := telemetry.Begin(ctx, j.RequestID, "WORKER", "jobs/"+j.Kind)
	traceStatus := 500
	defer func() { finishTrace(traceStatus) }()
	runCtx, cancel := context.WithTimeout(traceCtx, 15*time.Minute)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); s.heartbeat(runCtx, cancel, &j) }()
	defer func() { cancel(); <-done }()
	set := bson.M{}
	switch j.Kind {
	case "import":
		if j.Import == nil {
			err = ErrInvalid
			break
		}
		j.Result, err = s.entity.CommitImportProgress(runCtx, *j.Import, func(progress, total int) {
			j.Progress = progress
			if e := s.progress(runCtx, &j, progress, total); e != nil {
				cancel()
			}
		})
		set["result"] = j.Result
	case "export":
		if j.Export == nil {
			err = ErrInvalid
			break
		}
		err = s.runExport(runCtx, &j)
		set["truncated"], set["total"], set["progress"] = j.Truncated, j.Total, j.Progress
		if err == nil {
			set["artifact_id"] = j.ArtifactID
		}
	default:
		err = ErrInvalid
	}
	if err == nil && runCtx.Err() != nil {
		err = runCtx.Err()
	}
	status := "completed"
	if err == nil {
		traceStatus = 200
	}
	if err != nil {
		status = "failed"
		set["error"] = "Job failed. Review any partial import result before retrying."
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			status = "canceled"
			if j.Kind == "import" {
				status = "canceled_partial"
			}
		}
		s.log.Warn("Background job did not complete", zap.String("job_id", j.ID), zap.Error(err))
	} else if j.Result != nil && len(j.Result.Errors) > 0 {
		status = "completed_with_errors"
	}
	if err == nil && j.Kind == "import" {
		set["progress"] = j.Total
	}
	finishCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	now = time.Now().UTC()
	set["status"], set["updated_at"], set["completed_at"] = status, now, now
	if j.Kind == "export" {
		set["expires_at"] = now.Add(artifactRetention)
	}
	r, finishErr := s.col().UpdateOne(finishCtx, s.owned(&j), bson.M{"$set": set, "$unset": bson.M{"import": "", "export": "", "worker_id": "", "lease_expires_at": ""}})
	if finishErr != nil {
		s.log.Error("Job final state could not be saved", zap.String("job_id", j.ID), zap.Error(finishErr))
	} else if r.MatchedCount == 0 {
		s.log.Warn("Job completion rejected after lease loss", zap.String("job_id", j.ID))
	}
}

func (s *Service) heartbeat(ctx context.Context, cancel context.CancelFunc, j *Job) {
	ticker := time.NewTicker(s.heartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			bounded, stop := context.WithTimeout(ctx, 5*time.Second)
			var state struct {
				Status string `bson:"status"`
			}
			err := s.col().FindOneAndUpdate(bounded, s.owned(j), bson.M{"$set": bson.M{"lease_expires_at": time.Now().UTC().Add(s.leaseDuration)}}, options.FindOneAndUpdate().SetReturnDocument(options.After).SetProjection(bson.M{"status": 1})).Decode(&state)
			stop()
			if err != nil || state.Status == "cancel_requested" {
				cancel()
				return
			}
		}
	}
}
func (s *Service) progress(ctx context.Context, j *Job, done, total int) error {
	r, err := s.col().UpdateOne(ctx, s.owned(j), bson.M{"$set": bson.M{"progress": done, "total": total, "updated_at": time.Now().UTC()}})
	if err != nil {
		return err
	}
	if r.MatchedCount == 0 {
		return ErrConflict
	}
	return nil
}

func (s *Service) cleanupExpired(ctx context.Context) error {
	now := time.Now().UTC()
	f := bson.M{"kind": "export", "status": bson.M{"$nin": bson.A{"queued", "running", "cancel_requested"}}, "artifact_expired": bson.M{"$ne": true}, "$or": bson.A{bson.M{"expires_at": bson.M{"$lte": now}}, bson.M{"expires_at": bson.M{"$exists": false}, "updated_at": bson.M{"$lte": now.Add(-artifactRetention)}}}}
	cur, err := s.col().Find(ctx, f, options.Find().SetLimit(100))
	if err != nil {
		return err
	}
	defer cur.Close(ctx)
	for cur.Next(ctx) {
		var j Job
		if err = cur.Decode(&j); err != nil {
			return err
		}
		id := j.ArtifactID
		if id == nil {
			id = j.ID
		}
		// Delete chunks explicitly as well as the file record, including partial
		// uploads that crashed before GridFS could write a files document.
		if _, err = s.db.Collection("job_artifacts.files").DeleteOne(ctx, bson.M{"_id": id}); err != nil {
			return err
		}
		if _, err = s.db.Collection("job_artifacts.chunks").DeleteMany(ctx, bson.M{"files_id": id}); err != nil {
			return err
		}
		if _, err = s.col().UpdateOne(ctx, bson.M{"_id": j.ID}, bson.M{"$set": bson.M{"artifact_expired": true}, "$unset": bson.M{"artifact_id": ""}}); err != nil {
			return err
		}
	}
	return cur.Err()
}
