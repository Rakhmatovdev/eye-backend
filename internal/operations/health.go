package operations

import (
	"context"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/pkg/telemetry"
	"time"
)

type SourceHealth struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Kind         string     `json:"kind"`
	Enabled      bool       `json:"enabled"`
	State        string     `json:"state"`
	LastAttempt  *time.Time `json:"last_attempt,omitempty"`
	LastSuccess  *time.Time `json:"last_success,omitempty"`
	DelayMinutes int        `json:"delay_minutes"`
	RejectedRows int        `json:"rejected_rows"`
	LatestJobID  string     `json:"latest_job_id,omitempty"`
	Issue        string     `json:"issue,omitempty"`
}

func (s *Service) SourceHealth(ctx context.Context) ([]SourceHealth, error) {
	pipe := []bson.M{{"$sort": bson.M{"created_at": -1}}, {"$limit": 50}, {"$project": bson.M{"_id": 1, "name": 1, "kind": 1, "enabled": 1, "interval_minutes": 1, "created_at": 1}}, {"$lookup": bson.M{"from": "integration_runs", "let": bson.M{"connector": "$_id"}, "pipeline": bson.A{bson.M{"$match": bson.M{"$expr": bson.M{"$eq": bson.A{"$connector_id", "$$connector"}}}}, bson.M{"$sort": bson.M{"created_at": -1}}, bson.M{"$limit": 20}, bson.M{"$project": bson.M{"job_id": 1, "status": 1, "created_at": 1}}, bson.M{"$lookup": bson.M{"from": "background_jobs", "let": bson.M{"job_id": "$job_id"}, "pipeline": bson.A{bson.M{"$match": bson.M{"$expr": bson.M{"$eq": bson.A{"$_id", "$$job_id"}}}}, bson.M{"$project": bson.M{"status": 1, "completed_at": 1, "result.errors": 1}}}, "as": "job"}}}, "as": "runs"}}}
	cur, err := s.db.Collection("integration_connectors").Aggregate(ctx, pipe)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	var rows []struct {
		ID        string    `bson:"_id"`
		Name      string    `bson:"name"`
		Kind      string    `bson:"kind"`
		Enabled   bool      `bson:"enabled"`
		Interval  int       `bson:"interval_minutes"`
		CreatedAt time.Time `bson:"created_at"`
		Runs      []struct {
			Status string    `bson:"status"`
			JobID  string    `bson:"job_id"`
			At     time.Time `bson:"created_at"`
			Jobs   []struct {
				Status      string     `bson:"status"`
				CompletedAt *time.Time `bson:"completed_at"`
				Result      struct {
					Errors []string `bson:"errors"`
				} `bson:"result"`
			} `bson:"job"`
		} `bson:"runs"`
	}
	if err = cur.All(ctx, &rows); err != nil {
		return nil, err
	}
	out := []SourceHealth{}
	now := time.Now().UTC()
	for _, c := range rows {
		v := SourceHealth{ID: c.ID, Name: c.Name, Kind: c.Kind, Enabled: c.Enabled, State: "no_data"}
		for i, r := range c.Runs {
			status := r.Status
			rejected := 0
			var completed *time.Time
			if len(r.Jobs) > 0 {
				status = r.Jobs[0].Status
				rejected = len(r.Jobs[0].Result.Errors)
				completed = r.Jobs[0].CompletedAt
			}
			if i == 0 {
				v.LastAttempt = &r.At
				v.LatestJobID = r.JobID
				v.RejectedRows = rejected
				switch status {
				case "queued", "running", "prepared":
					v.State = "syncing"
				case "failed", "completed_with_errors", "interrupted", "canceled", "canceled_partial":
					v.State = "failed"
					v.Issue = "Review the latest import or sync run"
				case "completed":
					if rejected > 0 {
						v.State = "failed"
					} else {
						v.State = "healthy"
					}
				}
			}
			if v.LastSuccess == nil && status == "completed" && rejected == 0 {
				v.LastSuccess = completed
				if v.LastSuccess == nil {
					at := r.At
					v.LastSuccess = &at
				}
			}
		}
		if v.LastSuccess != nil {
			v.DelayMinutes = int(now.Sub(*v.LastSuccess).Minutes())
			if v.DelayMinutes < 0 {
				v.DelayMinutes = 0
			}
		}
		if !c.Enabled {
			v.State = "disabled"
		} else if c.Kind == "api" && c.Interval > 0 && v.State != "syncing" && v.State != "failed" {
			since := c.CreatedAt
			if v.LastSuccess != nil {
				since = *v.LastSuccess
			}
			if now.Sub(since) > time.Duration(c.Interval*2+5)*time.Minute {
				v.State = "stale"
				v.Issue = "Source has not refreshed within its expected interval"
			}
		}
		out = append(out, v)
	}
	return out, nil
}

type ServiceLevel struct {
	WindowMinutes      int     `json:"window_minutes"`
	Requests           int     `json:"requests"`
	P95MS              float64 `json:"p95_ms"`
	ErrorPercent       float64 `json:"error_percent"`
	TargetP95MS        float64 `json:"target_p95_ms"`
	TargetErrorPercent float64 `json:"target_error_percent"`
	State              string  `json:"state"`
	DroppedTraces      uint64  `json:"dropped_traces"`
}

func (s *Service) ServiceLevel(ctx context.Context) (ServiceLevel, error) {
	out := ServiceLevel{WindowMinutes: 15, TargetP95MS: 750, TargetErrorPercent: 1, State: "no_data", DroppedTraces: telemetry.Dropped()}
	cur, err := s.db.Collection("operational_traces").Find(ctx, bson.M{"at": bson.M{"$gte": time.Now().UTC().Add(-15 * time.Minute)}, "method": bson.M{"$ne": "WORKER"}, "route": bson.M{"$not": bson.M{"$regex": "^(/api/v1)?/operations|^/health"}}}, options.Find().SetProjection(bson.M{"duration_ms": 1, "status": 1}).SetSort(bson.D{{Key: "at", Value: -1}}).SetLimit(10000))
	if err != nil {
		return out, err
	}
	defer cur.Close(ctx)
	var durations []float64
	failed := 0
	for cur.Next(ctx) {
		var v struct {
			Duration float64 `bson:"duration_ms"`
			Status   int     `bson:"status"`
		}
		if err = cur.Decode(&v); err != nil {
			return out, err
		}
		durations = append(durations, v.Duration)
		if v.Status >= 500 {
			failed++
		}
	}
	if err = cur.Err(); err != nil {
		return out, err
	}
	out.Requests = len(durations)
	if len(durations) > 0 {
		out.P95MS = percentile95(durations)
		out.ErrorPercent = 100 * float64(failed) / float64(len(durations))
		out.State = "healthy"
		if out.P95MS > out.TargetP95MS || out.ErrorPercent > out.TargetErrorPercent {
			out.State = "degraded"
		}
	}
	return out, nil
}
