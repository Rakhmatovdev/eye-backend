package operations

import (
	"context"
	"errors"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
	"intelligence-platform/internal/ai"
	"intelligence-platform/pkg/telemetry"
	"os"
	"path/filepath"
	"time"
)

var ErrInvalid = errors.New("invalid operations request")
var ErrDisabled = errors.New("configure BACKUP_KEY (at least 32 characters) to enable encrypted backups")
var ErrIntegrity = errors.New("backup integrity check failed")

type Service struct {
	db        *mongo.Database
	root, key string
	log       *zap.Logger
	worker    string
	ai        *ai.Service
	version   string
}
type Job struct {
	ID          string     `json:"id" bson:"_id"`
	Kind        string     `json:"kind" bson:"kind"`
	BackupID    string     `json:"backup_id,omitempty" bson:"backup_id,omitempty"`
	Status      string     `json:"status" bson:"status"`
	RequestID   string     `json:"request_id,omitempty" bson:"request_id,omitempty"`
	Owner       string     `json:"owner" bson:"owner"`
	At          time.Time  `json:"created_at" bson:"created_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty" bson:"completed_at,omitempty"`
	Error       string     `json:"error,omitempty" bson:"error,omitempty"`
	Size        int64      `json:"size" bson:"size"`
	SHA256      string     `json:"sha256,omitempty" bson:"sha256,omitempty"`
	Documents   int        `json:"documents" bson:"documents"`
	Collections int        `json:"collections" bson:"collections"`
	VerifiedAt  *time.Time `json:"verified_at,omitempty" bson:"verified_at,omitempty"`
}
type Settings struct {
	ID            string     `json:"-" bson:"_id"`
	IntervalHours int        `json:"interval_hours" bson:"interval_hours"`
	RetentionDays int        `json:"retention_days" bson:"retention_days"`
	NextAt        *time.Time `json:"next_at,omitempty" bson:"next_at,omitempty"`
	KeyConfigured bool       `json:"key_configured" bson:"-"`
}

func New(db *mongo.Database, root, key string, log *zap.Logger) (*Service, error) {
	absolute, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = zap.NewNop()
	}
	if len(key) >= 32 {
		if err = os.MkdirAll(absolute, 0700); err != nil {
			return nil, err
		}
	}
	return &Service{db: db, root: absolute, key: key, log: log, worker: uuid.NewString()}, nil
}
func (s *Service) SetAI(service *ai.Service) { s.ai = service }
func (s *Service) SetVersion(version string) { s.version = version }
func (s *Service) EnsureIndexes(ctx context.Context) error {
	_, err := s.db.Collection("operational_traces").Indexes().CreateMany(ctx, []mongo.IndexModel{{Keys: bson.D{{Key: "at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(7 * 86400)}, {Keys: bson.D{{Key: "parent_id", Value: 1}, {Key: "at", Value: -1}}}})
	if err != nil {
		return err
	}
	_, err = s.db.Collection("operational_jobs").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "status", Value: 1}, {Key: "created_at", Value: 1}}})
	return err
}
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	v := Settings{ID: "backups", RetentionDays: 14}
	err := s.db.Collection("operational_settings").FindOne(ctx, bson.M{"_id": "backups"}).Decode(&v)
	if errors.Is(err, mongo.ErrNoDocuments) {
		err = nil
	}
	v.KeyConfigured = len(s.key) >= 32
	return v, err
}
func (s *Service) SaveSettings(ctx context.Context, v Settings) (Settings, error) {
	if v.IntervalHours < 0 || v.IntervalHours > 168 || v.RetentionDays < 1 || v.RetentionDays > 90 {
		return v, ErrInvalid
	}
	if v.IntervalHours > 0 && len(s.key) < 32 {
		return v, ErrDisabled
	}
	v.ID = "backups"
	v.NextAt = nil
	if v.IntervalHours > 0 {
		next := time.Now().UTC().Add(time.Duration(v.IntervalHours) * time.Hour)
		v.NextAt = &next
	}
	_, err := s.db.Collection("operational_settings").ReplaceOne(ctx, bson.M{"_id": "backups"}, v, options.Replace().SetUpsert(true))
	v.KeyConfigured = len(s.key) >= 32
	return v, err
}
func (s *Service) Submit(ctx context.Context, owner, kind, backupID string) (*Job, error) {
	if len(s.key) < 32 {
		return nil, ErrDisabled
	}
	if kind != "backup" && kind != "verify" {
		return nil, ErrInvalid
	}
	if kind == "verify" {
		if !validBackupID(backupID) {
			return nil, ErrInvalid
		}
		var backup Job
		if err := s.db.Collection("operational_jobs").FindOne(ctx, bson.M{"_id": backupID, "kind": "backup", "status": "completed"}).Decode(&backup); err != nil {
			return nil, err
		}
	}
	queued, err := s.db.Collection("operational_jobs").CountDocuments(ctx, bson.M{"status": bson.M{"$in": bson.A{"queued", "running"}}})
	if err != nil {
		return nil, err
	}
	if queued >= 10 {
		return nil, ErrInvalid
	}
	j := &Job{ID: uuid.NewString(), Kind: kind, BackupID: backupID, Owner: owner, Status: "queued", At: time.Now().UTC(), RequestID: telemetry.ID(ctx)}
	_, err = s.db.Collection("operational_jobs").InsertOne(ctx, j)
	return j, err
}
func validBackupID(id string) bool { u, err := uuid.Parse(id); return err == nil && u.String() == id }
func (s *Service) Jobs(ctx context.Context) ([]Job, error) {
	cur, err := s.db.Collection("operational_jobs").Find(ctx, bson.M{}, options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}}).SetLimit(50))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	out := []Job{}
	err = cur.All(ctx, &out)
	return out, err
}
func (s *Service) Traces(ctx context.Context, id string) ([]telemetry.Trace, error) {
	filter := bson.M{}
	if id != "" {
		if !telemetry.ValidID(id) {
			return nil, ErrInvalid
		}
		filter["$or"] = bson.A{bson.M{"_id": id}, bson.M{"parent_id": id}}
	}
	cur, err := s.db.Collection("operational_traces").Find(ctx, filter, options.Find().SetSort(bson.D{{Key: "at", Value: -1}}).SetLimit(100))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	out := []telemetry.Trace{}
	err = cur.All(ctx, &out)
	return out, err
}
func (s *Service) Run(ctx context.Context) {
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		poll := time.NewTicker(2 * time.Second)
		defer poll.Stop()
		maintenance := time.NewTicker(time.Minute)
		defer maintenance.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-poll.C:
				s.runOne(ctx)
			case <-maintenance.C:
				s.maintenance(ctx)
			}
		}
	}()
	flush := time.NewTicker(time.Second)
	defer flush.Stop()
	batch := []interface{}{}
	write := func() {
		if len(batch) == 0 {
			return
		}
		bounded, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := s.db.Collection("operational_traces").InsertMany(bounded, batch, options.InsertMany().SetOrdered(false)); err != nil {
			s.log.Warn("Trace persistence failed", zap.Error(err))
		}
		batch = nil
	}
	for {
		select {
		case <-ctx.Done():
			select {
			case <-workerDone:
			case <-time.After(10 * time.Second):
				s.log.Warn("Backup worker shutdown timed out")
			}
			for {
				select {
				case trace := <-telemetry.Queue():
					batch = append(batch, trace)
					if len(batch) >= 50 {
						write()
					}
				default:
					write()
					return
				}
			}
		case trace := <-telemetry.Queue():
			batch = append(batch, trace)
			if len(batch) >= 50 {
				write()
			}
		case <-flush.C:
			write()
		}
	}
}
func (s *Service) maintenance(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	settings, err := s.Settings(ctx)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	_, _ = s.db.Collection("operational_jobs").UpdateMany(ctx, bson.M{"status": "running", "started_at": bson.M{"$lt": now.Add(-3 * time.Minute)}}, bson.M{"$set": bson.M{"status": "interrupted", "error": "Worker interrupted; create a new backup or verification."}})
	if settings.IntervalHours > 0 && settings.NextAt != nil && !settings.NextAt.After(now) {
		j := Job{ID: uuid.NewString(), Kind: "backup", Owner: "scheduler", At: now, Status: "queued"}
		session, e := s.db.Client().StartSession()
		if e == nil {
			defer session.EndSession(ctx)
			_, e = session.WithTransaction(ctx, func(sc mongo.SessionContext) (interface{}, error) {
				result, e := s.db.Collection("operational_settings").UpdateOne(sc, bson.M{"_id": "backups", "next_at": *settings.NextAt, "interval_hours": settings.IntervalHours}, bson.M{"$set": bson.M{"next_at": now.Add(time.Duration(settings.IntervalHours) * time.Hour)}})
				if e != nil {
					return nil, e
				}
				if result.ModifiedCount == 1 {
					_, e = s.db.Collection("operational_jobs").InsertOne(sc, j)
				}
				return nil, e
			})
			if e != nil {
				s.log.Warn("Backup schedule transaction failed", zap.Error(e))
			}
		}
	}
	cur, err := s.db.Collection("operational_jobs").Find(ctx, bson.M{"kind": "backup", "status": "completed", "created_at": bson.M{"$lt": now.Add(-time.Duration(settings.RetentionDays) * 24 * time.Hour)}})
	if err != nil {
		return
	}
	defer cur.Close(ctx)
	for cur.Next(ctx) {
		var j Job
		if cur.Decode(&j) != nil || !validBackupID(j.ID) {
			continue
		}
		if err = os.Remove(filepath.Join(s.root, j.ID+".kzb")); err == nil || os.IsNotExist(err) {
			_, _ = s.db.Collection("operational_jobs").UpdateByID(ctx, j.ID, bson.M{"$set": bson.M{"status": "expired"}})
		}
	}
}
func (s *Service) runOne(ctx context.Context) {
	if len(s.key) < 32 {
		return
	}
	now := time.Now().UTC()
	lock := s.db.Collection("operational_locks")
	_, err := lock.UpdateOne(ctx, bson.M{"_id": "backup-worker", "$or": bson.A{bson.M{"until": bson.M{"$lte": now}}, bson.M{"until": bson.M{"$exists": false}}}}, bson.M{"$set": bson.M{"worker": s.worker, "until": now.Add(3 * time.Minute)}}, options.Update().SetUpsert(true))
	if err != nil {
		return
	}
	defer lock.UpdateOne(context.Background(), bson.M{"_id": "backup-worker", "worker": s.worker}, bson.M{"$set": bson.M{"until": time.Now().UTC()}})
	var j Job
	err = s.db.Collection("operational_jobs").FindOneAndUpdate(ctx, bson.M{"status": "queued"}, bson.M{"$set": bson.M{"status": "running", "started_at": now}}, options.FindOneAndUpdate().SetSort(bson.D{{Key: "created_at", Value: 1}}).SetReturnDocument(options.After)).Decode(&j)
	if err != nil {
		return
	}
	task, finish := telemetry.Begin(ctx, j.RequestID, "WORKER", "operations/"+j.Kind)
	task, cancel := context.WithTimeout(task, 90*time.Second)
	defer cancel()
	status := 500
	defer func() { finish(status) }()
	if j.Kind == "backup" {
		err = s.createBackup(task, &j)
	} else if j.Kind == "verify" {
		err = s.verifyBackup(task, &j)
	} else {
		err = ErrInvalid
	}
	end := time.Now().UTC()
	j.CompletedAt = &end
	j.Status = "completed"
	status = 200
	if err != nil {
		status = 500
		j.Status = "failed"
		j.Error = "Operation failed. Check server logs using the request ID."
		s.log.Warn("Backup operation failed", zap.String("job_id", j.ID), zap.Error(err))
	}
	finishCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	_, _ = s.db.Collection("operational_jobs").ReplaceOne(finishCtx, bson.M{"_id": j.ID, "status": "running"}, j)
}
