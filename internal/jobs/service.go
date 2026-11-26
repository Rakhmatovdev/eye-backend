// Package jobs runs durable, bounded administrative imports and exports.
package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/gridfs"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
	"intelligence-platform/internal/classification"
	"intelligence-platform/internal/entities"
	"intelligence-platform/pkg/telemetry"
)

const exportLimit = 10000
const artifactRetention = 7 * 24 * time.Hour

var ErrInvalid = errors.New("invalid job request")
var ErrConflict = errors.New("job request conflicts with existing state")
var ErrForbidden = errors.New("administrator access is required for this export")
var ErrExpired = errors.New("export has expired")

type ImportRequest = entities.ImportCommitRequest
type ExportRequest struct {
	Search         string `json:"search" bson:"search"`
	Type           string `json:"type" bson:"type"`
	Classification string `json:"classification" bson:"classification"`
}
type Job struct {
	RequestID         string                       `json:"request_id,omitempty" bson:"request_id,omitempty"`
	ID                string                       `json:"id" bson:"_id"`
	Owner             string                       `json:"owner" bson:"owner"`
	Kind              string                       `json:"kind" bson:"kind"`
	Status            string                       `json:"status" bson:"status"`
	Progress          int                          `json:"progress" bson:"progress"`
	Total             int                          `json:"total" bson:"total"`
	CreatedAt         time.Time                    `json:"created_at" bson:"created_at"`
	UpdatedAt         time.Time                    `json:"updated_at" bson:"updated_at"`
	CompletedAt       *time.Time                   `json:"completed_at,omitempty" bson:"completed_at,omitempty"`
	ExpiresAt         *time.Time                   `json:"expires_at,omitempty" bson:"expires_at,omitempty"`
	Result            *entities.ImportCommitResult `json:"result,omitempty" bson:"result,omitempty"`
	Error             string                       `json:"error,omitempty" bson:"error,omitempty"`
	Truncated         bool                         `json:"truncated,omitempty" bson:"truncated,omitempty"`
	ArtifactExpired   bool                         `json:"artifact_expired,omitempty" bson:"artifact_expired,omitempty"`
	DownloadAvailable bool                         `json:"download_available" bson:"-"`
	ArtifactID        interface{}                  `json:"-" bson:"artifact_id,omitempty"`
	WorkerID          string                       `json:"-" bson:"worker_id,omitempty"`
	LeaseExpiresAt    time.Time                    `json:"-" bson:"lease_expires_at,omitempty"`
	RequestKey        string                       `json:"-" bson:"request_key,omitempty"`
	PayloadHash       string                       `json:"-" bson:"payload_hash,omitempty"`
	Import            *ImportRequest               `json:"-" bson:"import,omitempty"`
	Export            *ExportRequest               `json:"-" bson:"export,omitempty"`
}
type Service struct {
	db                *mongo.Database
	entity            *entities.Service
	log               *zap.Logger
	bucket            *gridfs.Bucket
	workerID          string
	leaseDuration     time.Duration
	heartbeatInterval time.Duration
}

func New(db *mongo.Database, e *entities.Service, log *zap.Logger) (*Service, error) {
	b, err := gridfs.NewBucket(db, options.GridFSBucket().SetName("job_artifacts"))
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = zap.NewNop()
	}
	return &Service{db: db, entity: e, log: log, bucket: b, workerID: uuid.NewString(), leaseDuration: time.Minute, heartbeatInterval: time.Second}, nil
}
func (s *Service) col() *mongo.Collection { return s.db.Collection("background_jobs") }
func (s *Service) EnsureIndexes(ctx context.Context) error {
	_, err := s.col().Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "owner", Value: 1}, {Key: "created_at", Value: -1}}},
		{Keys: bson.D{{Key: "status", Value: 1}, {Key: "created_at", Value: 1}}},
		{Keys: bson.D{{Key: "status", Value: 1}, {Key: "lease_expires_at", Value: 1}}},
		{Keys: bson.D{{Key: "expires_at", Value: 1}}},
		{Keys: bson.D{{Key: "owner", Value: 1}, {Key: "request_key", Value: 1}}, Options: options.Index().SetUnique(true).SetPartialFilterExpression(bson.M{"request_key": bson.M{"$type": "string"}})},
	})
	return err
}
func validateImport(req ImportRequest) error {
	n := len(req.Entities) + len(req.Relationships)
	if n == 0 || n > 10000 {
		return fmt.Errorf("%w: provide 1–10000 rows", ErrInvalid)
	}
	seen := map[int]bool{}
	for _, r := range req.Entities {
		if r.Index < 0 || seen[r.Index] {
			return fmt.Errorf("%w: row indexes must be unique and nonnegative", ErrInvalid)
		}
		seen[r.Index] = true
		if r.Action == entities.ImportActionSkip {
			continue
		}
		if r.Action != entities.ImportActionCreate && r.Action != entities.ImportActionMerge {
			return fmt.Errorf("%w: unsupported row action", ErrInvalid)
		}
		if strings.TrimSpace(r.Type) == "" {
			return fmt.Errorf("%w: entity type is required", ErrInvalid)
		}
		if _, ok := classification.RequiredLevel(r.Classification); !ok {
			return fmt.Errorf("%w: invalid entity classification", ErrInvalid)
		}
		if r.Action == entities.ImportActionMerge && r.MatchEntityID == "" {
			return fmt.Errorf("%w: merge target is required", ErrInvalid)
		}
	}
	return nil
}
func (s *Service) SubmitImport(ctx context.Context, owner string, req ImportRequest) (*Job, error) {
	return s.SubmitImportKey(ctx, owner, req, "")
}
func (s *Service) SubmitImportKey(ctx context.Context, owner string, req ImportRequest, key string) (*Job, error) {
	if err := validateImport(req); err != nil {
		return nil, err
	}
	return s.create(ctx, owner, "import", &req, nil, len(req.Entities)+len(req.Relationships), key)
}
func (s *Service) SubmitExport(ctx context.Context, owner string, req ExportRequest) (*Job, error) {
	return s.SubmitExportKey(ctx, owner, req, "")
}
func (s *Service) SubmitExportKey(ctx context.Context, owner string, req ExportRequest, key string) (*Job, error) {
	if len(req.Search) > 500 || len(req.Type) > 100 {
		return nil, fmt.Errorf("%w: export filter is too long", ErrInvalid)
	}
	if req.Classification != "" && req.Classification != "all" {
		if _, ok := classification.RequiredLevel(req.Classification); !ok {
			return nil, fmt.Errorf("%w: invalid classification", ErrInvalid)
		}
	}
	return s.create(ctx, owner, "export", nil, &req, 0, key)
}
func (s *Service) create(ctx context.Context, owner, kind string, imp *ImportRequest, exp *ExportRequest, total int, key string) (*Job, error) {
	if owner == "" || len(key) > 128 || strings.ContainsAny(key, "\r\n") {
		return nil, ErrInvalid
	}
	payload, err := json.Marshal(struct {
		Kind   string
		Import *ImportRequest
		Export *ExportRequest
	}{kind, imp, exp})
	if err != nil || len(payload) > 1<<20 {
		return nil, fmt.Errorf("%w: payload must fit in 1 MiB", ErrInvalid)
	}
	hash := sha256.Sum256(payload)
	now := time.Now().UTC()
	j := &Job{RequestID: telemetry.ID(ctx), ID: uuid.NewString(), Owner: owner, Kind: kind, Status: "queued", Total: total, CreatedAt: now, UpdatedAt: now, Import: imp, Export: exp, RequestKey: key, PayloadHash: hex.EncodeToString(hash[:])}
	_, err = s.col().InsertOne(ctx, j)
	if mongo.IsDuplicateKeyError(err) && key != "" {
		var old Job
		if e := s.col().FindOne(ctx, bson.M{"owner": owner, "request_key": key}).Decode(&old); e != nil {
			return nil, e
		}
		if old.PayloadHash != j.PayloadHash {
			return nil, fmt.Errorf("%w: idempotency key was used for a different request", ErrConflict)
		}
		old.decorate()
		return &old, nil
	}
	if err != nil {
		return nil, err
	}
	return j, nil
}
func (j *Job) decorate() {
	j.DownloadAvailable = j.Kind == "export" && j.Status == "completed" && j.ArtifactID != nil && !j.ArtifactExpired && (j.ExpiresAt == nil || j.ExpiresAt.After(time.Now()))
}
func (s *Service) Get(ctx context.Context, id, owner string, admin bool) (*Job, error) {
	f := bson.M{"_id": id}
	if !admin {
		f["owner"] = owner
	}
	var j Job
	err := s.col().FindOne(ctx, f, options.FindOne().SetProjection(bson.M{"import": 0, "export": 0})).Decode(&j)
	j.decorate()
	return &j, err
}
func (s *Service) List(ctx context.Context, owner string) ([]Job, error) {
	cur, err := s.col().Find(ctx, bson.M{"owner": owner}, options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}, {Key: "_id", Value: -1}}).SetLimit(50).SetProjection(bson.M{"import": 0, "export": 0}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	items := []Job{}
	if err = cur.All(ctx, &items); err != nil {
		return nil, err
	}
	for i := range items {
		items[i].decorate()
	}
	return items, nil
}
func (s *Service) Cancel(ctx context.Context, id, owner string, admin bool) error {
	f := bson.M{"_id": id, "status": "queued"}
	if !admin {
		f["owner"] = owner
	}
	now := time.Now().UTC()
	r, err := s.col().UpdateOne(ctx, f, bson.M{"$set": bson.M{"status": "canceled", "updated_at": now, "completed_at": now}, "$unset": bson.M{"import": "", "export": ""}})
	if err != nil {
		return err
	}
	if r.MatchedCount > 0 {
		return nil
	}
	f["status"] = bson.M{"$in": bson.A{"running", "cancel_requested"}}
	r, err = s.col().UpdateOne(ctx, f, bson.M{"$set": bson.M{"status": "cancel_requested", "updated_at": now}})
	if err != nil {
		return err
	}
	if r.MatchedCount == 0 {
		return ErrConflict
	}
	return nil
}
func (s *Service) Download(ctx context.Context, id, owner string, admin bool) (*Job, *gridfs.DownloadStream, error) {
	// These artifacts were generated with admin scope. Owning a past job does
	// not grant permission to download it after an administrator loses that role.
	if !admin {
		return nil, nil, ErrForbidden
	}
	j, err := s.Get(ctx, id, owner, admin)
	if err != nil {
		return nil, nil, err
	}
	if j.ArtifactExpired || (j.ExpiresAt != nil && !j.ExpiresAt.After(time.Now())) {
		return nil, nil, ErrExpired
	}
	if !j.DownloadAvailable {
		return nil, nil, ErrConflict
	}
	b, err := gridfs.NewBucket(s.db, options.GridFSBucket().SetName("job_artifacts"))
	if err != nil {
		return nil, nil, err
	}
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Minute))
	ds, err := b.OpenDownloadStream(j.ArtifactID)
	return j, ds, err
}
