package integrations

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/classification"
	"intelligence-platform/internal/entities"
	"intelligence-platform/internal/jobs"
	"io"
	"net/http"
	"strings"
	"time"
)

var ErrInvalid = errors.New("invalid integration request")
var ErrForbidden = errors.New("integration access denied")
var ErrConflict = errors.New("event ID already used for different data")

type Connector struct {
	IntervalMinutes       int        `json:"interval_minutes" bson:"interval_minutes"`
	NextRunAt             *time.Time `json:"next_run_at,omitempty" bson:"next_run_at,omitempty"`
	LastSuccessAt         *time.Time `json:"last_success_at,omitempty" bson:"last_success_at,omitempty"`
	LastSyncError         string     `json:"last_sync_error,omitempty" bson:"last_sync_error,omitempty"`
	SyncAttempts          int        `json:"sync_attempts" bson:"sync_attempts"`
	PendingJobID          string     `json:"pending_job_id,omitempty" bson:"pending_job_id,omitempty"`
	ScheduleEventID       string     `json:"-" bson:"schedule_event_id,omitempty"`
	ScheduleLeaseUntil    time.Time  `json:"-" bson:"schedule_lease_until,omitempty"`
	ScheduleLease         string     `json:"-" bson:"schedule_lease,omitempty"`
	ID                    string     `json:"id" bson:"_id"`
	Owner                 string     `json:"-" bson:"owner"`
	Name                  string     `json:"name" bson:"name"`
	Kind                  string     `json:"kind" bson:"kind"`
	URL                   string     `json:"url,omitempty" bson:"url,omitempty"`
	Enabled               bool       `json:"enabled" bson:"enabled"`
	DefaultClassification string     `json:"default_classification" bson:"default_classification"`
	TokenHash             string     `json:"-" bson:"token_hash"`
	BearerCipher          string     `json:"-" bson:"bearer_cipher"`
	AuthConfigured        bool       `json:"auth_configured" bson:"-"`
	CreatedAt             time.Time  `json:"created_at" bson:"created_at"`
}
type ConnectorInput struct {
	Name                  string `json:"name" binding:"required,max=120"`
	Kind                  string `json:"kind" binding:"required,oneof=webhook api"`
	URL                   string `json:"url" binding:"max=2000"`
	BearerToken           string `json:"bearer_token" binding:"max=2048"`
	DefaultClassification string `json:"default_classification" binding:"required,oneof=public internal confidential secret"`
	Enabled               bool   `json:"enabled"`
}
type Run struct {
	ID          string              `json:"id" bson:"_id"`
	ConnectorID string              `json:"connector_id" bson:"connector_id"`
	EventID     string              `json:"event_id" bson:"event_id"`
	PayloadHash string              `json:"-" bson:"payload_hash"`
	Status      string              `json:"status" bson:"status"`
	Error       string              `json:"error,omitempty" bson:"error,omitempty"`
	JobID       string              `json:"job_id,omitempty" bson:"job_id,omitempty"`
	Progress    int                 `json:"progress" bson:"-"`
	Total       int                 `json:"total" bson:"-"`
	CreatedAt   time.Time           `json:"created_at" bson:"created_at"`
	Request     *jobs.ImportRequest `json:"-" bson:"request,omitempty"`
}
type Service struct {
	db     *mongo.Database
	jobs   *jobs.Service
	cipher cipher.AEAD
	http   *http.Client
}

func New(db *mongo.Database, j *jobs.Service, key string) (*Service, error) {
	derived := sha256.Sum256([]byte("koz-integration-credentials:" + key))
	block, e := aes.NewCipher(derived[:])
	if e != nil {
		return nil, e
	}
	gcm, e := cipher.NewGCM(block)
	if e != nil {
		return nil, e
	}
	return &Service{db: db, jobs: j, cipher: gcm, http: safeHTTPClient()}, nil
}
func (s *Service) EnsureIndexes(ctx context.Context) error {
	if _, err := s.db.Collection("integration_connectors").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "enabled", Value: 1}, {Key: "kind", Value: 1}, {Key: "next_run_at", Value: 1}}}); err != nil {
		return err
	}
	_, e := s.db.Collection("entities").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "properties.integration_id", Value: 1}, {Key: "properties.external_id", Value: 1}}, Options: options.Index().SetUnique(true).SetName("integration_external_identity").SetPartialFilterExpression(bson.M{"properties.integration_id": bson.M{"$type": "string"}, "properties.external_id": bson.M{"$type": "string"}})})
	if e != nil {
		return e
	}
	_, e = s.db.Collection("integration_runs").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "connector_id", Value: 1}, {Key: "created_at", Value: -1}}})
	return e
}
func (s *Service) admin(ctx context.Context, id string) error {
	var user struct {
		Role   string `bson:"role"`
		Status string `bson:"status"`
	}
	e := s.db.Collection("users").FindOne(ctx, bson.M{"_id": id}).Decode(&user)
	if e != nil {
		return e
	}
	if user.Role != "admin" || user.Status != "active" {
		return ErrForbidden
	}
	return nil
}
func (s *Service) encrypt(v string, id string) (string, error) {
	if v == "" {
		return "", nil
	}
	nonce := make([]byte, s.cipher.NonceSize())
	if _, e := rand.Read(nonce); e != nil {
		return "", e
	}
	return base64.RawStdEncoding.EncodeToString(s.cipher.Seal(nonce, nonce, []byte(v), []byte(id))), nil
}
func (s *Service) decrypt(v, id string) (string, error) {
	if v == "" {
		return "", nil
	}
	b, e := base64.RawStdEncoding.DecodeString(v)
	n := s.cipher.NonceSize()
	if e != nil || len(b) < n {
		return "", ErrForbidden
	}
	plain, e := s.cipher.Open(nil, b[:n], b[n:], []byte(id))
	return string(plain), e
}
func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func (s *Service) Create(ctx context.Context, owner string, in ConnectorInput) (*Connector, string, error) {
	if e := s.admin(ctx, owner); e != nil {
		return nil, "", e
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len([]rune(in.Name)) > 120 || in.Kind != "webhook" && in.Kind != "api" {
		return nil, "", ErrInvalid
	}
	if _, ok := classification.RequiredLevel(in.DefaultClassification); !ok {
		return nil, "", ErrInvalid
	}
	if in.Kind == "api" {
		if e := validateURL(in.URL); e != nil {
			return nil, "", e
		}
	} else if in.URL != "" || in.BearerToken != "" {
		return nil, "", ErrInvalid
	}
	count, e := s.db.Collection("integration_connectors").CountDocuments(ctx, bson.M{"owner": owner})
	if e != nil {
		return nil, "", e
	}
	if count >= 50 {
		return nil, "", fmt.Errorf("%w: maximum 50 connectors", ErrInvalid)
	}
	v := &Connector{ID: uuid.NewString(), Owner: owner, Name: in.Name, Kind: in.Kind, URL: in.URL, Enabled: in.Enabled, DefaultClassification: in.DefaultClassification, CreatedAt: time.Now().UTC()}
	token := ""
	if v.Kind == "webhook" {
		b := make([]byte, 32)
		if _, e = rand.Read(b); e != nil {
			return nil, "", e
		}
		token = base64.RawURLEncoding.EncodeToString(b)
		v.TokenHash = hash([]byte(token))
	}
	v.BearerCipher, e = s.encrypt(in.BearerToken, v.ID)
	if e != nil {
		return nil, "", e
	}
	_, e = s.db.Collection("integration_connectors").InsertOne(ctx, v)
	v.AuthConfigured = v.TokenHash != "" || v.BearerCipher != ""
	return v, token, e
}
func (s *Service) Get(ctx context.Context, id, owner string) (*Connector, error) {
	var v Connector
	e := s.db.Collection("integration_connectors").FindOne(ctx, bson.M{"_id": id, "owner": owner}).Decode(&v)
	v.AuthConfigured = v.TokenHash != "" || v.BearerCipher != ""
	return &v, e
}
func (s *Service) List(ctx context.Context, owner string) ([]Connector, error) {
	cur, e := s.db.Collection("integration_connectors").Find(ctx, bson.M{"owner": owner}, options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}}).SetLimit(50))
	if e != nil {
		return nil, e
	}
	defer cur.Close(ctx)
	out := []Connector{}
	e = cur.All(ctx, &out)
	for i := range out {
		out[i].AuthConfigured = out[i].TokenHash != "" || out[i].BearerCipher != ""
	}
	return out, e
}
func (s *Service) SetEnabled(ctx context.Context, id, owner string, enabled bool) (*Connector, error) {
	if e := s.admin(ctx, owner); e != nil {
		return nil, e
	}
	r, e := s.db.Collection("integration_connectors").UpdateOne(ctx, bson.M{"_id": id, "owner": owner}, bson.M{"$set": bson.M{"enabled": enabled}})
	if e != nil {
		return nil, e
	}
	if r.MatchedCount == 0 {
		return nil, mongo.ErrNoDocuments
	}
	return s.Get(ctx, id, owner)
}
func (s *Service) RotateToken(ctx context.Context, id, owner string) (string, error) {
	if e := s.admin(ctx, owner); e != nil {
		return "", e
	}
	v, e := s.Get(ctx, id, owner)
	if e != nil {
		return "", e
	}
	if v.Kind != "webhook" {
		return "", ErrInvalid
	}
	b := make([]byte, 32)
	if _, e = rand.Read(b); e != nil {
		return "", e
	}
	token := base64.RawURLEncoding.EncodeToString(b)
	_, e = s.db.Collection("integration_connectors").UpdateOne(ctx, bson.M{"_id": id, "owner": owner}, bson.M{"$set": bson.M{"token_hash": hash([]byte(token))}})
	return token, e
}
func (s *Service) Webhook(ctx context.Context, id, token, event string, b []byte) (*Run, error) {
	var v Connector
	if e := s.db.Collection("integration_connectors").FindOne(ctx, bson.M{"_id": id, "kind": "webhook", "enabled": true}).Decode(&v); e != nil {
		return nil, ErrForbidden
	}
	if subtle.ConstantTimeCompare([]byte(v.TokenHash), []byte(hash([]byte(token)))) != 1 {
		return nil, ErrForbidden
	}
	return s.ingest(ctx, &v, event, b)
}
func (s *Service) Pull(ctx context.Context, id, owner, event string) (*Run, error) {
	v, e := s.Get(ctx, id, owner)
	if e != nil {
		return nil, e
	}
	if !v.Enabled || v.Kind != "api" {
		return nil, ErrForbidden
	}
	if e = s.admin(ctx, owner); e != nil {
		return nil, e
	}
	if !validEvent(event) {
		return nil, ErrInvalid
	}
	var prior Run
	if e = s.db.Collection("integration_runs").FindOne(ctx, bson.M{"_id": hash([]byte(v.ID + ":" + event))}).Decode(&prior); e == nil && prior.Request != nil {
		job, err := s.jobs.SubmitImportKey(ctx, v.Owner, *prior.Request, "integration-"+prior.ID)
		if err != nil {
			return nil, err
		}
		prior.JobID = job.ID
		prior.Status = job.Status
		prior.Progress = job.Progress
		prior.Total = job.Total
		_, err = s.db.Collection("integration_runs").UpdateOne(ctx, bson.M{"_id": prior.ID}, bson.M{"$set": bson.M{"job_id": job.ID, "status": job.Status, "error": ""}})
		return &prior, err
	} else if e != nil && e != mongo.ErrNoDocuments {
		return nil, e
	}
	if e = validateURL(v.URL); e != nil {
		return nil, e
	}
	token, e := s.decrypt(v.BearerCipher, v.ID)
	if e != nil {
		return nil, e
	}
	request, e := http.NewRequestWithContext(ctx, "GET", v.URL, nil)
	if e != nil {
		return nil, ErrInvalid
	}
	request.Header.Set("Accept", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, e := s.http.Do(request)
	if e != nil {
		return s.recordFailure(ctx, v, event, "Upstream request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return s.recordFailure(ctx, v, event, fmt.Sprintf("Upstream HTTP %d", response.StatusCode))
	}
	b, e := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
	if e != nil || len(b) > 1<<20 {
		return s.recordFailure(ctx, v, event, "Upstream payload exceeds 1 MiB or could not be read")
	}
	return s.ingest(ctx, v, event, b)
}
func (s *Service) recordFailure(ctx context.Context, v *Connector, event, message string) (*Run, error) {
	if !validEvent(event) {
		return nil, ErrInvalid
	}
	r := &Run{ID: hash([]byte(v.ID + ":" + event)), ConnectorID: v.ID, EventID: event, Status: "failed", Error: message, CreatedAt: time.Now().UTC()}
	_, e := s.db.Collection("integration_runs").UpdateOne(ctx, bson.M{"_id": r.ID}, bson.M{"$setOnInsert": r}, options.Update().SetUpsert(true))
	if e != nil {
		return nil, e
	}
	// Retry failures must show the latest error, without modifying an event
	// that another request has already prepared or submitted successfully.
	_, e = s.db.Collection("integration_runs").UpdateOne(ctx, bson.M{"_id": r.ID, "payload_hash": "", "request": bson.M{"$exists": false}, "job_id": bson.M{"$exists": false}}, bson.M{"$set": bson.M{"status": "failed", "error": message}})
	if e != nil {
		return nil, e
	}
	return r, fmt.Errorf("%w: %s", ErrInvalid, message)
}
func validEvent(v string) bool {
	return strings.TrimSpace(v) != "" && len(v) <= 120 && !strings.ContainsAny(v, "\r\n")
}
func (s *Service) ingest(ctx context.Context, v *Connector, event string, b []byte) (*Run, error) {
	if e := s.admin(ctx, v.Owner); e != nil {
		return nil, e
	}
	if !validEvent(event) || len(b) > 1<<20 {
		return nil, ErrInvalid
	}
	id := hash([]byte(v.ID + ":" + event))
	var r Run
	e := s.db.Collection("integration_runs").FindOne(ctx, bson.M{"_id": id}).Decode(&r)
	if e != nil && e != mongo.ErrNoDocuments {
		return nil, e
	}
	payloadHash := hash(b)
	if e == nil && r.Request == nil && r.PayloadHash == "" {
		request, parseErr := s.prepare(ctx, v, b)
		if parseErr != nil {
			return s.recordFailure(ctx, v, event, parseErr.Error())
		}
		_, e = s.db.Collection("integration_runs").UpdateOne(ctx, bson.M{"_id": id, "payload_hash": "", "request": bson.M{"$exists": false}}, bson.M{"$set": bson.M{"request": request, "payload_hash": payloadHash, "status": "prepared", "error": ""}})
		if e != nil {
			return nil, e
		}
		if e = s.db.Collection("integration_runs").FindOne(ctx, bson.M{"_id": id}).Decode(&r); e != nil {
			return nil, e
		}
	}
	if e == mongo.ErrNoDocuments {
		request, parseErr := s.prepare(ctx, v, b)
		if parseErr != nil {
			return s.recordFailure(ctx, v, event, parseErr.Error())
		}
		r = Run{ID: id, ConnectorID: v.ID, EventID: event, PayloadHash: payloadHash, Request: request, Status: "prepared", CreatedAt: time.Now().UTC()}
		_, e = s.db.Collection("integration_runs").InsertOne(ctx, r)
		if mongo.IsDuplicateKeyError(e) {
			e = s.db.Collection("integration_runs").FindOne(ctx, bson.M{"_id": id}).Decode(&r)
		}
		if e != nil {
			return nil, e
		}
	}
	if r.PayloadHash != payloadHash {
		return nil, ErrConflict
	}
	if r.Request == nil {
		return nil, ErrInvalid
	}
	job, e := s.jobs.SubmitImportKey(ctx, v.Owner, *r.Request, "integration-"+id)
	if e != nil {
		r.Status = "failed"
		r.Error = e.Error()
	} else {
		r.Status = job.Status
		r.JobID = job.ID
		r.Progress = job.Progress
		r.Total = job.Total
		r.Error = ""
	}
	_, saveErr := s.db.Collection("integration_runs").UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$set": bson.M{"status": r.Status, "error": r.Error, "job_id": r.JobID}})
	if e != nil {
		return &r, e
	}
	return &r, saveErr
}
func (s *Service) prepare(ctx context.Context, v *Connector, b []byte) (*jobs.ImportRequest, error) {
	var input struct {
		Entities      []entities.ImportEntityRow       `json:"entities"`
		Relationships []entities.ImportRelationshipRow `json:"relationships"`
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	if e := decoder.Decode(&input); e != nil {
		return nil, fmt.Errorf("%w: JSON entities/relationships expected", ErrInvalid)
	}
	var extra any
	if e := decoder.Decode(&extra); e != io.EOF {
		return nil, ErrInvalid
	}
	if len(input.Entities) == 0 || len(input.Entities)+len(input.Relationships) > 2000 {
		return nil, fmt.Errorf("%w: provide 1–2000 rows", ErrInvalid)
	}
	out := &jobs.ImportRequest{Entities: []entities.ImportCommitEntity{}, Relationships: input.Relationships}
	seen := map[string]bool{}
	for i, row := range input.Entities {
		if row.Properties == nil {
			return nil, ErrInvalid
		}
		external, ok := row.Properties["external_id"].(string)
		if !ok || strings.TrimSpace(external) == "" || len(external) > 200 || seen[external] || strings.TrimSpace(row.Type) == "" || len(row.Type) > 40 {
			return nil, fmt.Errorf("%w: each entity needs a unique string external_id and type", ErrInvalid)
		}
		seen[external] = true
		row.Index = i
		row.SourceID = "integration:" + v.ID
		row.Properties["integration_id"] = v.ID
		if row.Classification == "" {
			row.Classification = v.DefaultClassification
		}
		if _, ok := classification.RequiredLevel(row.Classification); !ok {
			return nil, ErrInvalid
		}
		record := entities.ImportCommitEntity{ImportEntityRow: row, Action: entities.ImportActionCreate}
		var existing entities.Entity
		e := s.db.Collection("entities").FindOne(ctx, bson.M{"source_id": row.SourceID, "properties.external_id": external, "properties.integration_id": v.ID}).Decode(&existing)
		if e == nil {
			record.Action = entities.ImportActionMerge
			record.MatchEntityID = existing.ID
			oldLevel, ok := classification.RequiredLevel(existing.Classification)
			if !ok {
				return nil, ErrInvalid
			}
			newLevel, _ := classification.RequiredLevel(row.Classification)
			if oldLevel > newLevel {
				record.Classification = existing.Classification
			}
		} else if e != mongo.ErrNoDocuments {
			return nil, e
		}
		out.Entities = append(out.Entities, record)
	}
	for _, r := range out.Relationships {
		if r.FromIndex == nil || r.ToIndex == nil || *r.FromIndex < 0 || *r.ToIndex < 0 || *r.FromIndex >= len(out.Entities) || *r.ToIndex >= len(out.Entities) || r.FromEntityID != "" || r.ToEntityID != "" || r.Type == "" || len(r.Type) > 100 {
			return nil, fmt.Errorf("%w: relationships must reference this batch by index", ErrInvalid)
		}
	}
	return out, nil
}
func (s *Service) Runs(ctx context.Context, id, owner string) ([]Run, error) {
	if _, e := s.Get(ctx, id, owner); e != nil {
		return nil, e
	}
	cur, e := s.db.Collection("integration_runs").Find(ctx, bson.M{"connector_id": id}, options.Find().SetProjection(bson.M{"request": 0}).SetSort(bson.D{{Key: "created_at", Value: -1}}).SetLimit(50))
	if e != nil {
		return nil, e
	}
	defer cur.Close(ctx)
	out := []Run{}
	if e = cur.All(ctx, &out); e != nil {
		return nil, e
	}
	ids := make([]string, 0, len(out))
	for _, run := range out {
		if run.JobID != "" {
			ids = append(ids, run.JobID)
		}
	}
	statusByID, e := s.jobs.GetStatuses(ctx, ids, owner)
	if e != nil {
		return nil, e
	}
	for i := range out {
		if out[i].JobID != "" {
			j := statusByID[out[i].JobID]
			out[i].Status = j.Status
			out[i].Progress = j.Progress
			out[i].Total = j.Total
			if j.Error != "" {
				out[i].Error = j.Error
			}
			if j.Result != nil && len(j.Result.Errors) > 0 {
				out[i].Error = strings.Join(j.Result.Errors, "; ")
			}
		}
	}
	return out, nil
}
