package integrations

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
	"intelligence-platform/internal/entities"
	"intelligence-platform/internal/jobs"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPublicHTTPSAndEncryption(t *testing.T) {
	for _, raw := range []string{"http://example.org", "https://localhost/data", "https://127.0.0.1/data", "https://10.0.0.1", "https://[::1]", "https://user:pass@example.org", "https://example.org:8443", "https://example.org?token=x", "https://example.org#data"} {
		if validateURL(raw) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	if e := validateURL("https://api.example.org/v1/data"); e != nil {
		t.Fatal(e)
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "192.0.2.1", "::1", "fc00::1", "fe80::1", "64:ff9b::7f00:1", "2001:db8::1", "fec0::1", "2002:7f00:1::", "2001::1"} {
		if publicIP(net.ParseIP(ip)) {
			t.Fatalf("accepted private/reserved %s", ip)
		}
	}
	if !publicIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("public IP rejected")
	}
	s, e := New(nil, nil, "test-key")
	if e != nil {
		t.Fatal(e)
	}
	encrypted, e := s.encrypt("secret-token", "connector-1")
	if e != nil || strings.Contains(encrypted, "secret-token") {
		t.Fatal("plaintext token stored")
	}
	plain, e := s.decrypt(encrypted, "connector-1")
	if e != nil || plain != "secret-token" {
		t.Fatal("decryption failed")
	}
	if _, e = s.decrypt(encrypted, "connector-2"); e == nil {
		t.Fatal("ciphertext portable across connectors")
	}
	b, _ := json.Marshal(Connector{TokenHash: "HIDDEN-HASH", BearerCipher: encrypted})
	if strings.Contains(string(b), encrypted) || strings.Contains(string(b), "HIDDEN-HASH") {
		t.Fatal("secret serialized")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestIntegrationIdempotenceRetryUpsertAndRevocationMongo(t *testing.T) {
	uri := os.Getenv("KOZ_TEST_MONGO_URI")
	if uri == "" {
		t.Skip("KOZ_TEST_MONGO_URI required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, e := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if e != nil {
		t.Fatal(e)
	}
	db := client.Database("koz_integrations_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
	t.Cleanup(func() {
		c, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = db.Drop(c)
		_ = client.Disconnect(c)
	})
	_, e = db.Collection("users").InsertOne(ctx, bson.M{"_id": "admin", "role": "admin", "status": "active", "clearance_level": 5})
	if e != nil {
		t.Fatal(e)
	}
	es := entities.NewService(db, zap.NewNop())
	js, e := jobs.New(db, es, zap.NewNop())
	if e != nil {
		t.Fatal(e)
	}
	if e = js.EnsureIndexes(ctx); e != nil {
		t.Fatal(e)
	}
	s, e := New(db, js, "key")
	if e != nil {
		t.Fatal(e)
	}
	if e = s.EnsureIndexes(ctx); e != nil {
		t.Fatal(e)
	}
	connector, token, e := s.Create(ctx, "admin", ConnectorInput{Name: "Webhook", Kind: "webhook", Enabled: true, DefaultClassification: "internal"})
	if e != nil {
		t.Fatal(e)
	}
	payload := []byte(`{"entities":[{"type":"person","properties":{"external_id":"x1","label":"Alice"}}]}`)
	if _, e = s.Webhook(ctx, connector.ID, "wrong", "event1", payload); !errors.Is(e, ErrForbidden) {
		t.Fatal("wrong token accepted")
	}
	run, e := s.Webhook(ctx, connector.ID, token, "event1", payload)
	if e != nil {
		t.Fatal(e)
	}
	_, e = db.Collection("entities").InsertOne(ctx, bson.M{"_id": "already-created", "source_id": "integration:" + connector.ID, "classification": "secret", "type": "person", "properties": bson.M{"external_id": "x1", "integration_id": connector.ID, "label": "Alice"}})
	if e != nil {
		t.Fatal(e)
	}
	replay, e := s.Webhook(ctx, connector.ID, token, "event1", payload)
	if e != nil || replay.JobID != run.JobID {
		t.Fatalf("replay recomputed prepared rows: %v", e)
	}
	if _, e = s.Webhook(ctx, connector.ID, token, "event1", append(payload, ' ')); !errors.Is(e, ErrConflict) {
		t.Fatal("event collision not detected")
	}
	next, e := s.Webhook(ctx, connector.ID, token, "event2", payload)
	if e != nil {
		t.Fatal(e)
	}
	var job jobs.Job
	e = db.Collection("background_jobs").FindOne(ctx, bson.M{"_id": next.JobID}).Decode(&job)
	if e != nil || job.Import.Entities[0].Action != entities.ImportActionMerge || job.Import.Entities[0].Classification != "secret" {
		t.Fatal("upsert downgraded classification")
	}
	foreign := []byte(`{"entities":[{"type":"person","properties":{"external_id":"x2"}}],"relationships":[{"entity_id_from":"already-created","entity_id_to":"outside","type":"link"}]}`)
	if _, e = s.Webhook(ctx, connector.ID, token, "invalid", foreign); e == nil {
		t.Fatal("cross-batch endpoint accepted")
	}
	api, _, e := s.Create(ctx, "admin", ConnectorInput{Name: "API", Kind: "api", URL: "https://api.example.org/data", Enabled: true, DefaultClassification: "public", BearerToken: "upstream-token"})
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	s.http = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Header.Get("Authorization") != "Bearer upstream-token" {
			t.Fatal("missing upstream auth")
		}
		if calls == 1 {
			return nil, fmt.Errorf("temporary offline")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(payload))), Header: make(http.Header)}, nil
	})}
	if _, e = s.Pull(ctx, api.ID, "admin", "retry-event"); e == nil {
		t.Fatal("failure not surfaced")
	}
	retry, e := s.Pull(ctx, api.ID, "admin", "retry-event")
	if e != nil || retry.JobID == "" {
		t.Fatalf("failed event cannot recover: %v", e)
	}
	again, e := s.Pull(ctx, api.ID, "admin", "retry-event")
	if e != nil || again.JobID != retry.JobID || calls != 2 {
		t.Fatal("retry fetched upstream twice")
	}
	if _, e = s.recordFailure(ctx, api, "failure-history", "First failure"); e == nil {
		t.Fatal("failure not returned")
	}
	if _, e = s.recordFailure(ctx, api, "failure-history", "Latest failure"); e == nil {
		t.Fatal("retry failure not returned")
	}
	var failed Run
	if e = db.Collection("integration_runs").FindOne(ctx, bson.M{"_id": hash([]byte(api.ID + ":failure-history"))}).Decode(&failed); e != nil || failed.Error != "Latest failure" {
		t.Fatalf("stale failure history: %+v %v", failed, e)
	}
	if _, e = s.recordFailure(ctx, api, "retry-event", "Late racing failure"); e == nil {
		t.Fatal("failure not returned")
	}
	if e = db.Collection("integration_runs").FindOne(ctx, bson.M{"_id": retry.ID}).Decode(&failed); e != nil || failed.JobID != retry.JobID || failed.Error != "" {
		t.Fatal("failure overwrote accepted event")
	}
	rotated, e := s.RotateToken(ctx, connector.ID, "admin")
	if e != nil || rotated == token {
		t.Fatal("token did not rotate")
	}
	if _, e = s.Webhook(ctx, connector.ID, token, "old-token", payload); !errors.Is(e, ErrForbidden) {
		t.Fatal("old token still works")
	}
	_, e = db.Collection("users").UpdateByID(ctx, "admin", bson.M{"$set": bson.M{"status": "suspended"}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Webhook(ctx, connector.ID, rotated, "revoked", payload); !errors.Is(e, ErrForbidden) {
		t.Fatal("suspended owner still ingests")
	}
}
