package ai

import (
	"context"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"
	"go.uber.org/zap"
	"strings"
	"testing"
	"time"
)

func TestGroundedResponseValidatesEveryReference(t *testing.T) {
	e := newEvidence("E1", "entity-1", "internal", `{"name":"A"}`, time.Now())
	good := `{"claims":[{"text":"Entity name is A","kind":"observation","citation_ids":["E1"]},{"text":"This may indicate a link","kind":"inference","citation_ids":["E1"]}]}`
	resp, ok := groundedResponse(good, "test-model", []Evidence{e})
	if !ok || resp.Grounding != "references_checked" || len(resp.Citations) != 1 || len(resp.Claims) != 2 || !strings.Contains(resp.Reply, "Inference:") || !strings.Contains(resp.Reply, "[E1]") {
		t.Fatalf("unexpected response: %+v %v", resp, ok)
	}
	for _, raw := range []string{
		`{"claims":[{"text":"unsupported","kind":"observation","citation_ids":["E9"]}]}`,
		`{"claims":[{"text":"no refs","kind":"observation","citation_ids":[]}]}`,
		`plain unstructured model text`,
		`{"claims":[{"text":"kind spoof","kind":"fact","citation_ids":["E1"]}]}`,
	} {
		if _, ok := groundedResponse(raw, "test-model", []Evidence{e}); ok {
			t.Errorf("accepted unsupported output %q", raw)
		}
	}
}

func TestGatherEvidenceUsesServerScopeAndHashesSnapshot(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("clearance and explicit ids constrain database query", func(mt *mtest.T) {
		entity := bson.D{{Key: "_id", Value: "e-1"}, {Key: "type", Value: "person"}, {Key: "classification", Value: "public"}, {Key: "source_id", Value: "src-1"}, {Key: "properties", Value: bson.D{{Key: "name", Value: "A"}}}}
		mt.AddMockResponses(
			mtest.CreateCursorResponse(0, mt.DB.Name()+".entities", mtest.FirstBatch, entity),
			mtest.CreateCursorResponse(0, mt.DB.Name()+".attachments.files", mtest.FirstBatch),
		)
		svc := NewService(mt.DB, zap.NewNop(), Config{})
		got, err := svc.gatherEvidence(context.Background(), []string{"e-1"}, Scope{Clearance: 1})
		if err != nil {
			mt.Fatal(err)
		}
		if len(got) != 1 || got[0].EntityID != "e-1" || got[0].Classification != "public" || len(got[0].SnapshotSHA256) != 64 {
			mt.Fatalf("evidence: %+v", got)
		}
		filter := mt.GetStartedEvent().Command.Lookup("filter").Document()
		if filter.Lookup("classification").Document().Lookup("$in").Type != bson.TypeArray || filter.Lookup("_id").Document().Lookup("$in").Type != bson.TypeArray {
			mt.Fatalf("unscoped entity query: %v", filter)
		}
	})
	mt.Run("database errors do not turn into an empty evidence snapshot", func(mt *mtest.T) {
		mt.AddMockResponses(mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 2, Message: "database unavailable"}))
		_, err := NewService(mt.DB, zap.NewNop(), Config{}).gatherEvidence(context.Background(), nil, Scope{Clearance: 1})
		if err == nil {
			mt.Fatal("expected retrieval error")
		}
	})
}

func TestSnapshotDigestAndFallbackAreExplicit(t *testing.T) {
	e := newEvidence("E1", "entity-1", "public", "source excerpt", time.Now())
	if len(e.SnapshotSHA256) != 64 || e.SnapshotSHA256 == "" {
		t.Fatalf("bad digest %q", e.SnapshotSHA256)
	}
	fallback := evidenceFallback([]Evidence{e})
	if fallback.Grounding != "insufficient_evidence" || len(fallback.Claims) != 0 || len(fallback.Citations) != 1 {
		t.Fatalf("fallback pretended to support a claim: %+v", fallback)
	}
	if !strings.Contains(evidencePrompt([]Evidence{e}), "bounded sample") {
		t.Fatal("missing sample scope disclosure")
	}
}

func TestHistoryAuthorizationUsesStoredSnapshotClassification(t *testing.T) {
	service := NewService(nil, zap.NewNop(), Config{})
	legacy := &ChatHistoryEntry{}
	if ok, err := service.historyAllowed(context.Background(), legacy, Scope{Clearance: 1}); err != nil || ok {
		t.Fatalf("legacy history visible to analyst: %v %v", ok, err)
	}
	if ok, err := service.historyAllowed(context.Background(), legacy, Scope{Admin: true}); err != nil || !ok {
		t.Fatalf("legacy history not visible to admin: %v %v", ok, err)
	}
	secret := &ChatHistoryEntry{ContextEvidence: []Evidence{{EntityID: "e1", Classification: "secret"}}}
	if ok, err := service.historyAllowed(context.Background(), secret, Scope{Clearance: 1}); err != nil || ok {
		t.Fatalf("secret history visible to analyst: %v %v", ok, err)
	}
}
