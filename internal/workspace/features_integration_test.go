package workspace

import (
	"errors"
	"fmt"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"intelligence-platform/internal/savedsearch"
	"strings"
	"testing"
	"time"
)

func TestUnifiedTimelineScopePaginationAndRetainedClassificationMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	_, err := s.db.Collection("cases").UpdateOne(ctx, bson.M{"_id": "case"}, bson.M{"$set": bson.M{"created_at": now}})
	if err != nil {
		t.Fatal(err)
	}
	data := map[string][]interface{}{
		"entities":             {bson.M{"_id": "visible", "type": "person", "classification": "public", "updated_at": now}, bson.M{"_id": "hidden", "type": "person", "classification": "secret", "updated_at": now}},
		"case_entities":        {bson.M{"case_id": "case", "entity_id": "visible"}, bson.M{"case_id": "case", "entity_id": "hidden"}},
		"events":               {bson.M{"_id": "event-ok", "entity_id": "visible", "timestamp": now, "title": "Visible event"}, bson.M{"_id": "event-hidden", "entity_id": "hidden", "timestamp": now, "title": "Hidden event"}, bson.M{"_id": "orphan", "entity_id": "missing", "timestamp": now, "title": "Orphan"}},
		"case_evidence":        {bson.M{"_id": "e-ok", "case_id": "case", "classification": "public", "created_at": now, "title": "Visible evidence", "source": "Archive"}, bson.M{"_id": "e-hidden", "case_id": "case", "classification": "secret", "created_at": now, "title": "Secret"}, bson.M{"_id": "e-other", "case_id": "other", "classification": "public", "created_at": now, "title": "Other case"}},
		"case_comments":        {bson.M{"_id": "comment", "case_id": "case", "classification": "public", "created_at": now, "body": "Discussion", "author": bson.M{"id": "owner"}}},
		"case_report_versions": {bson.M{"_id": "report", "case_id": "case", "classification": "public", "created_at": now, "title": "Report", "version": 1}},
		"case_work_items":      {bson.M{"_id": "task", "case_id": "case", "updated_at": now, "title": "Task", "status": "open"}},
	}
	for collection, docs := range data {
		if _, err = s.db.Collection(collection).InsertMany(ctx, docs); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.files.Upload(ctx, "case", "case", "source.txt", "text/plain", "owner", "Archive", "", nil, strings.NewReader("source")); err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Collection("cases").UpdateOne(ctx, bson.M{"_id": "case"}, bson.M{"$set": bson.M{"classification": "public"}})
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.Timeline(ctx, "case", viewer, "all", 1, 3)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Timeline(ctx, "case", viewer, "all", 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	if first.Total != 8 || len(first.Items) != 3 || second.Total != 8 || len(second.Items) != 3 {
		t.Fatalf("pagination: %+v %+v", first, second)
	}
	seen := map[string]bool{}
	for _, i := range append(first.Items, second.Items...) {
		if seen[i.ID] {
			t.Fatalf("duplicate %s", i.ID)
		}
		seen[i.ID] = true
	}
	full, err := s.Timeline(ctx, "case", viewer, "all", 1, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range full.Items {
		if strings.Contains(i.ID, "hidden") || strings.Contains(i.ID, "other") || strings.Contains(i.ID, "orphan") {
			t.Fatalf("scope leak: %+v", i)
		}
	}
	filtered, err := s.Timeline(ctx, "case", viewer, "event", 1, 30)
	if err != nil || filtered.Total != 1 || filtered.Items[0].Title != "Visible event" {
		t.Fatalf("filter: %+v %v", filtered, err)
	}
	if _, err = s.Timeline(ctx, "case", outsider, "all", 1, 30); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("outsider access: %v", err)
	}
}

func TestSavedSearchAlertsCursorDedupAndRevocationMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	_, err := s.db.Collection("users").UpdateOne(ctx, bson.M{"_id": "owner"}, bson.M{"$set": bson.M{"role": "admin"}})
	if err != nil {
		t.Fatal(err)
	}
	a := Actor{"owner", 5, true}
	searchSvc := savedsearch.NewService(s.db, s.log)
	search, err := searchSvc.Create(ctx, "owner", savedsearch.SaveRequest{Name: "New people", Query: "Alpha", Type: "person", AlertsEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	at := search.LastCheckedAt.Add(time.Second).Truncate(time.Millisecond)
	docs := []interface{}{}
	for i := 0; i < 101; i++ {
		docs = append(docs, bson.M{"_id": fmt.Sprintf("match-%03d", i), "type": "person", "classification": "public", "properties": bson.M{"name": "Alpha"}, "created_at": at})
	}
	docs = append(docs, bson.M{"_id": "old", "type": "person", "classification": "public", "properties": bson.M{"name": "Alpha"}, "created_at": search.CreatedAt.Add(-time.Hour)}, bson.M{"_id": "wrong-type", "type": "vehicle", "classification": "public", "properties": bson.M{"name": "Alpha"}, "created_at": at})
	docs = append(docs, bson.M{"_id": "no-properties", "type": "person", "classification": "public", "properties": nil, "created_at": at})
	if _, err = s.db.Collection("entities").InsertMany(ctx, docs); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err = s.sweepSearchAlerts(ctx, at.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	notices, err := s.Notifications(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if len(notices) != 101 {
		t.Fatalf("expected 101 deduplicated matches, got %d", len(notices))
	}
	other, err := s.Notifications(ctx, outsider)
	if err != nil || len(other) != 0 {
		t.Fatalf("other user's inbox: %v %v", other, err)
	}
	if _, err = searchSvc.SetAlerts(ctx, "outsider", search.ID, false); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("foreign subscription changed: %v", err)
	}
	if _, err = searchSvc.SetAlerts(ctx, "owner", search.ID, false); err != nil {
		t.Fatal(err)
	}
	notices, err = s.Notifications(ctx, a)
	if err != nil || len(notices) != 0 {
		t.Fatalf("disabled subscription still visible: %d %v", len(notices), err)
	}
}

func TestEvidenceVerificationTamperAndScopeMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	e, err := s.AddEvidence(ctx, "case", owner, evidenceInput())
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.VerifyEvidence(ctx, "case", e.ID, owner)
	if err != nil || v.Status != "verified" {
		t.Fatalf("round trip verification: %+v %v", v, err)
	}
	if _, err = s.VerifyEvidence(ctx, "other", e.ID, outsider); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("cross-case verification: %v", err)
	}
	lowClearance := viewer
	lowClearance.Clearance = 0
	_, err = s.db.Collection("cases").UpdateOne(ctx, bson.M{"_id": "case"}, bson.M{"$set": bson.M{"classification": "public"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.VerifyEvidence(ctx, "case", e.ID, lowClearance); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("clearance verification: %v", err)
	}
	_, err = s.db.Collection("case_evidence").UpdateOne(ctx, bson.M{"_id": e.ID}, bson.M{"$set": bson.M{"source": "Edited"}})
	if err != nil {
		t.Fatal(err)
	}
	v, err = s.VerifyEvidence(ctx, "case", e.ID, owner)
	if err != nil || v.Status != "mismatch" {
		t.Fatalf("tamper verification: %+v %v", v, err)
	}
}

func TestCaseAccessCombinesPermissionsMembershipAndClearanceMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	seed := map[string][]interface{}{
		"roles":            {bson.M{"_id": "analyst-role", "name": "analyst"}, bson.M{"_id": "viewer-role", "name": "viewer"}},
		"permissions":      {bson.M{"_id": "read", "resource": "cases", "action": "read"}, bson.M{"_id": "write", "resource": "cases", "action": "write"}},
		"role_permissions": {bson.M{"role_id": "analyst-role", "permission_id": "read"}, bson.M{"role_id": "viewer-role", "permission_id": "read"}, bson.M{"role_id": "viewer-role", "permission_id": "write"}},
	}
	for name, docs := range seed {
		if _, err := s.db.Collection(name).InsertMany(ctx, docs); err != nil {
			t.Fatal(err)
		}
	}
	rights, err := s.Access(ctx, "case", owner)
	if err != nil {
		t.Fatal(err)
	}
	if !rights.CanRead || !rights.CanExport || rights.CanWrite || rights.CanReview {
		t.Fatalf("read-only account role: %+v", rights)
	}
	rights, err = s.Access(ctx, "case", viewer)
	if err != nil {
		t.Fatal(err)
	}
	if rights.CanWrite || rights.CanReview {
		t.Fatalf("project viewer may not write even with account permission: %+v", rights)
	}
	if _, err = s.Access(ctx, "case", outsider); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("outsider access summary: %v", err)
	}
	rights, err = s.Access(ctx, "case", Actor{"owner", 5, true})
	if err != nil || !rights.CanWrite || !rights.CanReview {
		t.Fatalf("admin rights: %+v %v", rights, err)
	}
}
