package workspace

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"intelligence-platform/internal/cases"
	"io"
	"strings"
	"testing"
	"time"
)

func TestOperationsPresenceAndCompareSwapMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	if _, e := s.TouchPresence(ctx, "case", outsider, "graph"); e == nil {
		t.Fatal("outside presence accepted")
	}
	if _, e := s.TouchPresence(ctx, "case", reviewer, "graph", "tab-1"); e != nil {
		t.Fatal(e)
	}
	if _, e := s.TouchPresence(ctx, "case", reviewer, "reports", "tab-2"); e != nil {
		t.Fatal(e)
	}
	got, e := s.Presence(ctx, "case", owner)
	if e != nil || len(got) != 1 || got[0].Area != "reports" {
		t.Fatalf("dedupe: %+v %v", got, e)
	}
	_, e = s.db.Collection("case_presence").DeleteOne(ctx, bson.M{"_id": "case:reviewer:tab-2"})
	if e != nil {
		t.Fatal(e)
	}
	got, e = s.Presence(ctx, "case", owner)
	if e != nil || len(got) != 1 || got[0].Area != "graph" {
		t.Fatal("one tab removed another")
	}
	_, e = s.db.Collection("users").UpdateByID(ctx, "reviewer", bson.M{"$set": bson.M{"status": "suspended"}})
	if e != nil {
		t.Fatal(e)
	}
	got, e = s.Presence(ctx, "case", owner)
	if e != nil || len(got) != 0 {
		t.Fatal("inactive presence leaked")
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	_, e = s.db.Collection("cases").UpdateByID(ctx, "case", bson.M{"$set": bson.M{"updated_at": now}})
	if e != nil {
		t.Fatal(e)
	}
	first, second := "first", "second"
	updated, e := s.cases.Update(ctx, "case", cases.UpdateCaseRequest{Description: &first, ExpectedUpdatedAt: &now})
	if e != nil {
		t.Fatal(e)
	}
	if !updated.UpdatedAt.After(now) {
		t.Fatal("timestamp not advanced")
	}
	if _, e = s.cases.Update(ctx, "case", cases.UpdateCaseRequest{Description: &second, ExpectedUpdatedAt: &now}); !errors.Is(e, cases.ErrCaseChanged) {
		t.Fatalf("stale write: %v", e)
	}
}
func TestGroundedDraftAndScopedArchiveMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	file, e := s.files.Upload(ctx, "case", "case", "original.txt", "text/plain", "owner", "", "", nil, strings.NewReader("source bytes"))
	if e != nil {
		t.Fatal(e)
	}
	in := evidenceInput()
	in.AttachmentIDs = []string{file.ID}
	visible, e := s.AddEvidence(ctx, "case", owner, in)
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.db.Collection("cases").UpdateByID(ctx, "case", bson.M{"$set": bson.M{"classification": "secret"}})
	if e != nil {
		t.Fatal(e)
	}
	in = evidenceInput()
	in.Conclusion = "SENSITIVE hidden observation"
	secret, e := s.AddEvidence(ctx, "case", owner, in)
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.db.Collection("cases").UpdateByID(ctx, "case", bson.M{"$set": bson.M{"classification": "internal"}})
	if e != nil {
		t.Fatal(e)
	}
	draft, e := s.ReportDraft(ctx, "case", viewer, "en")
	if e != nil || len(draft.EvidenceIDs) != 1 || draft.EvidenceIDs[0] != visible.ID || strings.Contains(draft.Summary, "SENSITIVE") {
		t.Fatalf("draft leakage: %+v %v", draft, e)
	}
	_, e = s.AddReport(ctx, "case", owner, ReportInput{Summary: draft.Summary, EvidenceIDs: draft.EvidenceIDs})
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.AddReport(ctx, "case", owner, ReportInput{Summary: "Secret report", EvidenceIDs: []string{secret.ID}})
	if e != nil {
		t.Fatal(e)
	}
	raw, e := s.Archive(ctx, "case", viewer)
	if e != nil {
		t.Fatal(e)
	}
	archive, e := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if e != nil {
		t.Fatal(e)
	}
	contents := map[string][]byte{}
	for _, f := range archive.File {
		r, e := f.Open()
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(r)
		r.Close()
		if e != nil {
			t.Fatal(e)
		}
		contents[f.Name] = b
		if bytes.Contains(b, []byte("SENSITIVE")) || bytes.Contains(b, []byte("Secret report")) {
			t.Fatal("secret data in archive")
		}
	}
	if !bytes.HasPrefix(contents["latest-report.pdf"], []byte("%PDF")) || string(contents["evidence-files/"+file.ID+"/original"]) != "source bytes" {
		t.Fatal("missing export content")
	}
	var manifest struct {
		Entries []ArchiveEntry `json:"entries"`
	}
	if e = json.Unmarshal(contents["manifest.json"], &manifest); e != nil {
		t.Fatal(e)
	}
	if len(manifest.Entries) != len(contents)-1 {
		t.Fatal("unhashed entry")
	}
	for _, entry := range manifest.Entries {
		b, ok := contents[entry.Path]
		hash := sha256.Sum256(b)
		if !ok || int64(len(b)) != entry.Size || hex.EncodeToString(hash[:]) != entry.SHA256 {
			t.Fatal("manifest mismatch")
		}
	}
	// Updating both mutable GridFS bytes and metadata must not bypass the
	// checksum captured in the immutable evidence/report snapshots.
	objectID, e := primitive.ObjectIDFromHex(file.ID)
	if e != nil {
		t.Fatal(e)
	}
	tampered := []byte("altered data")
	hash := sha256.Sum256(tampered)
	if _, e = s.db.Collection("attachments.chunks").UpdateOne(ctx, bson.M{"files_id": objectID, "n": 0}, bson.M{"$set": bson.M{"data": tampered}}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.Collection("attachments.files").UpdateByID(ctx, objectID, bson.M{"$set": bson.M{"metadata.sha256": hex.EncodeToString(hash[:])}}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Archive(ctx, "case", viewer); !errors.Is(e, ErrConflict) {
		t.Fatalf("snapshot integrity bypass: %v", e)
	}
}
func TestDeadlineEscalationDedupAndVisibilityMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	due := now.Add(-3 * time.Hour)
	if _, e := s.SaveDeadline(ctx, "case", viewer, DeadlinePolicy{DueAt: &due, Enabled: true, EscalateAfterHours: 1}); e == nil {
		t.Fatal("viewer changed policy")
	}
	if _, e := s.SaveDeadline(ctx, "case", owner, DeadlinePolicy{DueAt: &due, Enabled: true, EscalateAfterHours: 1}); e != nil {
		t.Fatal(e)
	}
	_, e := s.db.Collection("case_work_items").InsertOne(ctx, bson.M{"_id": "late-task", "case_id": "case", "status": "pending", "title": "Late", "due_at": due, "assignee_id": "reviewer"})
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e = s.sweepEscalations(ctx, now); e != nil {
			t.Fatal(e)
		}
	}
	count, e := s.db.Collection("workspace_notifications").CountDocuments(ctx, bson.M{"kind": bson.M{"$in": []string{"case_due", "escalation"}}})
	if e != nil {
		t.Fatal(e)
	}
	if count != 4 {
		t.Fatalf("expected owner and reviewer alerts once each, got %d", count)
	}
	if _, e = s.SaveDeadline(ctx, "case", owner, DeadlinePolicy{EscalateAfterHours: 1}); e != nil {
		t.Fatal(e)
	}
	notifications, e := s.Notifications(ctx, owner)
	if e != nil {
		t.Fatal(e)
	}
	for _, n := range notifications {
		if n.Kind == "case_due" || n.Kind == "escalation" {
			t.Fatal("disabled policy alerts remain actionable")
		}
	}
}
func TestArchiveRejectsChangedContentMongo(t *testing.T) {
	for _, kind := range []string{"evidence", "report", "report_snapshot"} {
		t.Run(kind, func(t *testing.T) {
			ctx, s, _ := testWorkspace(t)
			ev, e := s.AddEvidence(ctx, "case", owner, evidenceInput())
			if e != nil {
				t.Fatal(e)
			}
			r, e := s.AddReport(ctx, "case", owner, ReportInput{Summary: "Reviewed content", EvidenceIDs: []string{ev.ID}})
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.ReviewReport(ctx, "case", r.ID, reviewer, ReviewInput{Decision: "approved"}); e != nil {
				t.Fatal(e)
			}
			if _, e = s.Archive(ctx, "case", viewer); e != nil {
				t.Fatalf("review metadata invalidated content: %v", e)
			}
			collection, id, field := "case_evidence", ev.ID, "conclusion"
			if kind != "evidence" {
				collection, id, field = "case_report_versions", r.ID, "summary"
			}
			if kind == "report_snapshot" {
				field = "evidence.0.conclusion"
			}
			if _, e = s.db.Collection(collection).UpdateByID(ctx, id, bson.M{"$set": bson.M{field: "Changed outside workflow"}}); e != nil {
				t.Fatal(e)
			}
			if kind == "report_snapshot" {
				var changed Report
				if e = s.db.Collection(collection).FindOne(ctx, bson.M{"_id": id}).Decode(&changed); e != nil {
					t.Fatal(e)
				}
				checksum, hashErr := reportChecksum(changed)
				if hashErr != nil {
					t.Fatal(hashErr)
				}
				if _, e = s.db.Collection(collection).UpdateByID(ctx, id, bson.M{"$set": bson.M{"sha256": checksum}}); e != nil {
					t.Fatal(e)
				}
			}
			if _, e = s.Archive(ctx, "case", viewer); !errors.Is(e, ErrConflict) {
				t.Fatalf("changed %s exported: %v", kind, e)
			}
		})
	}
}
func TestGraphSuggestionsAndSavedSettingsMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	for _, doc := range []bson.M{{"_id": "a", "type": "person", "classification": "internal", "properties": bson.M{"label": "Alpha", "phone": "+998 90 123 45 67"}}, {"_id": "b", "type": "organization", "classification": "internal", "properties": bson.M{"label": "Beta", "phone": "998901234567"}}, {"_id": "secret", "type": "person", "classification": "secret", "properties": bson.M{"phone": "998901234567"}}} {
		if _, e := s.db.Collection("entities").InsertOne(ctx, doc); e != nil {
			t.Fatal(e)
		}
		if _, e := s.db.Collection("case_entities").InsertOne(ctx, bson.M{"case_id": "case", "entity_id": doc["_id"]}); e != nil {
			t.Fatal(e)
		}
	}
	graph, e := s.CaseGraph(ctx, "case", viewer)
	if e != nil || len(graph.Nodes) != 2 || graph.TotalNodes != 2 {
		t.Fatalf("scoped graph %+v %v", graph, e)
	}
	suggestions, e := s.LinkSuggestions(ctx, "case", viewer)
	if e != nil || len(suggestions.Items) != 1 {
		t.Fatalf("suggestions %+v %v", suggestions, e)
	}
	in := AcceptLinkInput{FromID: "a", ToID: "b", Type: "associated_with", Reason: "Confirmed shared phone against original source"}
	if _, e = s.AcceptLink(ctx, "case", viewer, in); e == nil {
		t.Fatal("viewer accepted link")
	}
	if _, e = s.AcceptLink(ctx, "case", owner, in); e != nil {
		t.Fatal(e)
	}
	suggestions, e = s.LinkSuggestions(ctx, "case", viewer)
	if e != nil || len(suggestions.Items) != 0 {
		t.Fatal("confirmed pair still suggested")
	}
	v, e := s.AddGraphView(ctx, "case", owner, GraphViewInput{Name: "Pinned", Settings: &GraphSettings{Layout: "concentric", Labels: true, Animations: true, IncludeUnrated: true, Pinned: []string{"a"}, Hidden: []string{"b"}}})
	if e != nil {
		t.Fatal(e)
	}
	views, e := s.GraphViews(ctx, "case", owner)
	if e != nil || len(views) != 1 || views[0].ID != v.ID || views[0].Settings.Pinned[0] != "a" {
		t.Fatal("settings not retained")
	}
	if _, e = s.AddGraphView(ctx, "case", owner, GraphViewInput{Name: "Invalid", Settings: &GraphSettings{Layout: "unknown"}}); !errors.Is(e, ErrInvalid) {
		t.Fatal("invalid layout accepted")
	}
}
func TestCaseGraphBoundedAndNoDanglingEdgesMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	nodes, links := []interface{}{}, []interface{}{}
	for i := 0; i < 501; i++ {
		id := fmt.Sprintf("node-%03d", i)
		nodes = append(nodes, bson.M{"_id": id, "type": "person", "classification": "internal", "properties": bson.M{"label": id}})
		links = append(links, bson.M{"case_id": "case", "entity_id": id})
	}
	nodes = append(nodes, bson.M{"_id": "secret", "classification": "secret", "type": "person"})
	links = append(links, bson.M{"case_id": "case", "entity_id": "secret"})
	if _, e := s.db.Collection("entities").InsertMany(ctx, nodes); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Collection("case_entities").InsertMany(ctx, links); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Collection("relationships").InsertMany(ctx, []interface{}{bson.M{"_id": "visible", "entity_id_from": "node-000", "entity_id_to": "node-001", "type": "link"}, bson.M{"_id": "outside-cap", "entity_id_from": "node-000", "entity_id_to": "node-500", "type": "link"}, bson.M{"_id": "hidden", "entity_id_from": "node-000", "entity_id_to": "secret", "type": "link"}}); e != nil {
		t.Fatal(e)
	}
	g, e := s.CaseGraph(ctx, "case", viewer)
	if e != nil || len(g.Nodes) != 500 || g.TotalNodes != 501 || !g.Truncated || len(g.Edges) != 1 || g.Edges[0].ID != "visible" {
		t.Fatalf("bounded graph: %+v %v", g, e)
	}
}
