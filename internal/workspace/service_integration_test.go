package workspace

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
	"intelligence-platform/internal/ai"
	"intelligence-platform/internal/attachments"
	"intelligence-platform/internal/cases"
	"intelligence-platform/internal/workflow"
)

func testWorkspace(t *testing.T) (context.Context, *Service, *workflow.Service) {
	t.Helper()
	uri := os.Getenv("KOZ_TEST_MONGO_URI")
	if uri == "" {
		t.Skip("KOZ_TEST_MONGO_URI required for workspace integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	db := client.Database("koz_workspace_test_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
	t.Cleanup(func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if err := db.Drop(c); err != nil {
			t.Error(err)
		}
		_ = client.Disconnect(c)
	})
	log := zap.NewNop()
	cs := cases.NewService(db, log)
	files, err := attachments.NewService(db, log)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(db, cs, files, log)
	if err = svc.EnsureIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	seed := map[string][]interface{}{
		"users":           {bson.M{"_id": "owner", "first_name": "Owner", "status": "active", "role": "analyst", "clearance_level": 5}, bson.M{"_id": "reviewer", "first_name": "Reviewer", "status": "active", "role": "analyst", "clearance_level": 5}, bson.M{"_id": "viewer", "first_name": "Viewer", "status": "active", "role": "viewer", "clearance_level": 1}, bson.M{"_id": "outsider", "status": "active", "role": "analyst", "clearance_level": 5}},
		"projects":        {bson.M{"_id": "project", "owner_id": "owner"}},
		"project_members": {bson.M{"project_id": "project", "user_id": "reviewer", "role": "reviewer"}, bson.M{"project_id": "project", "user_id": "viewer", "role": "viewer"}},
		"cases":           {bson.M{"_id": "case", "owner_id": "owner", "project_id": "project", "classification": "internal", "title": "O‘zbekcha / Русский"}, bson.M{"_id": "other", "owner_id": "outsider", "classification": "internal"}},
	}
	for name, docs := range seed {
		if _, err = db.Collection(name).InsertMany(ctx, docs); err != nil {
			t.Fatal(err)
		}
	}
	return ctx, svc, workflow.NewService(db, cs, log)
}

var owner = Actor{"owner", 5, false}
var reviewer = Actor{"reviewer", 5, false}
var viewer = Actor{"viewer", 1, false}
var outsider = Actor{"outsider", 5, false}

func evidenceInput() EvidenceInput {
	return EvidenceInput{Title: "Source record", Source: "Archive 42", Conclusion: "Observation, not verified fact.", Reliability: "medium", Assessment: "inference"}
}
func TestEvidenceScopeAndRetainedClassificationMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	if _, err := s.AddEvidence(ctx, "case", viewer, evidenceInput()); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("viewer wrote evidence: %v", err)
	}
	if _, err := s.Evidence(ctx, "case", outsider); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("outsider read: %v", err)
	}
	f, err := s.files.Upload(ctx, "case", "other", "outside.txt", "text/plain", "outsider", "", "", nil, strings.NewReader("outside"))
	if err != nil {
		t.Fatal(err)
	}
	in := evidenceInput()
	in.AttachmentIDs = []string{f.ID}
	if _, err = s.AddEvidence(ctx, "case", owner, in); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("cross-case file accepted: %v", err)
	}
	f, err = s.files.Upload(ctx, "case", "case", "source.txt", "text/plain", "owner", "", "", nil, strings.NewReader("source"))
	if err != nil {
		t.Fatal(err)
	}
	in.AttachmentIDs = []string{f.ID}
	e, err := s.AddEvidence(ctx, "case", owner, in)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Files) != 1 || e.Files[0].SHA256 == "" {
		t.Fatal("missing file hash")
	}
	_, err = s.db.Collection("cases").UpdateByID(ctx, "case", bson.M{"$set": bson.M{"classification": "secret"}})
	if err != nil {
		t.Fatal(err)
	}
	secret, err := s.AddEvidence(ctx, "case", owner, evidenceInput())
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Collection("cases").UpdateByID(ctx, "case", bson.M{"$set": bson.M{"classification": "public"}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Evidence(ctx, "case", viewer)
	if err != nil || len(got) != 1 {
		t.Fatalf("retained classification: %d %v", len(got), err)
	}
	r, err := s.AddReport(ctx, "case", owner, ReportInput{Summary: "Snapshot", EvidenceIDs: []string{secret.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Classification != "secret" {
		t.Fatal("report classification not raised")
	}
	if _, err = s.Report(ctx, "case", r.ID, viewer); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("secret snapshot leaked: %v", err)
	}
}
func TestReportVersionsApprovalAndConcurrencyMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	e, err := s.AddEvidence(ctx, "case", owner, evidenceInput())
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.AddReport(ctx, "case", owner, ReportInput{Summary: "Original summary", EvidenceIDs: []string{e.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Version != 1 || len(r.Evidence) != 1 || len(r.SHA256) != 64 {
		t.Fatal("invalid snapshot")
	}
	if _, err = s.ReviewReport(ctx, "case", r.ID, owner, ReviewInput{Decision: "approved"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("self approval: %v", err)
	}
	if _, err = s.ReviewReport(ctx, "case", r.ID, viewer, ReviewInput{Decision: "approved"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer approval: %v", err)
	}
	if _, err = s.ReviewReport(ctx, "case", r.ID, reviewer, ReviewInput{Decision: "changes_requested"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing reason: %v", err)
	}
	reviewed, err := s.ReviewReport(ctx, "case", r.ID, reviewer, ReviewInput{Decision: "approved", Comment: "Source checked"})
	if err != nil {
		t.Fatal(err)
	}
	if reviewed.SHA256 != r.SHA256 || reviewed.Summary != r.Summary {
		t.Fatal("approval mutated content")
	}
	if _, err = s.ReviewReport(ctx, "case", r.ID, reviewer, ReviewInput{Decision: "approved"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("repeat review: %v", err)
	}
	var wg sync.WaitGroup
	reports := make(chan *Report, 8)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := s.AddReport(ctx, "case", owner, ReportInput{Summary: "Concurrent version"})
			reports <- r
			errs <- e
		}()
	}
	wg.Wait()
	close(reports)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	versions := map[int]bool{1: true}
	for r := range reports {
		if versions[r.Version] {
			t.Fatal("duplicate version")
		}
		versions[r.Version] = true
	}
	original, err := s.Report(ctx, "case", r.ID, owner)
	if err != nil || original.Summary != "Original summary" {
		t.Fatal("original changed")
	}
	pdf, err := BuildPDF(*reviewed)
	if err != nil || !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		t.Fatalf("PDF export failed: %v", err)
	}
}
func TestCommentsMentionsAndRevokedAccessMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	if _, err := s.AddComment(ctx, "case", owner, CommentInput{Body: "Hello", MentionIDs: []string{"outsider"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("outside mention accepted: %v", err)
	}
	c, err := s.AddComment(ctx, "case", owner, CommentInput{Body: "Please review this source", MentionIDs: []string{"reviewer", "reviewer"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Mentions) != 1 {
		t.Fatal("duplicate mention")
	}
	if err = s.deliverMentions(ctx, *c); err != nil {
		t.Fatal(err)
	}
	n, err := s.Notifications(ctx, reviewer)
	if err != nil || len(n) != 1 {
		t.Fatalf("mentions not idempotent: %d %v", len(n), err)
	}
	read := true
	if _, err = s.UpdateNotification(ctx, n[0].ID, outsider, NotificationInput{Read: &read}); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatal("notification ownership bypass")
	}
	if _, err = s.db.Collection("project_members").DeleteOne(ctx, bson.M{"user_id": "reviewer"}); err != nil {
		t.Fatal(err)
	}
	n, err = s.Notifications(ctx, reviewer)
	if err != nil || len(n) != 0 {
		t.Fatalf("revoked member got notifications: %v", err)
	}
	if _, err = s.Comments(ctx, "case", reviewer); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatal("revoked member read comments")
	}
}
func TestRemindersDeduplicateSnoozeAndResolveMongo(t *testing.T) {
	ctx, s, w := testWorkspace(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	due := now.Add(time.Hour)
	task, err := w.Create(ctx, "case", "owner", 5, false, workflow.CreateRequest{Title: "Review source", AssigneeID: "owner", ReviewerID: "reviewer", DueAt: &due})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err = s.Sweep(ctx, now); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.Notifications(ctx, owner)
	if err != nil || len(n) != 1 || n[0].Kind != "due_soon" {
		t.Fatalf("due reminder: %+v %v", n, err)
	}
	hours := 1
	read := true
	if _, err = s.UpdateNotification(ctx, n[0].ID, owner, NotificationInput{Read: &read, SnoozeHours: &hours}); err != nil {
		t.Fatal(err)
	}
	if err = s.Sweep(ctx, now); err != nil {
		t.Fatal(err)
	}
	n, err = s.Notifications(ctx, owner)
	if err != nil || len(n) != 1 || !n[0].Read || n[0].SnoozedUntil == nil {
		t.Fatal("reminder state reset")
	}
	if _, err = w.Transition(ctx, "case", task.ID, "owner", 5, false, workflow.TransitionRequest{Action: "submit_review"}); err != nil {
		t.Fatal(err)
	}
	if err = s.Sweep(ctx, now); err != nil {
		t.Fatal(err)
	}
	n, err = s.Notifications(ctx, reviewer)
	if err != nil || len(n) != 1 || n[0].Kind != "review" {
		t.Fatal("missing review reminder")
	}
	if _, err = w.Transition(ctx, "case", task.ID, "reviewer", 5, false, workflow.TransitionRequest{Action: "approve"}); err != nil {
		t.Fatal(err)
	}
	if _, err = w.Transition(ctx, "case", task.ID, "owner", 5, false, workflow.TransitionRequest{Action: "complete"}); err != nil {
		t.Fatal(err)
	}
	for _, a := range []Actor{owner, reviewer} {
		n, err = s.Notifications(ctx, a)
		if err != nil || len(n) != 0 {
			t.Fatal("completed task reminder remains active")
		}
	}
	past := now.Add(-time.Hour)
	if _, err = w.Create(ctx, "case", "owner", 5, false, workflow.CreateRequest{Title: "Overdue", AssigneeID: "owner", DueAt: &past}); err != nil {
		t.Fatal(err)
	}
	if err = s.Sweep(ctx, now); err != nil {
		t.Fatal(err)
	}
	n, err = s.Notifications(ctx, owner)
	if err != nil || len(n) != 1 || n[0].Kind != "overdue" {
		t.Fatal("missing overdue reminder")
	}
}
func TestPreferencesArePersonalAndValidateProjectScopeMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	want := Preferences{Widgets: []string{"cases"}, PinnedProjectIDs: []string{"project"}}
	if _, err := s.SavePreferences(ctx, owner, want); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SavePreferences(ctx, outsider, want); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("outsider pinned inaccessible project: %v", err)
	}
	got, err := s.Preferences(ctx, owner)
	if err != nil || len(got.Widgets) != 1 || len(got.PinnedProjectIDs) != 1 {
		t.Fatal("preferences not persisted")
	}
	got, err = s.Preferences(ctx, reviewer)
	if err != nil || len(got.Widgets) != 5 || len(got.PinnedProjectIDs) != 0 {
		t.Fatal("preferences crossed users")
	}
	if _, err = s.SavePreferences(ctx, owner, Preferences{Widgets: []string{"invalid"}}); !errors.Is(err, ErrInvalid) {
		t.Fatal("unknown widget accepted")
	}
}

func TestGraphViewsAttachmentTextAndCaseAnalysisMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	if _, err := s.AddGraphView(ctx, "case", viewer, GraphViewInput{Name: "Denied"}); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("viewer saved graph view: %v", err)
	}
	view, err := s.AddGraphView(ctx, "case", owner, GraphViewInput{Name: "Timeline view", Notes: "Review this cluster", Positions: map[string]GraphPosition{"e1": {X: 12, Y: 18}}, Filters: GraphFilters{EntityTypes: []string{"person"}}})
	if err != nil {
		t.Fatal(err)
	}
	views, err := s.GraphViews(ctx, "case", owner)
	if err != nil || len(views) != 1 || views[0].ID != view.ID {
		t.Fatalf("saved view missing: %+v %v", views, err)
	}
	otherViews, err := s.GraphViews(ctx, "case", reviewer)
	if err != nil || len(otherViews) != 0 {
		t.Fatal("personal graph view leaked")
	}

	file, err := s.files.Upload(ctx, attachments.SubjectCase, "case", "note.txt", "text/plain", "owner", "", "", nil, strings.NewReader("Toshkentdagi muhim uchrashuv"))
	if err != nil {
		t.Fatal(err)
	}
	text, err := s.files.ExtractText(ctx, attachments.SubjectCase, "case", file.ID)
	if err != nil || !strings.Contains(text.Text, "muhim") {
		t.Fatalf("text extraction failed: %+v %v", text, err)
	}
	hits, err := s.files.SearchText(ctx, attachments.SubjectCase, "case", "uchrashuv")
	if err != nil || len(hits) != 1 {
		t.Fatalf("attachment search failed: %+v %v", hits, err)
	}

	evidence, err := s.AddEvidence(ctx, "case", owner, evidenceInput())
	if err != nil {
		t.Fatal(err)
	}
	s.SetAI(ai.NewService(s.db, zap.NewNop(), ai.Config{Provider: "off"}))
	analysis, err := s.AnalyzeCase(ctx, "case", owner, AnalysisInput{})
	if err != nil || len(analysis.Citations) < 2 || evidence.ID == "" {
		t.Fatalf("case analysis was not grounded: %+v %v", analysis, err)
	}
}
