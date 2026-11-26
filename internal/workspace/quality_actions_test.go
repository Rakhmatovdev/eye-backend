package workspace

import (
	"errors"
	"go.mongodb.org/mongo-driver/bson"
	"intelligence-platform/internal/entities"
	"testing"
	"time"
)

func TestDependencyCyclesAndVerificationMongo(t *testing.T) {
	if !dependencyCycle(map[string][]string{"a": {"b"}, "b": {"a"}}) || dependencyCycle(map[string][]string{"a": {"b"}}) {
		t.Fatal("cycle validation")
	}
	ctx, s, _ := testWorkspace(t)
	p := testDecisionPlan()
	p.Requirements = append(p.Requirements, BriefRequirement{ID: "second", Text: "Second requirement", Metric: "evidence_total", Operator: "gte"})
	if _, e := s.db.Collection("case_analytics_briefs").InsertOne(ctx, p); e != nil {
		t.Fatal(e)
	}
	in := MatrixInput{PlanRevision: 1, Status: "in_progress", DependsOn: []string{"second"}}
	if _, e := s.SaveMatrixRecord(ctx, "case", p.ID, "r", owner, in); e != nil {
		t.Fatal(e)
	}
	in.DependsOn = []string{"r"}
	if _, e := s.SaveMatrixRecord(ctx, "case", p.ID, "second", owner, in); !errors.Is(e, ErrInvalid) {
		t.Fatal("cycle accepted", e)
	}
	if _, e := s.db.Collection("case_evidence").InsertOne(ctx, bson.M{"_id": "dep-proof", "case_id": "case", "classification": "internal", "title": "Proof"}); e != nil {
		t.Fatal(e)
	}
	verify := MatrixInput{PlanRevision: 1, Version: 1, Status: "verified", Notes: "Reviewed", EvidenceIDs: []string{"dep-proof"}, DependsOn: []string{"second"}, Criteria: []AcceptanceCriterion{{ID: "c", Text: "Checked", Basis: "Proof checked", Passed: true}}}
	if _, e := s.SaveMatrixRecord(ctx, "case", p.ID, "r", owner, verify); !errors.Is(e, ErrInvalid) {
		t.Fatal("unfinished dependency verified", e)
	}
	verify.Version = 0
	verify.DependsOn = nil
	if _, e := s.SaveMatrixRecord(ctx, "case", p.ID, "second", owner, verify); e != nil {
		t.Fatal(e)
	}
	verify.Version = 1
	verify.DependsOn = []string{"second"}
	if _, e := s.SaveMatrixRecord(ctx, "case", p.ID, "r", owner, verify); e != nil {
		t.Fatal(e)
	}
	m, e := s.BriefMatrix(ctx, "case", p.ID, owner)
	if e != nil || !m.Entries[0].VerificationValid {
		t.Fatal(m, e)
	}
	if _, e = s.db.Collection("case_evidence").DeleteOne(ctx, bson.M{"_id": "dep-proof"}); e != nil {
		t.Fatal(e)
	}
	m, e = s.BriefMatrix(ctx, "case", p.ID, owner)
	if e != nil || m.Entries[0].VerificationValid || len(m.Entries[0].BlockedBy) != 1 {
		t.Fatal("dependent validity stale", m, e)
	}
}
func TestQualityDecisionCASAndBackgroundScanMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	analyticsRBAC(t, s)
	if _, e := s.db.Collection("user_roles").InsertOne(ctx, bson.M{"user_id": owner.ID, "role_id": "analytics"}); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Collection("case_evidence").InsertOne(ctx, bson.M{"_id": "unassessed", "case_id": "case", "classification": "internal", "title": "Unassessed proof", "reliability": "unassessed"}); e != nil {
		t.Fatal(e)
	}
	q, e := s.QualityPanel(ctx, "case", owner)
	if e != nil || len(q.Issues) != 1 {
		t.Fatal(q, e)
	}
	issue := q.Issues[0]
	in := QualityDecisionInput{Fingerprint: issue.Fingerprint, Status: "in_progress", AssigneeID: owner.ID, Notes: "Investigating"}
	d, e := s.SaveQualityDecision(ctx, "case", issue.Key, owner, in)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.SaveQualityDecision(ctx, "case", issue.Key, owner, in); !errors.Is(e, ErrConflict) {
		t.Fatal("stale decision accepted", e)
	}
	in.Version = d.Version
	in.Status = "resolved"
	in.Notes = ""
	if _, e = s.SaveQualityDecision(ctx, "case", issue.Key, owner, in); !errors.Is(e, ErrInvalid) {
		t.Fatal("resolution without basis", e)
	}
	if _, e = s.SaveQualityDecision(ctx, "case", issue.Key, viewer, in); e == nil {
		t.Fatal("reader changed decision")
	}
	if _, e = s.SaveQualityMonitor(ctx, "case", owner, true, 1); e != nil {
		t.Fatal(e)
	}
	s.sweepQualityMonitors(ctx, time.Now().UTC().Add(time.Second))
	m, e := s.qualityMonitor(ctx, "case", owner)
	if e != nil || m.LastAt == nil || m.Fingerprint == "" {
		t.Fatal("background did not scan", m, e)
	}
	if _, e = s.db.Collection("users").UpdateByID(ctx, owner.ID, bson.M{"$set": bson.M{"status": "disabled"}}); e != nil {
		t.Fatal(e)
	}
	s.sweepQualityMonitors(ctx, time.Now().UTC().Add(2*time.Minute))
	m, e = s.qualityMonitor(ctx, "case", owner)
	if e != nil || m.Enabled {
		t.Fatal("inactive owner monitor kept running", m, e)
	}
}

func TestSuggestLinksExpandedFields(t *testing.T) {
	g := &CaseGraph{
		Nodes: []*entities.Entity{
			{ID: "e1", Type: "person", Properties: map[string]interface{}{"name": "Alice", "passport": "AA 123-4567", "tin": "305 112 990"}},
			{ID: "e2", Type: "person", Properties: map[string]interface{}{"name": "A. Alias", "passport": "aa1234567", "tin": "305-112-990"}},
		},
		Edges: []*entities.Relationship{},
	}
	res := suggestLinks(g)
	if len(res.Items) != 1 || len(res.Items[0].Reasons) != 2 {
		t.Fatalf("expected 1 suggestion with 2 matching reasons (passport + tin), got %+v", res)
	}
}

