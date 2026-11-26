package workspace

import (
	"errors"
	"go.mongodb.org/mongo-driver/bson"
	"testing"
	"time"
)

func TestRequirementDiffAndAmbiguity(t *testing.T) {
	for _, pair := range [][2]string{{"Latency must be < 5 seconds", "Latency must be > 5 seconds"}, {"Must equal 1.5", "Must equal 15"}, {"Must equal 95%", "Must equal 95"}, {"Value must be -5", "Value must be +5"}} {
		changes, n := diffRequirements([]BriefRequirement{{ID: "r", Text: pair[0]}}, []BriefRequirement{{ID: "r", Text: pair[1]}}, true)
		if n != 0 || len(changes) != 1 || changes[0].Kind != "changed" {
			t.Fatal("meaningful symbol change lost", pair, changes, n)
		}
	}
	before := []BriefRequirement{{ID: "1", Text: "1. People must be tracked with evidence", Metric: "people_total"}, {ID: "2", Text: "Collect financial records"}, {ID: "3", Text: "Remove obsolete requirement"}}
	after := []BriefRequirement{{ID: "9", Text: "9. People must be tracked with evidence", Metric: "people_total"}, {ID: "2", Text: "Collect financial records", Metric: "evidence_total"}, {ID: "4", Text: "New unrelated acceptance rule"}}
	rows, n := diffRequirements(before, after, false)
	if n != 1 || len(rows) != 3 || rows[0].Kind != "changed" || rows[1].Kind != "removed" || rows[2].Kind != "added" {
		t.Fatal(rows, n)
	}
	if requirementText("10 people required") == requirementText("20 people required") {
		t.Fatal("meaningful leading numbers erased")
	}
	rows, n = diffRequirements([]BriefRequirement{{Text: "Verify source records against original documents"}, {Text: "Verify source records against original archives"}}, []BriefRequirement{{Text: "Verify source records against original files"}}, false)
	if n != 0 || len(rows) != 3 {
		t.Fatal("ambiguous requirements paired", rows, n)
	}
}
func TestAcceptanceCriteriaReviewBoundary(t *testing.T) {
	now := time.Now()
	in := []AcceptanceCriterion{{ID: "c", Text: "Check evidence", Passed: true, Basis: "Checked", ReviewedBy: "forged", ReviewedAt: &now}}
	if _, e := prepareCriteria(in, nil, false, "writer", now); !errors.Is(e, ErrForbidden) {
		t.Fatal("writer forged reviewer", e)
	}
	reviewed, e := prepareCriteria(in, nil, true, "reviewer", now)
	if e != nil || !criteriaComplete(reviewed) || reviewed[0].ReviewedBy != "reviewer" {
		t.Fatal(reviewed, e)
	}
	kept, e := prepareCriteria(in, reviewed, false, "writer", now)
	if e != nil || kept[0].ReviewedBy != "reviewer" {
		t.Fatal(kept, e)
	}
	in[0].Text = "Different check"
	if _, e = prepareCriteria(in, reviewed, false, "writer", now); !errors.Is(e, ErrForbidden) {
		t.Fatal("changed text kept signoff", e)
	}
	in[0].Passed = false
	cleared, e := prepareCriteria(in, reviewed, false, "writer", now)
	if e != nil || criteriaComplete(cleared) || cleared[0].ReviewedBy != "" {
		t.Fatal(cleared, e)
	}
	if criteriaComplete(nil) {
		t.Fatal("empty checklist complete")
	}
	if _, e = prepareCriteria([]AcceptanceCriterion{in[0], in[0]}, nil, true, "reviewer", now); !errors.Is(e, ErrInvalid) {
		t.Fatal("duplicate criterion accepted", e)
	}
}
func TestBriefArchivesAndQualityScopeMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	analyticsRBAC(t, s)
	p := testDecisionPlan()
	if _, e := s.db.Collection("case_analytics_briefs").InsertOne(ctx, p); e != nil {
		t.Fatal(e)
	}
	update := BriefUpdate{Revision: 1, Published: true, Mappings: []BriefMapping{{ID: "r", Metric: "evidence_total", Operator: "gte"}}}
	p2, e := s.UpdateBrief(ctx, "case", p.ID, owner, update)
	if e != nil {
		t.Fatal(e)
	}
	versions, e := s.BriefVersions(ctx, "case", viewer)
	if e != nil || len(versions.Versions) != 2 {
		t.Fatal(versions, e)
	}
	diff, e := s.CompareBriefVersions(ctx, "case", viewer, p.ID, 1, p.ID, p2.Revision)
	if e != nil || len(diff.Changes) != 1 || diff.Changes[0].Before.Metric != "tasks_completed_pct" {
		t.Fatal(diff, e)
	}
	if _, e = s.CompareBriefVersions(ctx, "other", outsider, p.ID, 1, p.ID, 2); e == nil {
		t.Fatal("foreign archive exposed")
	}
	// Classification still applies to the current parent and archived snapshot.
	if _, e = s.db.Collection("case_analytics_briefs").UpdateByID(ctx, p.ID, bson.M{"$set": bson.M{"classification": "secret"}}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.CompareBriefVersions(ctx, "case", viewer, p.ID, 1, p.ID, 2); e == nil {
		t.Fatal("hidden parent archive exposed")
	}
	for _, r := range []bson.M{{"_id": "q1", "type": "person", "classification": "internal", "properties": bson.M{"name": " Alice "}}, {"_id": "q2", "type": "person", "classification": "internal", "properties": bson.M{"name": "alice"}}, {"_id": "q3", "type": "person", "classification": "internal", "properties": bson.M{}}, {"_id": "hidden", "type": "person", "classification": "secret", "properties": bson.M{"name": "Alice"}}} {
		if _, e = s.db.Collection("entities").InsertOne(ctx, r); e != nil {
			t.Fatal(e)
		}
		if _, e = s.db.Collection("case_entities").InsertOne(ctx, bson.M{"case_id": "case", "entity_id": r["_id"]}); e != nil {
			t.Fatal(e)
		}
	}
	old := time.Now().Add(-2 * time.Hour)
	value := 1.
	if _, e = s.db.Collection("case_analytics_sources").InsertMany(ctx, []any{AnalyticsSource{ID: "stale", CaseID: "case", Classification: "internal", Name: "Old source", Value: &value, ObservedAt: &old, FreshnessMinutes: 60}, AnalyticsSource{ID: "hidden-source", CaseID: "case", Classification: "secret", Name: "Hidden source"}}); e != nil {
		t.Fatal(e)
	}
	q, e := s.DataQuality(ctx, "case", viewer)
	if e != nil || q.EntitiesScanned != 3 || q.DuplicateGroups != 1 || q.MissingLabels != 1 || q.StaleSources != 1 || q.MissingSources != 0 {
		t.Fatal(q, e)
	}
	for _, issue := range q.Issues {
		for _, id := range issue.IDs {
			if id == "hidden" {
				t.Fatal("hidden duplicate exposed")
			}
		}
	}
	if _, e = s.DataQuality(ctx, "case", outsider); e == nil {
		t.Fatal("outsider quality read")
	}
}
