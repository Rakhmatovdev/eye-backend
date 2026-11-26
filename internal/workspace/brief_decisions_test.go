package workspace

import (
	"errors"
	"go.mongodb.org/mongo-driver/bson"
	"testing"
	"time"
)

func testDecisionPlan() AnalyticsBrief {
	return AnalyticsBrief{ID: "decision-plan", CaseID: "case", Title: "Task completion", Classification: "internal", Published: true, Revision: 1, Requirements: []BriefRequirement{{ID: "r", Line: 1, Text: "Completed tasks ≥ 90%", Metric: "tasks_completed_pct", Operator: "gte"}}}
}
func TestComparisonMathDoesNotInventMissingOrZeroBaselinePercent(t *testing.T) {
	req := BriefRequirement{ID: "r", Metric: "tasks_completed_pct"}
	b, c := 40., 70.
	before := &AnalyticsHistoryPoint{KPIs: []BriefKPI{{BriefRequirement: req, Value: &b, Unit: "percent"}}}
	after := &AnalyticsHistoryPoint{KPIs: []BriefKPI{{BriefRequirement: req, Value: &c, Unit: "percent"}}}
	row := compareKPI(req, before, after)
	if row.Delta == nil || *row.Delta != 30 || row.DeltaUnit != "percentage_points" || row.RelativePercent == nil || *row.RelativePercent != 75 {
		t.Fatal(row)
	}
	b = 0
	row = compareKPI(req, before, after)
	if row.RelativePercent != nil || row.Delta == nil || *row.Delta != 70 {
		t.Fatal("zero baseline relative percent fabricated", row)
	}
	after.KPIs[0].Value = nil
	row = compareKPI(req, before, after)
	if row.Delta != nil || row.State != "no_data" {
		t.Fatal(row)
	}
	after.KPIs[0].Value = &c
	after.KPIs[0].Unit = "count"
	row = compareKPI(req, before, after)
	if row.State != "not_comparable" || row.Delta != nil {
		t.Fatal(row)
	}
}
func TestMatrixCASAssignmentVerificationAndClassificationMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	plan := testDecisionPlan()
	if _, e := s.db.Collection("case_analytics_briefs").InsertOne(ctx, plan); e != nil {
		t.Fatal(e)
	}
	if _, e := s.db.Collection("case_evidence").InsertMany(ctx, []interface{}{bson.M{"_id": "public-proof", "case_id": "case", "title": "Visible proof", "classification": "internal"}, bson.M{"_id": "private-proof", "case_id": "case", "title": "Secret proof title", "classification": "secret"}, bson.M{"_id": "foreign-proof", "case_id": "other", "title": "Foreign", "classification": "internal"}}); e != nil {
		t.Fatal(e)
	}
	input := MatrixInput{PlanRevision: 1, Status: "in_progress", AssigneeID: owner.ID, EvidenceIDs: []string{"public-proof"}, TaskIDs: []string{}}
	if _, e := s.SaveMatrixRecord(ctx, "case", plan.ID, "r", viewer, input); e == nil {
		t.Fatal("reader wrote shared row")
	}
	bad := input
	bad.AssigneeID = outsider.ID
	if _, e := s.SaveMatrixRecord(ctx, "case", plan.ID, "r", owner, bad); !errors.Is(e, ErrInvalid) {
		t.Fatal("outsider assigned", e)
	}
	bad = input
	bad.EvidenceIDs = []string{"foreign-proof"}
	if _, e := s.SaveMatrixRecord(ctx, "case", plan.ID, "r", owner, bad); !errors.Is(e, ErrInvalid) {
		t.Fatal("foreign evidence accepted", e)
	}
	record, e := s.SaveMatrixRecord(ctx, "case", plan.ID, "r", owner, input)
	if e != nil || record.Version != 1 {
		t.Fatal(record, e)
	}
	if _, e = s.SaveMatrixRecord(ctx, "case", plan.ID, "r", owner, input); !errors.Is(e, ErrConflict) {
		t.Fatal("stale version accepted", e)
	}
	input.Version = 1
	input.Status = "verified"
	input.Criteria = []AcceptanceCriterion{{ID: "criterion", Text: "Completion checked", Passed: true, Basis: "Retained proof reviewed"}}
	if _, e = s.SaveMatrixRecord(ctx, "case", plan.ID, "r", owner, input); !errors.Is(e, ErrForbidden) {
		t.Fatal("verification without basis accepted", e)
	}
	input.Notes = "Checked against retained proof"
	record, e = s.SaveMatrixRecord(ctx, "case", plan.ID, "r", owner, input)
	if e != nil || record.ReviewedBy != owner.ID {
		t.Fatal(record, e)
	}
	matrix, e := s.BriefMatrix(ctx, "case", plan.ID, viewer)
	if e != nil || !matrix.Entries[0].VerificationValid {
		t.Fatal(matrix, e)
	}
	if _, e = s.db.Collection("case_evidence").DeleteOne(ctx, bson.M{"_id": "public-proof"}); e != nil {
		t.Fatal(e)
	}
	matrix, e = s.BriefMatrix(ctx, "case", plan.ID, viewer)
	if e != nil || matrix.Entries[0].VerificationValid || matrix.Entries[0].MissingReferences != 1 || len(matrix.Entries[0].Record.EvidenceIDs) != 0 {
		t.Fatal("removed proof silently verified", matrix, e)
	}
	input.Version = record.Version
	input.EvidenceIDs = []string{"private-proof"}
	record, e = s.SaveMatrixRecord(ctx, "case", plan.ID, "r", owner, input)
	if e != nil {
		t.Fatal(e)
	}
	matrix, e = s.BriefMatrix(ctx, "case", plan.ID, viewer)
	if e != nil || !matrix.Entries[0].Restricted || matrix.Entries[0].Record != nil || len(matrix.Entries[0].Evidence) != 0 {
		t.Fatal("classified row exposed", matrix, e)
	}
	if _, e = s.db.Collection("users").InsertOne(ctx, bson.M{"_id": "analyst", "role": "analyst", "status": "active", "clearance_level": 5}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.Collection("project_members").InsertOne(ctx, bson.M{"project_id": "project", "user_id": "analyst", "role": "analyst"}); e != nil {
		t.Fatal(e)
	}
	input.Version = record.Version
	if _, e = s.SaveMatrixRecord(ctx, "case", plan.ID, "r", Actor{"analyst", 5, false}, input); !errors.Is(e, ErrForbidden) {
		t.Fatal("nonreviewer verified", e)
	}
	if _, e = s.db.Collection("case_analytics_briefs").UpdateByID(ctx, plan.ID, bson.M{"$set": bson.M{"revision": 2}}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.SaveMatrixRecord(ctx, "case", plan.ID, "r", owner, input); !errors.Is(e, ErrConflict) {
		t.Fatal("old plan revision accepted", e)
	}
	matrix, e = s.BriefMatrix(ctx, "case", plan.ID, owner)
	if e != nil || matrix.Entries[0].Record != nil {
		t.Fatal("old verification carried across plan change", matrix, e)
	}
}
func TestPeriodComparisonUsesScopedLatestSnapshotsAndRelatedRecordsMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	analyticsRBAC(t, s)
	plan := testDecisionPlan()
	if _, e := s.db.Collection("case_analytics_briefs").InsertOne(ctx, plan); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	beforeAt, afterAt := now.Add(-25*time.Hour), now.Add(-time.Hour)
	b, c := 50., 75.
	req := plan.Requirements[0]
	point := func(id, user, scope string, at time.Time, value *float64, completed, total float64) AnalyticsHistoryPoint {
		return AnalyticsHistoryPoint{ID: id, CaseID: "case", PlanID: plan.ID, UserID: user, Scope: scope, Revision: 1, At: at, KPIs: []BriefKPI{{BriefRequirement: req, Value: value, Unit: "percent", Status: "tracking"}}, Factors: map[string]float64{"factor_tasks_completed": completed, "factor_tasks_total": total}, ExpiresAt: now.Add(90 * 24 * time.Hour)}
	}
	for _, p := range []AnalyticsHistoryPoint{point("before", viewer.ID, analyticsScope(viewer), beforeAt, &b, 1, 2), point("after", viewer.ID, analyticsScope(viewer), afterAt, &c, 3, 4), point("other-user", owner.ID, analyticsScope(owner), now.Add(-time.Minute), &b, 100, 200), point("future", viewer.ID, analyticsScope(viewer), now.Add(time.Hour), &b, 100, 200)} {
		if _, e := s.db.Collection("case_analytics_history").InsertOne(ctx, p); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := s.db.Collection("case_work_items").InsertMany(ctx, []interface{}{bson.M{"_id": "task", "case_id": "case", "title": "Visible task", "history": bson.A{bson.M{"at": afterAt.Add(-time.Minute), "action": "complete"}}}, bson.M{"_id": "foreign", "case_id": "other", "title": "Foreign hidden task", "history": bson.A{bson.M{"at": afterAt.Add(-time.Minute), "action": "complete"}}}}); e != nil {
		t.Fatal(e)
	}
	comparison, e := s.CompareBrief(ctx, "case", plan.ID, viewer, 1)
	if e != nil || comparison.Before.Samples != 1 || comparison.After.Samples != 1 || comparison.Before.SampleID != "before" || comparison.After.SampleID != "after" || comparison.Rows[0].Delta == nil || *comparison.Rows[0].Delta != 25 {
		t.Fatal(comparison, e)
	}
	explanation, e := s.ExplainBrief(ctx, "case", plan.ID, "r", "before", "after", viewer)
	if e != nil || explanation.CausalityConfirmed || len(explanation.Factors) != 2 || len(explanation.Records) != 1 || explanation.Records[0].ID != "task" {
		t.Fatal(explanation, e)
	}
	if _, e = s.ExplainBrief(ctx, "case", plan.ID, "r", "before", "other-user", viewer); e == nil {
		t.Fatal("another user's snapshot read")
	}
	if _, e = s.CompareBrief(ctx, "case", plan.ID, outsider, 1); e == nil {
		t.Fatal("outsider comparison read")
	}
	higher := viewer
	higher.Clearance = 2
	comparison, e = s.CompareBrief(ctx, "case", plan.ID, higher, 1)
	if e != nil || comparison.Rows[0].Delta != nil {
		t.Fatal("another scope comparison read", comparison, e)
	}
	if _, e = s.CompareBrief(ctx, "case", plan.ID, viewer, 2); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
}
