package workspace

import (
	"errors"
	"go.mongodb.org/mongo-driver/bson"
	"testing"
)

func TestMatrixHistoryAtomicAndScopedMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	plan := testDecisionPlan()
	if _, e := s.db.Collection("case_analytics_briefs").InsertOne(ctx, plan); e != nil {
		t.Fatal(e)
	}
	in := MatrixInput{PlanRevision: 1, Status: "in_progress", Criteria: []AcceptanceCriterion{{ID: "a", Text: "Original criterion"}}}
	r, e := s.SaveMatrixRecord(ctx, "case", plan.ID, "r", owner, in)
	if e != nil {
		t.Fatal(e)
	}
	in.Version = r.Version
	in.Criteria = nil
	in.Notes = "Removed obsolete criterion"
	r, e = s.SaveMatrixRecord(ctx, "case", plan.ID, "r", owner, in)
	if e != nil {
		t.Fatal(e)
	}
	history, e := s.MatrixHistory(ctx, "case", plan.ID, "r", viewer, 0)
	if e != nil || len(history.Rows) != 2 || len(history.Rows[0].Record.Criteria) != 0 || history.Rows[1].Record.Criteria[0].Text != "Original criterion" || history.Rows[0].Record.UpdatedBy != owner.ID {
		t.Fatal(history, e)
	}
	if _, e = s.SaveMatrixRecord(ctx, "case", plan.ID, "r", owner, in); !errors.Is(e, ErrConflict) {
		t.Fatal("stale edit committed", e)
	}
	history, e = s.MatrixHistory(ctx, "case", plan.ID, "r", viewer, 0)
	if e != nil || len(history.Rows) != 2 {
		t.Fatal("failed edit added history", history, e)
	}
	if _, e = s.MatrixHistory(ctx, "case", plan.ID, "r", outsider, 0); e == nil {
		t.Fatal("outsider history read")
	}
	if _, e = s.db.Collection("case_evidence").InsertOne(ctx, bson.M{"_id": "secret-history-proof", "case_id": "case", "classification": "secret", "title": "Hidden"}); e != nil {
		t.Fatal(e)
	}
	in.Version = r.Version
	in.EvidenceIDs = []string{"secret-history-proof"}
	if _, e = s.SaveMatrixRecord(ctx, "case", plan.ID, "r", owner, in); e != nil {
		t.Fatal(e)
	}
	history, e = s.MatrixHistory(ctx, "case", plan.ID, "r", viewer, 0)
	if e != nil || len(history.Rows) != 2 {
		t.Fatal("secret history exposed", history, e)
	}
	for _, row := range history.Rows {
		if len(row.Record.EvidenceIDs) > 0 {
			t.Fatal("hidden evidence reference exposed")
		}
	}
}
