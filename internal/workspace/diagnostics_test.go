package workspace

import (
	"errors"
	"fmt"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"testing"
	"time"
)

func TestClaimConflictPeriodsNormalizationAndStableIdentity(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	later := at.AddDate(0, 1, 0)
	a := Evidence{ID: "a", Classification: "internal", Claims: []EvidenceClaim{{EntityID: "entity", Field: "address", Value: "  Main   STREET ", ValidTo: &at}}}
	b := Evidence{ID: "b", Classification: "secret", Claims: []EvidenceClaim{{EntityID: "entity", Field: "address", Value: "Other street", ValidFrom: &at, ValidTo: &later}}}
	allowed := map[string]bool{"entity": true}
	out, cut, count := detectConflicts([]Evidence{a, b}, allowed)
	if len(out) != 0 || cut || count != 2 {
		t.Fatal("adjacent periods conflict", out, cut, count)
	}
	a.Claims[0].ValidTo = nil
	b.Claims[0].Value = "main street"
	out, _, _ = detectConflicts([]Evidence{a, b}, allowed)
	if len(out) != 0 {
		t.Fatal("equivalent values conflict")
	}
	b.Claims[0].Value = "Other street"
	out, _, _ = detectConflicts([]Evidence{a, b}, allowed)
	reverse, _, _ := detectConflicts([]Evidence{b, a}, allowed)
	if len(out) != 1 || out[0].classification != "secret" || out[0].ID != reverse[0].ID || out[0].Fingerprint != reverse[0].Fingerprint {
		t.Fatal("unstable identity", out, reverse)
	}
	original := out[0]
	b.Claims[0].Value = "Changed"
	changed, _, _ := detectConflicts([]Evidence{a, b}, allowed)
	if changed[0].ID != original.ID || changed[0].Fingerprint == original.Fingerprint {
		t.Fatal("review fingerprint did not change")
	}
	hidden, _, count := detectConflicts([]Evidence{a, b}, map[string]bool{})
	if len(hidden) != 0 || count != 0 {
		t.Fatal("hidden entity leaked")
	}
}
func TestConflictOutputBound(t *testing.T) {
	ev := []Evidence{}
	for i := 0; i < 30; i++ {
		ev = append(ev, Evidence{ID: fmt.Sprint(i), Classification: "public", Claims: []EvidenceClaim{{EntityID: "entity", Field: "name", Value: fmt.Sprint(i)}}})
	}
	out, cut, count := detectConflicts(ev, map[string]bool{"entity": true})
	if len(out) != 100 || !cut || count != 30 {
		t.Fatal("output unbounded", len(out), cut, count)
	}
}

func TestCaseDiagnosticsScopesReviewAndReadinessMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	for _, doc := range []bson.M{{"_id": "entity", "type": "person", "classification": "internal", "properties": bson.M{"name": "Ali"}}, {"_id": "secret", "type": "person", "classification": "secret", "properties": bson.M{"name": "Hidden"}}} {
		if _, err := s.db.Collection("entities").InsertOne(ctx, doc); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"entity", "secret"} {
		if _, err := s.db.Collection("case_entities").InsertOne(ctx, bson.M{"case_id": "case", "entity_id": id}); err != nil {
			t.Fatal(err)
		}
	}
	in := evidenceInput()
	in.Claims = []EvidenceClaim{{EntityID: "entity", Field: " ADDRESS ", Value: "Tashkent"}}
	first, err := s.AddEvidence(ctx, "case", owner, in)
	if err != nil {
		t.Fatal(err)
	}
	if first.Claims[0].Field != "address" {
		t.Fatal("field not normalized")
	}
	verified, err := s.VerifyEvidence(ctx, "case", first.ID, owner)
	if err != nil || verified.Status != "verified" {
		t.Fatal(verified, err)
	}
	in.Claims[0].Value = "Samarkand"
	if _, err = s.AddEvidence(ctx, "case", owner, in); err != nil {
		t.Fatal(err)
	}
	in.Claims = []EvidenceClaim{{EntityID: "secret", Field: "name", Value: "Secret"}}
	secret, err := s.AddEvidence(ctx, "case", owner, in)
	if err != nil || secret.Classification != "secret" {
		t.Fatal("claim classification not retained", secret, err)
	}
	in.Claims = []EvidenceClaim{{EntityID: "missing", Field: "name", Value: "Bad"}}
	if _, err = s.AddEvidence(ctx, "case", owner, in); !errors.Is(err, ErrInvalid) {
		t.Fatal("unlinked entity accepted", err)
	}
	in.Claims = []EvidenceClaim{{EntityID: "entity", Field: "name", Value: "A"}, {EntityID: "entity", Field: "name", Value: "B"}}
	if _, err = s.AddEvidence(ctx, "case", owner, in); !errors.Is(err, ErrInvalid) {
		t.Fatal("ambiguous duplicate claim accepted", err)
	}
	d, err := s.Diagnostics(ctx, "case", viewer)
	if err != nil || d.EvidenceCount != 2 || d.ClaimsCount != 2 || len(d.Conflicts) != 1 {
		t.Fatal("scoping or conflict failed", d, err)
	}
	if _, err := s.Diagnostics(ctx, "case", outsider); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatal("outsider access", err)
	}
	conflict := d.Conflicts[0]
	request := ConflictReviewInput{Fingerprint: conflict.Fingerprint, Status: "dismissed", Reason: "Two valid address values"}
	if _, err := s.ReviewConflict(ctx, "case", conflict.ID, viewer, request); err == nil {
		t.Fatal("viewer reviewed")
	}
	if _, err := s.ReviewConflict(ctx, "case", conflict.ID, reviewer, request); err != nil {
		t.Fatal(err)
	}
	d, err = s.Diagnostics(ctx, "case", viewer)
	if err != nil || d.Conflicts[0].Status != "dismissed" || d.Conflicts[0].Reason != request.Reason {
		t.Fatal("review not applied", d, err)
	}
	if _, err := s.db.Collection("case_evidence").UpdateByID(ctx, first.ID, bson.M{"$set": bson.M{"claims.0.value": "Bukhara"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReviewConflict(ctx, "case", conflict.ID, reviewer, request); !errors.Is(err, ErrConflict) {
		t.Fatal("stale fingerprint accepted", err)
	}
	d, err = s.Diagnostics(ctx, "case", viewer)
	if err != nil || d.Conflicts[0].Status != "open" {
		t.Fatal("stale review not invalidated", d, err)
	}
	// No hidden evidence count or claim value is returned to the viewer.
	for _, v := range d.Conflicts {
		for _, side := range v.Sides {
			if side.Claim.Value == "Secret" {
				t.Fatal("secret leaked")
			}
		}
	}
	checks := map[string]ReadinessCheck{}
	for _, v := range d.Checks {
		checks[v.Key] = v
	}
	if checks["description"].Passed || checks["report"].Passed || checks["tasks"].Passed || checks["conflicts"].Passed || !checks["sources"].Passed {
		t.Fatal("readiness rules wrong", checks)
	}
	request.Fingerprint = d.Conflicts[0].Fingerprint
	request.Status = "resolved"
	if _, err := s.ReviewConflict(ctx, "case", conflict.ID, reviewer, request); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Collection("cases").UpdateByID(ctx, "case", bson.M{"$set": bson.M{"description": "Prepared case"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Collection("case_work_items").InsertOne(ctx, bson.M{"case_id": "case", "status": "completed"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Collection("case_report_versions").InsertOne(ctx, Report{ID: "report", CaseID: "case", Version: 1, Summary: "Grounded summary", Evidence: []Evidence{*first}, Status: "approved", Classification: "internal"}); err != nil {
		t.Fatal(err)
	}
	d, err = s.Diagnostics(ctx, "case", viewer)
	if err != nil || d.Score != 100 {
		t.Fatal("completed case not ready", d, err)
	}
	if _, err := s.db.Collection("case_entities").DeleteMany(ctx, bson.M{"case_id": "case", "entity_id": "entity"}); err != nil {
		t.Fatal(err)
	}
	d, err = s.Diagnostics(ctx, "case", viewer)
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range d.Checks {
		if check.Key == "claim_links" && (check.Passed || check.Missing != 2) {
			t.Fatal("removed claim links ignored", check)
		}
	}
}
