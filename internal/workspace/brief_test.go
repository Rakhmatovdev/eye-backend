package workspace

import (
	"errors"
	"go.mongodb.org/mongo-driver/bson"
	"intelligence-platform/internal/attachments"
	"strings"
	"testing"
	"time"
)

func TestBriefExtractsCitedRequirementsAndConservativeTargets(t *testing.T) {
	rows, omitted, err := parseBrief("TZ\n1. Kamida 10 ta shaxs kuzatilishi kerak\n2. Bajarilgan vazifalar ≥ 90%\n3. Kechikkan vazifalar ko‘pi bilan 2 ta\n4. AI accuracy 99% bo‘lishi kerak\n5. Last 24 hours events must be visible")
	if err != nil || omitted != 0 || len(rows) != 5 {
		t.Fatal(rows, omitted, err)
	}
	if rows[0].Line != 2 || rows[0].Metric != "people_total" || rows[0].Target == nil || *rows[0].Target != 10 {
		t.Fatal(rows[0])
	}
	if rows[1].Metric != "tasks_completed_pct" || rows[1].Target == nil || *rows[1].Target != 90 {
		t.Fatal(rows[1])
	}
	if rows[2].Metric != "tasks_overdue" || rows[2].Operator != "lte" || rows[2].Target == nil || *rows[2].Target != 2 {
		t.Fatal(rows[2])
	}
	if rows[3].Metric != "" || rows[3].Target != nil {
		t.Fatal("unknown KPI guessed", rows[3])
	}
	if rows[4].Metric != "events_24h" || rows[4].Target != nil {
		t.Fatal("time window misread as target", rows[4])
	}
	if target, _ := briefTarget("At least 2 tasks and at most 4 tasks", "tasks_overdue"); target != nil {
		t.Fatal("ambiguous threshold accepted")
	}
	if target, _ := briefTarget("Completed tasks at least 2026", "tasks_completed_pct"); target != nil {
		t.Fatal("year interpreted as percentage")
	}
}
func TestBriefLimitsDoNotSilentlyFabricateCoverage(t *testing.T) {
	lines := []string{}
	for i := 0; i < 35; i++ {
		lines = append(lines, "- Required requirement "+strings.Repeat("x", i+1))
	}
	rows, omitted, err := parseBrief(strings.Join(lines, "\n"))
	if err != nil || len(rows) != 35 || omitted != 0 {
		t.Fatal(len(rows), omitted, err)
	}
	if _, _, err = parseBrief(strings.Repeat("x", 32001)); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}
func TestBriefLiveUsesRealVisibleDataCASAndAccessMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	att, err := s.files.Upload(ctx, attachments.SubjectCase, "case", "brief.txt", "text/plain", owner.ID, "TZ", "", nil, strings.NewReader("1. Kamida 2 ta shaxs bo‘lishi kerak\n2. Completed tasks at least 90%\n3. Kechikkan vazifalar ko‘pi bilan 0 ta\n4. AI accuracy 99% required\n5. Evidence assessed at least 50%\n6. Last 24 hours events required\n7. Relationships at least 1 relationships"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.CreateBrief(ctx, "case", viewer, BriefInput{att.ID, "Scope"}); err == nil {
		t.Fatal("read-only write allowed")
	}
	if _, err = s.CreateBrief(ctx, "other", owner, BriefInput{att.ID, "Foreign"}); err == nil {
		t.Fatal("foreign case accepted")
	}
	plan, err := s.CreateBrief(ctx, "case", owner, BriefInput{att.ID, "Live scope"})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := s.LiveBrief(ctx, "case", plan.ID, viewer)
	if err != nil || len(snapshot.KPIs) != 0 {
		t.Fatal("draft calculated", snapshot, err)
	}
	mappings := []BriefMapping{}
	for _, r := range plan.Requirements {
		mappings = append(mappings, BriefMapping{ID: r.ID, Metric: r.Metric, Target: r.Target, Operator: r.Operator})
	}
	saved, err := s.UpdateBrief(ctx, "case", plan.ID, owner, BriefUpdate{plan.Revision, true, mappings})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.UpdateBrief(ctx, "case", plan.ID, owner, BriefUpdate{plan.Revision, true, mappings}); !errors.Is(err, ErrConflict) {
		t.Fatal("stale revision accepted", err)
	}
	now := time.Now().UTC()
	past := now.Add(-time.Hour)
	fixtures := map[string][]interface{}{
		"entities":        {bson.M{"_id": "visible", "type": "person", "classification": "internal"}, bson.M{"_id": "secret", "type": "person", "classification": "secret"}, bson.M{"_id": "foreign", "type": "person", "classification": "public"}},
		"case_entities":   {bson.M{"case_id": "case", "entity_id": "visible"}, bson.M{"case_id": "case", "entity_id": "secret"}},
		"case_evidence":   {bson.M{"case_id": "case", "classification": "internal", "reliability": "high"}, bson.M{"case_id": "case", "classification": "secret", "reliability": "unassessed"}},
		"case_work_items": {bson.M{"case_id": "case", "status": "completed", "due_at": past}, bson.M{"case_id": "case", "status": "open", "due_at": past}, bson.M{"case_id": "other", "status": "completed"}},
		"relationships":   {bson.M{"entity_id_from": "visible", "entity_id_to": "secret"}, bson.M{"entity_id_from": "visible", "entity_id_to": "foreign"}},
		"events":          {bson.M{"entity_id": "visible", "timestamp": past}, bson.M{"entity_id": "secret", "timestamp": past}, bson.M{"entity_id": "visible", "timestamp": now.Add(time.Hour)}},
	}
	for col, docs := range fixtures {
		if _, err = s.db.Collection(col).InsertMany(ctx, docs); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err = s.LiveBrief(ctx, "case", saved.ID, viewer)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]BriefKPI{}
	for _, k := range snapshot.KPIs {
		values[k.Metric] = k
	}
	for metric, want := range map[string]float64{"people_total": 1, "tasks_completed_pct": 50, "tasks_overdue": 1, "evidence_assessed_pct": 100, "events_24h": 1, "relationships_total": 0} {
		k := values[metric]
		if k.Value == nil || *k.Value != want {
			t.Fatal(metric, k, want)
		}
	}
	if values[""].Value != nil || values[""].Status != "no_data" || values[""].Reason != "unmapped" {
		t.Fatal("unmapped requirement fabricated", values[""])
	}
	if _, err = s.LiveBrief(ctx, "case", saved.ID, outsider); err == nil {
		t.Fatal("outsider could read")
	}
	if _, err = s.db.Collection("entities").InsertOne(ctx, bson.M{"_id": "new", "type": "person", "classification": "internal"}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Collection("case_entities").InsertOne(ctx, bson.M{"case_id": "case", "entity_id": "new"}); err != nil {
		t.Fatal(err)
	}
	snapshot, err = s.LiveBrief(ctx, "case", saved.ID, viewer)
	if err != nil || snapshot.KPIs[0].Value == nil || *snapshot.KPIs[0].Value != 2 || snapshot.KPIs[0].Status != "met" {
		t.Fatal("live change not reflected", snapshot, err)
	}
	if err = s.files.Delete(ctx, attachments.SubjectCase, "case", att.ID); err != nil {
		t.Fatal(err)
	}
	snapshot, err = s.LiveBrief(ctx, "case", saved.ID, viewer)
	if err != nil || snapshot.SourceAvailable {
		t.Fatal("deleted source not disclosed", snapshot, err)
	}
	bad := append([]BriefMapping{}, mappings...)
	bad[0].Metric = "$where"
	if _, err = s.UpdateBrief(ctx, "case", saved.ID, owner, BriefUpdate{saved.Revision, true, bad}); !errors.Is(err, ErrInvalid) {
		t.Fatal("executable mapping accepted", err)
	}
	// An empty denominator must be unavailable rather than a manufactured 0%.
	if _, err = s.db.Collection("case_work_items").DeleteMany(ctx, bson.M{"case_id": "case"}); err != nil {
		t.Fatal(err)
	}
	snapshot, err = s.LiveBrief(ctx, "case", saved.ID, viewer)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range snapshot.KPIs {
		if k.Metric == "tasks_completed_pct" && k.Value != nil {
			t.Fatal("empty task denominator fabricated")
		}
	}
}
