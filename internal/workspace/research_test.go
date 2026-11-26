package workspace

import (
	"errors"
	"math"
	"testing"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"intelligence-platform/internal/workflow"
)

func TestResearchRejectsBrokenReferencesAndContradictoryAssessment(t *testing.T) {
	for name, mutate := range map[string]func(*Research){
		"missing card":       func(r *Research) { r.Links = []BoardLink{{From: "a", To: "missing", Label: "link"}} },
		"self link":          func(r *Research) { r.Links = []BoardLink{{From: "a", To: "a", Label: "link"}} },
		"duplicate card":     func(r *Research) { r.Cards = append(r.Cards, r.Cards[0]) },
		"nonfinite position": func(r *Research) { r.Cards[0].X = math.Inf(1) },
		"negative position":  func(r *Research) { r.Cards[0].Y = -1 },
		"invalid reference":  func(r *Research) { r.Cards[0].Kind = "entity" },
		"both sides": func(r *Research) {
			r.Hypotheses = []Hypothesis{{ID: "h", Title: "Hypothesis", Status: "open", Supporting: []string{"e"}, Opposing: []string{"e"}}}
		},
		"invalid status": func(r *Research) { r.Hypotheses = []Hypothesis{{ID: "h", Title: "Hypothesis", Status: "proven"}} },
	} {
		t.Run(name, func(t *testing.T) {
			r := emptyResearch("case", "internal")
			r.Cards = []BoardCard{{ID: "a", Kind: "note", Note: "Observation"}}
			mutate(r)
			if !errors.Is(validateResearch(*r), ErrInvalid) {
				t.Fatal("invalid research accepted")
			}
		})
	}
	r := emptyResearch("case", "internal")
	r.Cards = []BoardCard{{ID: "a", Kind: "note", Note: "Observation"}, {ID: "b", Kind: "evidence", RefID: "e", Note: "Source"}}
	r.Links = []BoardLink{{From: "a", To: "b", Label: "supported by"}}
	if err := validateResearch(*r); err != nil {
		t.Fatal(err)
	}
}

func TestResearchPersistenceScopeAndConcurrentSaveMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	r, err := s.Research(ctx, "case", owner)
	if err != nil {
		t.Fatal(err)
	}
	r.Cards = append(r.Cards, BoardCard{ID: "note", Kind: "note", Note: "Analyst note"})
	saved, err := s.SaveResearch(ctx, "case", owner, *r)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Version != 1 || saved.UpdatedBy != "owner" {
		t.Fatalf("unexpected record: %+v", saved)
	}
	if _, err = s.SaveResearch(ctx, "case", owner, *r); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale save accepted: %v", err)
	}
	if _, err = s.SaveResearch(ctx, "case", viewer, *saved); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("viewer wrote: %v", err)
	}
	if _, err = s.Research(ctx, "case", outsider); !errors.Is(err, mongo.ErrNoDocuments) {
		t.Fatalf("outsider read: %v", err)
	}
	read, err := s.Research(ctx, "case", viewer)
	if err != nil || len(read.Cards) != 1 {
		t.Fatalf("viewer read failed: %v", err)
	}
	read.Cards = append(read.Cards, BoardCard{ID: "external", Kind: "evidence", RefID: "outside", Note: "Not in this case"})
	if _, err = s.SaveResearch(ctx, "case", owner, *read); !errors.Is(err, ErrForbidden) {
		t.Fatalf("out of scope reference accepted: %v", err)
	}
}

func TestResearchRetainsClassificationAndChecksLiveEntityMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	_, err := s.db.Collection("entities").InsertOne(ctx, bson.M{"_id": "entity", "type": "person", "classification": "secret", "properties": bson.M{"name": "Restricted"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Collection("case_entities").InsertOne(ctx, bson.M{"case_id": "case", "entity_id": "entity"})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := s.Research(ctx, "case", owner)
	r.Cards = []BoardCard{{ID: "a", Kind: "entity", RefID: "entity", Note: "Restricted note"}}
	saved, err := s.SaveResearch(ctx, "case", owner, *r)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Classification != "secret" {
		t.Fatal("classification not retained")
	}
	if _, err = s.Research(ctx, "case", viewer); !errors.Is(err, ErrForbidden) {
		t.Fatalf("restricted board leaked: %v", err)
	}
	_, err = s.db.Collection("case_entities").DeleteOne(ctx, bson.M{"case_id": "case", "entity_id": "entity"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Research(ctx, "case", owner); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unlinked reference exposed: %v", err)
	}
}

func TestTemplateTasksAreIdempotentMongo(t *testing.T) {
	ctx, s, flow := testWorkspace(t)
	for attempt := 0; attempt < 2; attempt++ {
		for i, title := range caseTemplates[0].Tasks {
			_, err := flow.CreateTemplateItem(ctx, "case", owner.ID, owner.Clearance, false, workflow.CreateRequest{Title: title, AssigneeID: owner.ID}, "general", i)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	count, err := s.db.Collection("case_work_items").CountDocuments(ctx, bson.M{"case_id": "case"})
	if err != nil || count != int64(len(caseTemplates[0].Tasks)) {
		t.Fatalf("duplicate tasks: %d %v", count, err)
	}
}

func TestEntityWatchesFilterLiveAndSnapshotClearanceMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	_, err := s.db.Collection("entities").InsertOne(ctx, bson.M{"_id": "entity", "type": "person", "classification": "internal", "properties": bson.M{"name": "Current"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Collection("case_entities").InsertOne(ctx, bson.M{"case_id": "case", "entity_id": "entity"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Collection("case_entity_watches").InsertMany(ctx, []interface{}{
		bson.M{"_id": "one", "case_id": "case", "user_id": "viewer", "baseline": bson.M{"_id": "entity", "classification": "secret"}},
		bson.M{"_id": "two", "case_id": "case", "user_id": "owner", "baseline": bson.M{"_id": "entity", "classification": "internal", "properties": bson.M{"name": "Original"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.EntityWatches(ctx, "case", viewer)
	if err != nil || len(rows) != 0 {
		t.Fatalf("snapshot leaked: %v %v", rows, err)
	}
	rows, err = s.EntityWatches(ctx, "case", owner)
	if err != nil || len(rows) != 1 || rows[0].Current.Properties["name"] != "Current" {
		t.Fatalf("current values missing: %v %v", rows, err)
	}
	_, err = s.db.Collection("entities").UpdateOne(ctx, bson.M{"_id": "entity"}, bson.M{"$set": bson.M{"classification": "unknown"}})
	if err != nil {
		t.Fatal(err)
	}
	rows, err = s.EntityWatches(ctx, "case", owner)
	if err != nil || len(rows) != 0 {
		t.Fatalf("live restriction bypassed: %v %v", rows, err)
	}
}
