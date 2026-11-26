package entities

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestImportProgressCountsSkippedAndFailedRows(t *testing.T) {
	var svc Service // These actions need no database calls.
	rows := make([]ImportCommitEntity, 25)
	for i := range rows {
		rows[i].Index = i
		rows[i].Action = ImportActionSkip
	}
	rows[12].Action = "bad"
	var checkpoints []int
	result, err := svc.CommitImportProgress(context.Background(), ImportCommitRequest{Entities: rows}, func(done, total int) {
		if total != 25 {
			t.Fatalf("total=%d", total)
		}
		checkpoints = append(checkpoints, done)
	})
	if err != nil || result.Skipped != 24 || len(result.Errors) != 1 || !reflect.DeepEqual(checkpoints, []int{10, 20, 25}) {
		t.Fatalf("progress excluded skipped/errors: %+v %v %v", result, checkpoints, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err = svc.CommitImportProgress(ctx, ImportCommitRequest{Entities: rows[:1]}, func(_, _ int) { cancel() })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("final checkpoint cancellation ignored: %v", err)
	}
}

func TestParseImportCSV_Basic(t *testing.T) {
	csv := "type,classification,source_id,label,risk_score\n" +
		"person,unclassified,src-1,John Doe,42\n" +
		"organization,secret,,Acme Corp,\n"

	rows, errs := ParseImportCSV(strings.NewReader(csv))
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got %v", errs)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(rows))
	}

	r0 := rows[0]
	if r0.Index != 0 || r0.Type != "person" || r0.Classification != "unclassified" || r0.SourceID != "src-1" {
		t.Fatalf("unexpected row 0: %+v", r0)
	}
	if r0.Properties["label"] != "John Doe" || r0.Properties["risk_score"] != "42" {
		t.Fatalf("unexpected properties on row 0: %+v", r0.Properties)
	}

	r1 := rows[1]
	if r1.Index != 1 || r1.SourceID != "" {
		t.Fatalf("unexpected row 1: %+v", r1)
	}
	if _, ok := r1.Properties["risk_score"]; ok {
		t.Fatalf("expected blank cell to be omitted from properties, got %+v", r1.Properties)
	}
}

func TestParseImportCSV_MissingRequiredHeader(t *testing.T) {
	csv := "type,label\nperson,John\n"
	rows, errs := ParseImportCSV(strings.NewReader(csv))
	if rows != nil {
		t.Fatalf("expected no rows, got %v", rows)
	}
	if len(errs) != 1 || !strings.Contains(errs[0], "classification") {
		t.Fatalf("expected a classification-column error, got %v", errs)
	}
}

func TestParseImportCSV_SkipsRowMissingRequiredField(t *testing.T) {
	csv := "type,classification,label\n" +
		"person,unclassified,Valid Row\n" +
		",secret,Missing Type\n" +
		"organization,,Missing Classification\n"

	rows, errs := ParseImportCSV(strings.NewReader(csv))
	if len(rows) != 1 || rows[0].Properties["label"] != "Valid Row" {
		t.Fatalf("expected only the valid row to survive, got %+v", rows)
	}
	if len(errs) != 2 {
		t.Fatalf("expected 2 row errors, got %v", errs)
	}
}

func TestParseImportCSV_EmptyFile(t *testing.T) {
	rows, errs := ParseImportCSV(strings.NewReader(""))
	if rows != nil || len(errs) != 1 {
		t.Fatalf("expected a single 'file is empty' error, got rows=%v errs=%v", rows, errs)
	}
}

func TestParseImportCSV_HeaderCaseAndSpacingInsensitive(t *testing.T) {
	csv := "Type,Classification,Source ID\nperson,public,src-9\n"
	rows, errs := ParseImportCSV(strings.NewReader(csv))
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got %v", errs)
	}
	if len(rows) != 1 || rows[0].SourceID != "src-9" {
		t.Fatalf("expected 'Source ID' header to map to source_id, got %+v", rows)
	}
}

func TestParseImportJSON_Basic(t *testing.T) {
	doc := `{
		"entities": [
			{"type": "person", "classification": "unclassified", "properties": {"label": "A"}},
			{"type": "person", "classification": "unclassified", "properties": {"label": "B"}}
		],
		"relationships": [
			{"from_index": 0, "to_index": 1, "type": "knows"}
		]
	}`

	rows, rels, errs := ParseImportJSON(strings.NewReader(doc))
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got %v", errs)
	}
	if len(rows) != 2 || len(rels) != 1 {
		t.Fatalf("expected 2 entity rows and 1 relationship, got rows=%v rels=%v", rows, rels)
	}
	if rels[0].FromIndex == nil || *rels[0].FromIndex != 0 || rels[0].ToIndex == nil || *rels[0].ToIndex != 1 {
		t.Fatalf("unexpected relationship endpoints: %+v", rels[0])
	}
}

func TestParseImportJSON_IndexStaysStableWhenEntityDropped(t *testing.T) {
	doc := `{
		"entities": [
			{"type": "person", "classification": "unclassified", "properties": {"label": "A"}},
			{"type": "", "classification": "unclassified", "properties": {"label": "Dropped"}},
			{"type": "person", "classification": "unclassified", "properties": {"label": "C"}}
		]
	}`

	rows, _, errs := ParseImportJSON(strings.NewReader(doc))
	if len(errs) != 1 {
		t.Fatalf("expected 1 error for the dropped row, got %v", errs)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 surviving rows, got %d", len(rows))
	}
	// The third entity in the file (index 2) must keep Index 2 even though
	// only 2 rows survived — otherwise a relationship referencing to_index=2
	// would silently resolve to the wrong entity.
	if rows[1].Index != 2 || rows[1].Properties["label"] != "C" {
		t.Fatalf("expected surviving row to keep its original index 2, got %+v", rows[1])
	}
}

func TestParseImportJSON_RelationshipRequiresEndpoints(t *testing.T) {
	doc := `{
		"entities": [{"type": "person", "classification": "unclassified"}],
		"relationships": [{"type": "knows"}]
	}`
	_, _, errs := ParseImportJSON(strings.NewReader(doc))
	if len(errs) != 1 || !strings.Contains(errs[0], "from/to") {
		t.Fatalf("expected a from/to error, got %v", errs)
	}
}

func TestParseImportJSON_InvalidJSON(t *testing.T) {
	_, _, errs := ParseImportJSON(strings.NewReader("not json"))
	if len(errs) != 1 || !strings.Contains(errs[0], "invalid JSON") {
		t.Fatalf("expected an invalid JSON error, got %v", errs)
	}
}

func TestRowLabel(t *testing.T) {
	cases := []struct {
		name  string
		props map[string]interface{}
		want  string
	}{
		{"label wins", map[string]interface{}{"label": "L", "name": "N"}, "L"},
		{"falls back to name", map[string]interface{}{"name": "N"}, "N"},
		{"neither present", map[string]interface{}{"other": "x"}, ""},
		{"non-string label ignored", map[string]interface{}{"label": 5, "name": "N"}, "N"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := rowLabel(c.props); got != c.want {
				t.Fatalf("rowLabel(%v) = %q, want %q", c.props, got, c.want)
			}
		})
	}
}

func TestResolveImportEndpoint(t *testing.T) {
	resolved := map[int]string{0: "ent-A", 1: "ent-B"}

	if id, err := resolveImportEndpoint(nil, "ent-explicit", resolved); err != nil || id != "ent-explicit" {
		t.Fatalf("expected explicit ID to win, got id=%q err=%v", id, err)
	}

	idx := 1
	if id, err := resolveImportEndpoint(&idx, "", resolved); err != nil || id != "ent-B" {
		t.Fatalf("expected index lookup to resolve to ent-B, got id=%q err=%v", id, err)
	}

	missing := 5
	if _, err := resolveImportEndpoint(&missing, "", resolved); err == nil {
		t.Fatalf("expected an error for an unresolved index")
	}

	if _, err := resolveImportEndpoint(nil, "", resolved); err == nil {
		t.Fatalf("expected an error when neither index nor entity id is given")
	}
}
