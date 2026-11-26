package workspace

import (
	"fmt"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"intelligence-platform/internal/entities"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSourcePagesAndBoundedQuestionExcerpt(t *testing.T) {
	if pages := sourcePages("Plain document"); len(pages) != 1 || pages[0].Page != 0 {
		t.Fatal(pages)
	}
	pages := sourcePages("First\f\fThird\f")
	if len(pages) != 2 || pages[1].Page != 3 {
		t.Fatal(pages)
	}
	text := strings.Repeat("o‘zbekcha ", 400) + "important source statement" + strings.Repeat(" more text", 400)
	excerpt := sourceExcerpt(text, "important")
	if !strings.Contains(excerpt, "important source statement") || len([]rune(excerpt)) > 1800 {
		t.Fatal("source excerpt loses query or exceeds bound")
	}
}
func TestSavedGraphTimeSettingsValidateAndPersistMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	include := false
	settings := &GraphSettings{Layout: "grid", AsOf: "2026-10-12", IncludeUndated: &include}
	view, err := s.AddGraphView(ctx, "case", owner, GraphViewInput{Name: "Historical view", Settings: settings})
	if err != nil || view.Settings.AsOf != "2026-10-12" {
		t.Fatal(err)
	}
	views, err := s.GraphViews(ctx, "case", owner)
	if err != nil || len(views) != 1 || views[0].Settings.IncludeUndated == nil || *views[0].Settings.IncludeUndated {
		t.Fatal("time settings lost", err)
	}
	settings.AsOf = "2026-99-99"
	if _, err = s.AddGraphView(ctx, "case", owner, GraphViewInput{Name: "Invalid date", Settings: settings}); err == nil {
		t.Fatal("invalid historical date accepted")
	}
}
func TestEntityHistoryIsBoundedAndRetainsSnapshotClearanceMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	_, err := s.db.Collection("entities").InsertOne(ctx, bson.M{"_id": "tracked", "type": "person", "classification": "public", "properties": bson.M{"name": "Version 0"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Collection("case_entities").InsertOne(ctx, bson.M{"case_id": "case", "entity_id": "tracked"})
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(s)
	r := gin.New()
	r.PUT("/cases/:id/entity-watches/:entityId", func(c *gin.Context) {
		c.Set("user_id", "viewer")
		c.Set("clearance_level", 1)
		c.Set("role", "viewer")
		h.CaptureEntity(c)
	})
	for i := 0; i < 22; i++ {
		_, err = s.db.Collection("entities").UpdateByID(ctx, "tracked", bson.M{"$set": bson.M{"properties.name": fmt.Sprintf("Version %d", i)}})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/cases/case/entity-watches/tracked", nil))
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	rows, err := s.EntityWatches(ctx, "case", viewer)
	if err != nil || len(rows) != 1 || len(rows[0].History) != 20 || rows[0].History[0].Snapshot.Properties["name"] != "Version 2" || rows[0].Baseline.Classification != "internal" {
		t.Fatalf("history: %+v %v", rows, err)
	}
	// An older high-classification snapshot is hidden even if the live record and
	// current baseline are downgraded later.
	_, err = s.db.Collection("case_entity_watches").UpdateOne(ctx, bson.M{"user_id": "viewer"}, bson.M{"$set": bson.M{"history.0.snapshot.classification": "secret"}})
	if err != nil {
		t.Fatal(err)
	}
	rows, err = s.EntityWatches(ctx, "case", viewer)
	if err != nil || len(rows[0].History) != 19 {
		t.Fatal("historical clearance not enforced", err)
	}
}
func TestCrossCaseIdentityNormalizesOnlySupportedFields(t *testing.T) {
	a := &entities.Entity{ID: "a", Properties: map[string]interface{}{"phone": "+998 (90) 123-45-67", "email": " A@EXAMPLE.COM ", "name": "Alice"}}
	b := &entities.Entity{ID: "b", Properties: map[string]interface{}{"phone": "998901234567", "email": "a@example.com", "name": "Alice"}}
	if len(crossCaseReasons(a, b)) != 2 {
		t.Fatal("normalized identifiers missing")
	}
	b.Properties = map[string]interface{}{"name": "Alice", "phone": "12"}
	if len(crossCaseReasons(a, b)) != 0 {
		t.Fatal("name or short phone became identity evidence")
	}
	b.ID = "a"
	if got := crossCaseReasons(a, b); len(got) != 1 || got[0].Field != "entity_id" {
		t.Fatal(got)
	}
}
func TestHypothesisQuestionsValidation(t *testing.T) {
	r := emptyResearch("case", "internal")
	r.Hypotheses = []Hypothesis{{ID: "h", Title: "Possible explanation", Status: "open", Questions: []CheckItem{{ID: "q", Title: "What would disprove this?"}}}}
	if err := validateResearch(*r); err != nil {
		t.Fatal(err)
	}
	r.Hypotheses[0].Questions = append(r.Hypotheses[0].Questions, r.Hypotheses[0].Questions[0])
	if validateResearch(*r) == nil {
		t.Fatal("duplicate question accepted")
	}
	r.Hypotheses[0].Questions = nil
	normalizeResearch(r)
	if r.Hypotheses[0].Questions == nil {
		t.Fatal("legacy question list not normalized")
	}
}
func TestCrossCaseFiltersForeignCasesAndLiveEntityClearanceMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	fixtures := map[string][]interface{}{
		"cases":         {bson.M{"_id": "peer", "title": "Visible peer", "classification": "internal", "project_id": "project", "owner_id": "owner"}, bson.M{"_id": "foreign", "title": "Hidden foreign title", "classification": "public", "owner_id": "outsider"}, bson.M{"_id": "secret", "title": "Hidden secret title", "classification": "secret", "project_id": "project", "owner_id": "owner"}},
		"entities":      {bson.M{"_id": "base", "type": "person", "classification": "internal", "properties": bson.M{"phone": "998901234567", "name": "Base"}}, bson.M{"_id": "match", "type": "person", "classification": "internal", "properties": bson.M{"phone": "+998 90 123 45 67", "name": "Peer"}}, bson.M{"_id": "hidden", "type": "person", "classification": "secret", "properties": bson.M{"phone": "998901234567", "name": "Hidden"}}},
		"case_entities": {bson.M{"case_id": "case", "entity_id": "base"}, bson.M{"case_id": "peer", "entity_id": "match"}, bson.M{"case_id": "peer", "entity_id": "hidden"}, bson.M{"case_id": "foreign", "entity_id": "base"}, bson.M{"case_id": "secret", "entity_id": "base"}},
	}
	for col, docs := range fixtures {
		if _, err := s.db.Collection(col).InsertMany(ctx, docs); err != nil {
			t.Fatal(err)
		}
	}
	result, err := s.CrossCase(ctx, "case", viewer)
	if err != nil || len(result.Items) != 1 || result.CheckedCases != 1 || result.Items[0].CaseID != "peer" || result.Items[0].ToID != "match" {
		t.Fatalf("scope failure: %+v %v", result, err)
	}
	if _, err = s.CrossCase(ctx, "case", outsider); err == nil {
		t.Fatal("foreign actor read matches")
	}
	_, err = s.db.Collection("entities").UpdateByID(ctx, "match", bson.M{"$set": bson.M{"classification": "secret"}})
	if err != nil {
		t.Fatal(err)
	}
	result, err = s.CrossCase(ctx, "case", viewer)
	if err != nil || len(result.Items) != 0 {
		t.Fatal("raised classification leaked", err)
	}
}
func TestFileCitationsUseOnlyAccessibleEvidenceAndExtractedTextMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	file, err := s.files.Upload(ctx, "case", "case", "source.txt", "text/plain", "owner", "Archive", "", nil, strings.NewReader("First page\fSecond page"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.files.ExtractText(ctx, "case", "case", file.ID); err != nil {
		t.Fatal(err)
	}
	ev, err := s.AddEvidence(ctx, "case", owner, EvidenceInput{Title: "Document", Source: "Archive", Conclusion: "Review document", Reliability: "medium", Assessment: "observation", AttachmentIDs: []string{file.ID}})
	if err != nil {
		t.Fatal(err)
	}
	citations, err := s.fileCitations(ctx, "case", []Evidence{*ev}, "Second", 8)
	if err != nil || len(citations) != 2 || citations[1].Page != 2 || citations[1].AttachmentID != file.ID || citations[1].FileSHA256 != file.SHA256 {
		t.Fatalf("bad citations: %+v %v", citations, err)
	}
	citations, err = s.fileCitations(ctx, "case", []Evidence{*ev}, "", 1)
	if err != nil || len(citations) != 1 {
		t.Fatal("citation limit", err)
	}
	citations, err = s.fileCitations(ctx, "foreign", []Evidence{*ev}, "", 8)
	if err != nil || len(citations) != 0 {
		t.Fatal("foreign file cited", err)
	}
}
