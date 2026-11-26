package workspace

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/classification"
	"intelligence-platform/internal/entities"
	"intelligence-platform/internal/workflow"
)

type BoardCard struct {
	ID    string  `json:"id" bson:"id"`
	Kind  string  `json:"kind" bson:"kind"`
	RefID string  `json:"ref_id" bson:"ref_id"`
	Note  string  `json:"note" bson:"note"`
	X     float64 `json:"x" bson:"x"`
	Y     float64 `json:"y" bson:"y"`
}
type BoardLink struct {
	From  string `json:"from" bson:"from"`
	To    string `json:"to" bson:"to"`
	Label string `json:"label" bson:"label"`
}
type Hypothesis struct {
	ID         string      `json:"id" bson:"id"`
	Title      string      `json:"title" bson:"title"`
	Status     string      `json:"status" bson:"status"`
	Notes      string      `json:"notes" bson:"notes"`
	Supporting []string    `json:"supporting" bson:"supporting"`
	Opposing   []string    `json:"opposing" bson:"opposing"`
	Questions  []CheckItem `json:"questions" bson:"questions"`
}
type CheckItem struct {
	ID    string `json:"id" bson:"id"`
	Title string `json:"title" bson:"title"`
	Done  bool   `json:"done" bson:"done"`
}
type Research struct {
	ID             string       `json:"case_id" bson:"_id"`
	Version        int          `json:"version" bson:"version"`
	Classification string       `json:"classification" bson:"classification"`
	Cards          []BoardCard  `json:"cards" bson:"cards"`
	Links          []BoardLink  `json:"links" bson:"links"`
	Hypotheses     []Hypothesis `json:"hypotheses" bson:"hypotheses"`
	Checklist      []CheckItem  `json:"checklist" bson:"checklist"`
	ReportOutline  string       `json:"report_outline" bson:"report_outline"`
	UpdatedBy      string       `json:"updated_by" bson:"updated_by"`
	UpdatedAt      time.Time    `json:"updated_at" bson:"updated_at"`
}

func emptyResearch(id, label string) *Research {
	return &Research{ID: id, Classification: label, Cards: []BoardCard{}, Links: []BoardLink{}, Hypotheses: []Hypothesis{}, Checklist: []CheckItem{}}
}
func validateResearch(r Research) error {
	if r.Version < 0 || len(r.Cards) > 100 || len(r.Links) > 200 || len(r.Hypotheses) > 50 || len(r.Checklist) > 100 || len([]rune(r.ReportOutline)) > 16000 {
		return ErrInvalid
	}
	ids := map[string]bool{}
	for _, c := range r.Cards {
		if !validText(c.ID, 100) || ids[c.ID] || !validText(c.Note, 2000) || math.IsNaN(c.X) || math.IsNaN(c.Y) || math.IsInf(c.X, 0) || math.IsInf(c.Y, 0) || c.X < 0 || c.X > 1400 || c.Y < 0 || c.Y > 1000 {
			return ErrInvalid
		}
		if c.Kind != "note" && c.Kind != "entity" && c.Kind != "evidence" {
			return ErrInvalid
		}
		if c.Kind != "note" && !validText(c.RefID, 100) {
			return ErrInvalid
		}
		ids[c.ID] = true
	}
	links := map[string]bool{}
	for _, l := range r.Links {
		key := l.From + ":" + l.To
		if !ids[l.From] || !ids[l.To] || l.From == l.To || !validText(l.Label, 200) || links[key] {
			return ErrInvalid
		}
		links[key] = true
	}
	ids = map[string]bool{}
	for _, h := range r.Hypotheses {
		if !validText(h.ID, 100) || ids[h.ID] || !validText(h.Title, 300) || len([]rune(h.Notes)) > 4000 || len(h.Supporting) > 100 || len(h.Opposing) > 100 {
			return ErrInvalid
		}
		ids[h.ID] = true
		if len(h.Questions) > 30 {
			return ErrInvalid
		}
		questionIDs := map[string]bool{}
		for _, q := range h.Questions {
			if !validText(q.ID, 100) || !validText(q.Title, 300) || questionIDs[q.ID] {
				return ErrInvalid
			}
			questionIDs[q.ID] = true
		}
		if h.Status != "open" && h.Status != "supported" && h.Status != "rejected" && h.Status != "inconclusive" {
			return ErrInvalid
		}
		seen := map[string]bool{}
		for _, id := range append(append([]string{}, h.Supporting...), h.Opposing...) {
			if !validText(id, 100) || seen[id] {
				return ErrInvalid
			}
			seen[id] = true
		}
	}
	ids = map[string]bool{}
	for _, c := range r.Checklist {
		if !validText(c.ID, 100) || ids[c.ID] || !validText(c.Title, 300) {
			return ErrInvalid
		}
		ids[c.ID] = true
	}
	return nil
}

func normalizeResearch(r *Research) {
	if r.Cards == nil {
		r.Cards = []BoardCard{}
	}
	if r.Links == nil {
		r.Links = []BoardLink{}
	}
	if r.Hypotheses == nil {
		r.Hypotheses = []Hypothesis{}
	}
	if r.Checklist == nil {
		r.Checklist = []CheckItem{}
	}
	for i := range r.Hypotheses {
		if r.Hypotheses[i].Questions == nil {
			r.Hypotheses[i].Questions = []CheckItem{}
		}
		if r.Hypotheses[i].Supporting == nil {
			r.Hypotheses[i].Supporting = []string{}
		}
		if r.Hypotheses[i].Opposing == nil {
			r.Hypotheses[i].Opposing = []string{}
		}
	}
}

// Recheck live references on every read: removing an entity from a case or
// raising its classification must not expose a previously saved board.
func (s *Service) researchReferences(ctx context.Context, id string, a Actor, r *Research) error {
	evidence, err := s.Evidence(ctx, id, a)
	if err != nil {
		return err
	}
	entityList, err := s.cases.GetEntitiesAccessible(ctx, id, a.Clearance, a.Admin)
	if err != nil {
		return err
	}
	e := map[string]string{}
	n := map[string]string{}
	for _, v := range evidence {
		e[v.ID] = v.Classification
	}
	for _, v := range entityList {
		n[v.ID] = v.Classification
	}
	check := func(ref string, pool map[string]string) error {
		label, ok := pool[ref]
		if !ok {
			return ErrForbidden
		}
		level, valid := classification.RequiredLevel(label)
		if !valid {
			return ErrForbidden
		}
		old, _ := classification.RequiredLevel(r.Classification)
		if level > old {
			r.Classification = label
		}
		return nil
	}
	for _, c := range r.Cards {
		if c.Kind == "entity" {
			if err = check(c.RefID, n); err != nil {
				return err
			}
		}
		if c.Kind == "evidence" {
			if err = check(c.RefID, e); err != nil {
				return err
			}
		}
	}
	for _, h := range r.Hypotheses {
		for _, ref := range append(append([]string{}, h.Supporting...), h.Opposing...) {
			if err = check(ref, e); err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *Service) Research(ctx context.Context, id string, a Actor) (*Research, error) {
	c, err := s.access(ctx, id, a, false)
	if err != nil {
		return nil, err
	}
	r := emptyResearch(id, c.Classification)
	err = s.db.Collection("case_research").FindOne(ctx, bson.M{"_id": id}).Decode(r)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	if !visible(r.Classification, a) {
		return nil, ErrForbidden
	}
	currentLevel, _ := classification.RequiredLevel(c.Classification)
	retainedLevel, _ := classification.RequiredLevel(r.Classification)
	if currentLevel > retainedLevel {
		r.Classification = c.Classification
	}
	normalizeResearch(r)
	if err = s.researchReferences(ctx, id, a, r); err != nil {
		return nil, err
	}
	return r, nil
}
func (s *Service) SaveResearch(ctx context.Context, id string, a Actor, in Research) (*Research, error) {
	if _, err := s.access(ctx, id, a, true); err != nil {
		return nil, err
	}
	if err := validateResearch(in); err != nil {
		return nil, err
	}
	normalizeResearch(&in)
	old, err := s.Research(ctx, id, a)
	if err != nil {
		return nil, err
	}
	if old.Version != in.Version {
		return nil, ErrConflict
	}
	in.ID = id
	in.Classification = old.Classification
	if err = s.researchReferences(ctx, id, a, &in); err != nil {
		return nil, err
	}
	in.Version++
	in.UpdatedBy = a.ID
	in.UpdatedAt = time.Now().UTC()
	if old.Version == 0 {
		_, err = s.db.Collection("case_research").InsertOne(ctx, in)
		if mongo.IsDuplicateKeyError(err) {
			return nil, ErrConflict
		}
	} else {
		var res *mongo.UpdateResult
		res, err = s.db.Collection("case_research").ReplaceOne(ctx, bson.M{"_id": id, "version": old.Version}, in)
		if err == nil && res.MatchedCount == 0 {
			return nil, ErrConflict
		}
	}
	return &in, err
}

type EntityWatch struct {
	History    []EntityCapture  `json:"history" bson:"history"`
	ID         string           `json:"id" bson:"_id"`
	CaseID     string           `json:"case_id" bson:"case_id"`
	UserID     string           `json:"-" bson:"user_id"`
	Baseline   entities.Entity  `json:"baseline" bson:"baseline"`
	Current    *entities.Entity `json:"current" bson:"-"`
	CapturedAt time.Time        `json:"captured_at" bson:"captured_at"`
}
type EntityCapture struct {
	Snapshot entities.Entity `json:"snapshot" bson:"snapshot"`
	At       time.Time       `json:"at" bson:"at"`
}

func watchID(caseID, userID, entityID string) string { return caseID + ":" + userID + ":" + entityID }
func (s *Service) EntityWatches(ctx context.Context, id string, a Actor) ([]EntityWatch, error) {
	if _, err := s.access(ctx, id, a, false); err != nil {
		return nil, err
	}
	list, err := s.cases.GetEntitiesAccessible(ctx, id, a.Clearance, a.Admin)
	if err != nil {
		return nil, err
	}
	current := map[string]*entities.Entity{}
	for _, v := range list {
		current[v.ID] = v
	}
	cur, err := s.db.Collection("case_entity_watches").Find(ctx, bson.M{"case_id": id, "user_id": a.ID}, options.Find().SetSort(bson.D{{Key: "captured_at", Value: -1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	rows := []EntityWatch{}
	if err = cur.All(ctx, &rows); err != nil {
		return nil, err
	}
	out := []EntityWatch{}
	for _, v := range rows {
		if now := current[v.Baseline.ID]; now != nil && visible(v.Baseline.Classification, a) {
			v.Current = now
			history := []EntityCapture{}
			for _, capture := range v.History {
				if visible(capture.Snapshot.Classification, a) {
					history = append(history, capture)
				}
			}
			v.History = history
			out = append(out, v)
		}
	}
	return out, nil
}
func (h *Handler) Research(c *gin.Context) {
	v, e := h.svc.Research(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) SaveResearch(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 512<<10)
	var in Research
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.SaveResearch(c.Request.Context(), c.Param("id"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) EntityWatches(c *gin.Context) {
	v, e := h.svc.EntityWatches(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) CaptureEntity(c *gin.Context) {
	a := actor(c)
	ctx := c.Request.Context()
	id := c.Param("id")
	entityID := c.Param("entityId")
	caseRecord, accessErr := h.svc.access(ctx, id, a, false)
	if accessErr != nil {
		result(c, nil, accessErr)
		return
	}
	list, err := h.svc.cases.GetEntitiesAccessible(ctx, id, a.Clearance, a.Admin)
	if err != nil {
		result(c, nil, err)
		return
	}
	for _, v := range list {
		if v.ID == entityID {
			caseLevel, _ := classification.RequiredLevel(caseRecord.Classification)
			entityLevel, _ := classification.RequiredLevel(v.Classification)
			if caseLevel > entityLevel {
				v.Classification = caseRecord.Classification
			}
			row := EntityWatch{ID: watchID(id, a.ID, entityID), CaseID: id, UserID: a.ID, Baseline: *v, CapturedAt: time.Now().UTC()}
			_, err = h.svc.db.Collection("case_entity_watches").UpdateOne(ctx, bson.M{"_id": row.ID}, bson.M{"$set": bson.M{"case_id": id, "user_id": a.ID, "baseline": row.Baseline, "captured_at": row.CapturedAt}, "$push": bson.M{"history": bson.M{"$each": []EntityCapture{{Snapshot: *v, At: row.CapturedAt}}, "$slice": -20}}}, options.Update().SetUpsert(true))
			result(c, row, err)
			return
		}
	}
	result(c, nil, mongo.ErrNoDocuments)
}
func (h *Handler) DeleteEntityWatch(c *gin.Context) {
	a := actor(c)
	ctx := c.Request.Context()
	id := c.Param("id")
	if _, err := h.svc.access(ctx, id, a, false); err != nil {
		result(c, nil, err)
		return
	}
	_, err := h.svc.db.Collection("case_entity_watches").DeleteOne(ctx, bson.M{"_id": watchID(id, a.ID, c.Param("entityId")), "user_id": a.ID})
	result(c, gin.H{"deleted": err == nil}, err)
}

// Canonical text used by template tasks, checklists and the report draft.
type CaseTemplate struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Tasks     []string `json:"tasks"`
	Checklist []string `json:"checklist"`
	Outline   string   `json:"outline"`
}

var caseTemplates = []CaseTemplate{
	{"general", "Umumiy tekshiruv", []string{"Maqsad va doirani belgilash", "Manbalarni tekshirish", "Dalillarni tahlil qilish", "Hisobotni tayyorlash"}, []string{"Ish doirasi belgilandi", "Manbalar qayd etildi", "Zid dalillar tekshirildi", "Xulosalar dalillarga bog‘landi"}, "Maqsad\n\nAsosiy topilmalar\n\nDalillar\n\nZiddiyatlar va cheklovlar\n\nKeyingi qadamlar"},
	{"documents", "Hujjatlarni tekshirish", []string{"Hujjatlarni yig‘ish", "Kelib chiqishi va yaxlitligini tekshirish", "Hujjatlar orasidagi farqlarni tekshirish"}, []string{"Asl nusxalar saqlandi", "Fayl xeshlari tekshirildi", "Sanalar taqqoslandi", "Bo‘shliqlar qayd etildi"}, "Hujjatlar ro‘yxati\n\nKelib chiqishi\n\nTaqqoslash natijalari\n\nCheklovlar\n\nXulosa"},
	{"incident", "Hodisa tahlili", []string{"Hodisa doirasini aniqlash", "Vaqt ketma-ketligini tuzish", "Sabablar bo‘yicha gipotezalarni tekshirish", "Tavsiyalarni tayyorlash"}, []string{"Vaqtlar tekshirildi", "Manbalar solishtirildi", "Muqobil izohlar ko‘rib chiqildi", "Tavsiyalar asoslandi"}, "Hodisa tavsifi\n\nVaqt ketma-ketligi\n\nDalillar\n\nSabablar va muqobil izohlar\n\nTavsiyalar"},
}

func findTemplate(id string) *CaseTemplate {
	for i := range caseTemplates {
		if caseTemplates[i].ID == strings.TrimSpace(id) {
			return &caseTemplates[i]
		}
	}
	return nil
}

func (h *Handler) Templates(c *gin.Context) { result(c, caseTemplates, nil) }
func (h *Handler) ApplyTemplate(c *gin.Context) {
	var in struct {
		TemplateID string `json:"template_id"`
		AssigneeID string `json:"assignee_id"`
	}
	if !bind(c, &in) {
		return
	}
	template := findTemplate(in.TemplateID)
	if template == nil || !validText(in.AssigneeID, 100) {
		result(c, nil, ErrInvalid)
		return
	}
	a := actor(c)
	ctx := c.Request.Context()
	id := c.Param("id")
	if _, err := h.svc.access(ctx, id, a, true); err != nil {
		result(c, nil, err)
		return
	}
	r, err := h.svc.Research(ctx, id, a)
	if err != nil {
		result(c, nil, err)
		return
	}
	for i, title := range template.Checklist {
		key := fmt.Sprintf("%s-%d", template.ID, i)
		exists := false
		for _, v := range r.Checklist {
			if v.ID == key {
				exists = true
			}
		}
		if !exists {
			r.Checklist = append(r.Checklist, CheckItem{ID: key, Title: title})
		}
	}
	if r.ReportOutline == "" {
		r.ReportOutline = template.Outline
	}
	if err = validateResearch(*r); err != nil {
		result(c, nil, err)
		return
	}
	flow := workflow.NewService(h.svc.db, h.svc.cases, h.svc.log)
	for i, title := range template.Tasks {
		_, err = flow.CreateTemplateItem(ctx, id, a.ID, a.Clearance, a.Admin, workflow.CreateRequest{Title: title, Description: template.Title, AssigneeID: in.AssigneeID}, template.ID, i)
		if err != nil {
			result(c, nil, err)
			return
		}
	}
	v, err := h.svc.SaveResearch(ctx, id, a, *r)
	result(c, v, err)
}
