package workspace

import (
	"context"
	"errors"
	"fmt"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/classification"
	"intelligence-platform/pkg/csvsafe"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type BriefMatrixRecord struct {
	DependsOn      []string              `json:"depends_on" bson:"depends_on"`
	Criteria       []AcceptanceCriterion `json:"criteria" bson:"criteria"`
	ID             string                `json:"-" bson:"_id"`
	CaseID         string                `json:"-" bson:"case_id"`
	PlanID         string                `json:"-" bson:"plan_id"`
	PlanRevision   int                   `json:"plan_revision" bson:"plan_revision"`
	RequirementID  string                `json:"requirement_id" bson:"requirement_id"`
	Classification string                `json:"-" bson:"classification"`
	Version        int                   `json:"version" bson:"version"`
	Status         string                `json:"status" bson:"status"`
	AssigneeID     string                `json:"assignee_id" bson:"assignee_id"`
	DueAt          *time.Time            `json:"due_at,omitempty" bson:"due_at,omitempty"`
	Notes          string                `json:"notes" bson:"notes"`
	EvidenceIDs    []string              `json:"evidence_ids" bson:"evidence_ids"`
	TaskIDs        []string              `json:"task_ids" bson:"task_ids"`
	UpdatedBy      string                `json:"updated_by" bson:"updated_by"`
	UpdatedAt      time.Time             `json:"updated_at" bson:"updated_at"`
	ReviewedBy     string                `json:"reviewed_by,omitempty" bson:"reviewed_by,omitempty"`
	ReviewedAt     *time.Time            `json:"reviewed_at,omitempty" bson:"reviewed_at,omitempty"`
}
type MatrixInput struct {
	DependsOn    []string              `json:"depends_on"`
	Criteria     []AcceptanceCriterion `json:"criteria"`
	PlanRevision int                   `json:"plan_revision"`
	Version      int                   `json:"version"`
	Status       string                `json:"status"`
	AssigneeID   string                `json:"assignee_id"`
	DueAt        *time.Time            `json:"due_at"`
	Notes        string                `json:"notes"`
	EvidenceIDs  []string              `json:"evidence_ids"`
	TaskIDs      []string              `json:"task_ids"`
}
type AcceptanceCriterion struct {
	ID         string     `json:"id" bson:"id"`
	Text       string     `json:"text" bson:"text"`
	Passed     bool       `json:"passed" bson:"passed"`
	Basis      string     `json:"basis" bson:"basis"`
	ReviewedBy string     `json:"reviewed_by,omitempty" bson:"reviewed_by,omitempty"`
	ReviewedAt *time.Time `json:"reviewed_at,omitempty" bson:"reviewed_at,omitempty"`
}

func criteriaComplete(criteria []AcceptanceCriterion) bool {
	if len(criteria) == 0 {
		return false
	}
	for _, c := range criteria {
		if !c.Passed || strings.TrimSpace(c.Basis) == "" || c.ReviewedBy == "" || c.ReviewedAt == nil {
			return false
		}
	}
	return true
}
func prepareCriteria(in, old []AcceptanceCriterion, canReview bool, actorID string, now time.Time) ([]AcceptanceCriterion, error) {
	if len(in) > 20 {
		return nil, ErrInvalid
	}
	out := []AcceptanceCriterion{}
	seen := map[string]bool{}
	previous := map[string]AcceptanceCriterion{}
	for _, c := range old {
		previous[c.ID] = c
	}
	for _, c := range in {
		c.ID = strings.TrimSpace(c.ID)
		c.Text = strings.TrimSpace(c.Text)
		c.Basis = strings.TrimSpace(c.Basis)
		if !validText(c.ID, 100) || !validText(c.Text, 300) || len([]rune(c.Basis)) > 500 || seen[c.ID] {
			return nil, ErrInvalid
		}
		seen[c.ID] = true
		c.ReviewedBy = ""
		c.ReviewedAt = nil
		if c.Passed {
			if c.Basis == "" {
				return nil, ErrInvalid
			}
			p, ok := previous[c.ID]
			unchanged := ok && p.Passed && p.Text == c.Text && p.Basis == c.Basis && p.ReviewedBy != "" && p.ReviewedAt != nil
			if unchanged {
				c.ReviewedBy = p.ReviewedBy
				c.ReviewedAt = p.ReviewedAt
			} else {
				if !canReview {
					return nil, ErrForbidden
				}
				c.ReviewedBy = actorID
				c.ReviewedAt = &now
			}
		}
		out = append(out, c)
	}
	return out, nil
}

type MatrixReference struct {
	ID             string `json:"id" bson:"_id"`
	Title          string `json:"title" bson:"title"`
	Status         string `json:"status,omitempty" bson:"status,omitempty"`
	Classification string `json:"-" bson:"classification"`
}
type MatrixEntry struct {
	BlockedBy         []string           `json:"blocked_by"`
	Requirement       BriefRequirement   `json:"requirement"`
	Record            *BriefMatrixRecord `json:"record"`
	Restricted        bool               `json:"restricted"`
	Evidence          []MatrixReference  `json:"evidence"`
	Tasks             []MatrixReference  `json:"tasks"`
	MissingReferences int                `json:"missing_references"`
	VerificationValid bool               `json:"verification_valid"`
	Overdue           bool               `json:"overdue"`
}
type BriefMatrix struct {
	Revision        int               `json:"revision"`
	Entries         []MatrixEntry     `json:"entries"`
	Participants    []Participant     `json:"participants"`
	EvidenceOptions []MatrixReference `json:"evidence_options"`
	TaskOptions     []MatrixReference `json:"task_options"`
	OptionsLimited  bool              `json:"options_limited"`
	CanWrite        bool              `json:"can_write"`
	CanReview       bool              `json:"can_review"`
}

func matrixID(planID string, revision int, reqID string) string {
	return notificationID("matrix", planID, stringVersion(revision), reqID)
}
func stringVersion(version int) string { return strconv.Itoa(version) }
func knownRequirement(plan *AnalyticsBrief, reqID string) bool {
	for _, r := range plan.Requirements {
		if r.ID == reqID {
			return true
		}
	}
	return false
}
func raiseMatrixClass(label, other string) string {
	old, _ := classification.RequiredLevel(label)
	next, ok := classification.RequiredLevel(other)
	if ok && next > old {
		return other
	}
	return label
}
func (s *Service) matrixReferences(ctx context.Context, collection string, filter bson.M, limit int64) ([]MatrixReference, error) {
	query := options.Find().SetProjection(bson.M{"title": 1, "status": 1, "classification": 1}).SetSort(bson.D{{Key: "created_at", Value: -1}, {Key: "_id", Value: 1}})
	if limit > 0 {
		query.SetLimit(limit)
	}
	cur, err := s.db.Collection(collection).Find(ctx, filter, query)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	rows := []MatrixReference{}
	err = cur.All(ctx, &rows)
	return rows, err
}
func (s *Service) BriefMatrix(ctx context.Context, id, planID string, a Actor) (*BriefMatrix, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	plan, err := s.brief(ctx, id, planID, a, false)
	if err != nil {
		return nil, err
	}
	contextData, err := s.Context(ctx, id, a)
	if err != nil {
		return nil, err
	}
	cur, err := s.db.Collection("case_brief_matrix").Find(ctx, bson.M{"case_id": id, "plan_id": planID, "plan_revision": plan.Revision})
	if err != nil {
		return nil, err
	}
	var records []BriefMatrixRecord
	err = cur.All(ctx, &records)
	cur.Close(ctx)
	if err != nil {
		return nil, err
	}
	byRequirement := map[string]BriefMatrixRecord{}
	eids, tids := []string{}, []string{}
	for _, record := range records {
		byRequirement[record.RequirementID] = record
		if visible(record.Classification, a) {
			eids = append(eids, record.EvidenceIDs...)
			tids = append(tids, record.TaskIDs...)
		}
	}
	ef := scoped(id, a)
	ef["_id"] = bson.M{"$in": unique(eids)}
	evidence, err := s.matrixReferences(ctx, "case_evidence", ef, 0)
	if err != nil {
		return nil, err
	}
	tasks, err := s.matrixReferences(ctx, "case_work_items", bson.M{"case_id": id, "_id": bson.M{"$in": unique(tids)}}, 0)
	if err != nil {
		return nil, err
	}
	em, tm := map[string]MatrixReference{}, map[string]MatrixReference{}
	for _, r := range evidence {
		em[r.ID] = r
	}
	for _, r := range tasks {
		tm[r.ID] = r
	}
	out := &BriefMatrix{Revision: plan.Revision, Entries: []MatrixEntry{}, Participants: contextData.Participants, CanWrite: contextData.CanWrite, CanReview: contextData.CanReview}
	for _, req := range plan.Requirements {
		entry := MatrixEntry{Requirement: req, Evidence: []MatrixReference{}, Tasks: []MatrixReference{}}
		if record, ok := byRequirement[req.ID]; ok {
			if !visible(record.Classification, a) {
				entry.Restricted = true
			} else {
				original := len(record.EvidenceIDs) + len(record.TaskIDs)
				record.EvidenceIDs = []string{}
				record.TaskIDs = []string{}
				for _, eid := range byRequirement[req.ID].EvidenceIDs {
					if r, ok := em[eid]; ok {
						entry.Evidence = append(entry.Evidence, r)
						record.EvidenceIDs = append(record.EvidenceIDs, eid)
					}
				}
				for _, tid := range byRequirement[req.ID].TaskIDs {
					if r, ok := tm[tid]; ok {
						entry.Tasks = append(entry.Tasks, r)
						record.TaskIDs = append(record.TaskIDs, tid)
					}
				}
				entry.Record = &record
				entry.MissingReferences = original - len(entry.Evidence) - len(entry.Tasks)
				entry.VerificationValid = record.Status == "verified" && len(entry.Evidence) > 0 && entry.MissingReferences == 0 && criteriaComplete(record.Criteria)
				entry.Overdue = record.DueAt != nil && record.DueAt.Before(time.Now()) && !entry.VerificationValid
			}
		}
		out.Entries = append(out.Entries, entry)
	}
	applyDependencyState(out)
	out.EvidenceOptions, err = s.matrixReferences(ctx, "case_evidence", scoped(id, a), 201)
	if err != nil {
		return nil, err
	}
	out.TaskOptions, err = s.matrixReferences(ctx, "case_work_items", bson.M{"case_id": id}, 201)
	if err != nil {
		return nil, err
	}
	out.OptionsLimited = len(out.EvidenceOptions) > 200 || len(out.TaskOptions) > 200
	if len(out.EvidenceOptions) > 200 {
		out.EvidenceOptions = out.EvidenceOptions[:200]
	}
	if len(out.TaskOptions) > 200 {
		out.TaskOptions = out.TaskOptions[:200]
	}
	return out, nil
}
func (s *Service) SaveMatrixRecord(ctx context.Context, id, planID, reqID string, a Actor, in MatrixInput) (*BriefMatrixRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	plan, err := s.brief(ctx, id, planID, a, true)
	if err != nil {
		return nil, err
	}
	if in.PlanRevision != plan.Revision {
		return nil, ErrConflict
	}
	if !knownRequirement(plan, reqID) || in.Version < 0 || len([]rune(in.Notes)) > 2000 || len(in.EvidenceIDs) > 20 || len(in.TaskIDs) > 20 {
		return nil, ErrInvalid
	}
	statuses := map[string]bool{"not_started": true, "in_progress": true, "blocked": true, "ready_for_review": true, "verified": true}
	if !statuses[in.Status] {
		return nil, ErrInvalid
	}
	current := BriefMatrixRecord{}
	key := matrixID(plan.ID, plan.Revision, reqID)
	err = s.db.Collection("case_brief_matrix").FindOne(ctx, bson.M{"_id": key}).Decode(&current)
	exists := err == nil
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		return nil, err
	}
	if exists && !visible(current.Classification, a) {
		return nil, mongo.ErrNoDocuments
	}
	if current.Version != in.Version {
		return nil, ErrConflict
	}
	contextData, err := s.Context(ctx, id, a)
	if err != nil {
		return nil, err
	}
	criteria, err := prepareCriteria(in.Criteria, current.Criteria, contextData.CanReview, a.ID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if in.Status == "verified" && !criteriaComplete(criteria) {
		return nil, ErrInvalid
	}
	if in.AssigneeID != "" {
		assigned := false
		for _, p := range contextData.Participants {
			if p.ID == in.AssigneeID {
				assigned = true
			}
		}
		if !assigned {
			return nil, ErrInvalid
		}
	}
	if in.Status == "verified" && (!contextData.CanReview || len(in.EvidenceIDs) == 0 || strings.TrimSpace(in.Notes) == "") {
		return nil, ErrForbidden
	}
	eids, tids := unique(in.EvidenceIDs), unique(in.TaskIDs)
	ef := scoped(id, a)
	ef["_id"] = bson.M{"$in": eids}
	evidence, err := s.matrixReferences(ctx, "case_evidence", ef, 0)
	if err != nil {
		return nil, err
	}
	if len(evidence) != len(eids) {
		return nil, ErrInvalid
	}
	tasks, err := s.matrixReferences(ctx, "case_work_items", bson.M{"case_id": id, "_id": bson.M{"$in": tids}}, 0)
	if err != nil {
		return nil, err
	}
	if len(tasks) != len(tids) {
		return nil, ErrInvalid
	}
	label := plan.Classification
	if exists {
		if _, ok := classification.RequiredLevel(current.Classification); !ok {
			return nil, ErrInvalid
		}
		label = raiseMatrixClass(label, current.Classification)
	}
	for _, ref := range evidence {
		if _, ok := classification.RequiredLevel(ref.Classification); !ok {
			return nil, ErrInvalid
		}
		label = raiseMatrixClass(label, ref.Classification)
	}
	now := time.Now().UTC()
	record := &BriefMatrixRecord{ID: key, CaseID: id, PlanID: plan.ID, PlanRevision: plan.Revision, RequirementID: reqID, Classification: label, Version: in.Version + 1, Status: in.Status, AssigneeID: in.AssigneeID, DueAt: in.DueAt, Notes: strings.TrimSpace(in.Notes), EvidenceIDs: eids, TaskIDs: tids, UpdatedBy: a.ID, UpdatedAt: now}
	record.Criteria = criteria
	if record.Status == "verified" {
		record.ReviewedBy = a.ID
		record.ReviewedAt = &now
	}
	record.DependsOn = unique(in.DependsOn)
	if len(in.DependsOn) > 20 {
		return nil, ErrInvalid
	}
	err = s.saveMatrixHistory(ctx, record, &current, exists, a)
	return record, err
}
func (h *Handler) BriefMatrix(c *gin.Context) {
	v, e := h.svc.BriefMatrix(c.Request.Context(), c.Param("id"), c.Param("briefId"), actor(c))
	result(c, v, e)
}
func (h *Handler) SaveMatrixRecord(c *gin.Context) {
	var in MatrixInput
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.SaveMatrixRecord(c.Request.Context(), c.Param("id"), c.Param("briefId"), c.Param("requirementId"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) ExportBriefMatrixCSV(c *gin.Context) {
	m, err := h.svc.BriefMatrix(c.Request.Context(), c.Param("id"), c.Param("briefId"), actor(c))
	if err != nil {
		result(c, nil, err)
		return
	}
	names := map[string]string{}
	for _, p := range m.Participants {
		names[p.ID] = p.Name
	}
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=brief-matrix-r%d.csv", m.Revision))
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Type", "text/csv; charset=utf-8")
	w := csvsafe.NewWriter(c.Writer)
	defer w.Flush()
	_ = w.Write([]string{"Requirement ID", "Line", "Requirement", "Status", "Verification Valid", "Overdue", "Assignee", "Due At", "Dependencies", "Blocked By", "Criteria Passed", "Evidence Count", "Task Count", "Notes"})
	for _, e := range m.Entries {
		if e.Restricted {
			_ = w.Write([]string{e.Requirement.ID, strconv.Itoa(e.Requirement.Line), e.Requirement.Text, "restricted", "false", "false", "", "", "", "", "0/0", "0", "0", ""})
			continue
		}
		status := "not_started"
		assignee, due, deps, notes := "", "", "", ""
		passed, total := 0, 0
		if e.Record != nil {
			status = e.Record.Status
			if name := names[e.Record.AssigneeID]; name != "" {
				assignee = name
			} else {
				assignee = e.Record.AssigneeID
			}
			if e.Record.DueAt != nil {
				due = e.Record.DueAt.UTC().Format(time.RFC3339)
			}
			deps = strings.Join(e.Record.DependsOn, ";")
			notes = e.Record.Notes
			total = len(e.Record.Criteria)
			for _, cr := range e.Record.Criteria {
				if cr.Passed {
					passed++
				}
			}
		}
		_ = w.Write([]string{
			e.Requirement.ID,
			strconv.Itoa(e.Requirement.Line),
			e.Requirement.Text,
			status,
			strconv.FormatBool(e.VerificationValid),
			strconv.FormatBool(e.Overdue),
			assignee,
			due,
			deps,
			strings.Join(e.BlockedBy, ";"),
			fmt.Sprintf("%d/%d", passed, total),
			strconv.Itoa(len(e.Evidence)),
			strconv.Itoa(len(e.Tasks)),
			notes,
		})
	}
	c.Status(http.StatusOK)
}

