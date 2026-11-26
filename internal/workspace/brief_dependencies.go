package workspace

import (
	"context"
	"go.mongodb.org/mongo-driver/bson"
	"time"
)

func dependencyCycle(graph map[string][]string) bool {
	state := map[string]int{}
	var visit func(string) bool
	visit = func(id string) bool {
		if state[id] == 1 {
			return true
		}
		if state[id] == 2 {
			return false
		}
		state[id] = 1
		for _, next := range graph[id] {
			if visit(next) {
				return true
			}
		}
		state[id] = 2
		return false
	}
	for id := range graph {
		if visit(id) {
			return true
		}
	}
	return false
}
func applyDependencyState(matrix *BriefMatrix) {
	entries := map[string]*MatrixEntry{}
	for i := range matrix.Entries {
		entries[matrix.Entries[i].Requirement.ID] = &matrix.Entries[i]
	}
	state := map[string]int{}
	var complete func(string) bool
	complete = func(id string) bool {
		entry, ok := entries[id]
		if !ok || entry.Restricted || entry.Record == nil {
			return false
		}
		if state[id] == 1 {
			return false
		}
		if state[id] == 2 {
			return entry.VerificationValid
		}
		state[id] = 1
		valid := entry.VerificationValid
		entry.BlockedBy = []string{}
		for _, dep := range entry.Record.DependsOn {
			if !complete(dep) {
				valid = false
				entry.BlockedBy = append(entry.BlockedBy, dep)
			}
			if other, ok := entries[dep]; ok && other.Restricted {
				entry.Restricted = true
			}
		}
		entry.VerificationValid = valid
		state[id] = 2
		return valid
	}
	for id := range entries {
		complete(id)
	}
	for _, entry := range entries {
		if entry.Restricted {
			entry.Record = nil
			entry.Evidence = []MatrixReference{}
			entry.Tasks = []MatrixReference{}
			entry.BlockedBy = nil
			entry.MissingReferences = 0
			entry.Overdue = false
		} else if entry.Record != nil && entry.Record.DueAt != nil {
			entry.Overdue = entry.Record.DueAt.Before(time.Now()) && !entry.VerificationValid
		}
	}
}
func (s *Service) validateDependencies(ctx context.Context, record *BriefMatrixRecord, a Actor) error {
	plan, e := s.brief(ctx, record.CaseID, record.PlanID, a, false)
	if e != nil {
		return e
	}
	matrix, e := s.BriefMatrix(ctx, record.CaseID, record.PlanID, a)
	if e != nil {
		return e
	}
	byID := map[string]MatrixEntry{}
	for _, r := range matrix.Entries {
		byID[r.Requirement.ID] = r
	}
	for _, id := range record.DependsOn {
		if id == record.RequirementID || !knownRequirement(plan, id) {
			return ErrInvalid
		}
		dep := byID[id]
		if dep.Restricted {
			return ErrForbidden
		}
		if dep.Record != nil {
			record.Classification = higherClassification(record.Classification, dep.Record.Classification)
		}
		if record.Status == "verified" && !dep.VerificationValid {
			return ErrInvalid
		}
	}
	cur, e := s.db.Collection("case_brief_matrix").Find(ctx, bson.M{"case_id": record.CaseID, "plan_id": record.PlanID, "plan_revision": record.PlanRevision})
	if e != nil {
		return e
	}
	defer cur.Close(ctx)
	rows := []BriefMatrixRecord{}
	if e = cur.All(ctx, &rows); e != nil {
		return e
	}
	graph := map[string][]string{}
	for _, r := range rows {
		graph[r.RequirementID] = r.DependsOn
	}
	graph[record.RequirementID] = record.DependsOn
	if dependencyCycle(graph) {
		return ErrInvalid
	}
	return nil
}
