package workspace

import (
	"context"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/cases"
	"intelligence-platform/internal/classification"
	"intelligence-platform/internal/entities"
	"sort"
)

type CrossCaseMatch struct {
	CaseID    string       `json:"case_id"`
	CaseTitle string       `json:"case_title"`
	FromID    string       `json:"from_id"`
	FromName  string       `json:"from_name"`
	ToID      string       `json:"to_id"`
	ToName    string       `json:"to_name"`
	Reasons   []LinkReason `json:"reasons"`
}
type CrossCaseResult struct {
	Items        []CrossCaseMatch `json:"items"`
	CheckedCases int              `json:"checked_cases"`
	Truncated    bool             `json:"truncated"`
}

// A match is a shared identifier, never a conclusion about either subject.
func crossCaseReasons(a, b *entities.Entity) []LinkReason {
	out := []LinkReason{}
	if a.ID == b.ID {
		return append(out, LinkReason{Field: "entity_id", Value: a.ID})
	}
	for _, field := range []string{"phone", "email", "address"} {
		value := matchingValue(field, a.Properties[field])
		if value != "" && value == matchingValue(field, b.Properties[field]) {
			out = append(out, LinkReason{Field: field, Value: value})
		}
	}
	return out
}

func (s *Service) CrossCase(ctx context.Context, id string, a Actor) (*CrossCaseResult, error) {
	base, baseTruncated, err := s.caseIdentityNodes(ctx, id, a)
	if err != nil {
		return nil, err
	}
	filter, err := s.cases.AccessibleFilter(ctx, a.ID, a.Clearance, a.Admin)
	if err != nil {
		return nil, err
	}
	filter["_id"] = bson.M{"$ne": id}
	cur, err := s.db.Collection("cases").Find(ctx, filter, options.Find().SetProjection(bson.M{"_id": 1, "title": 1}).SetSort(bson.D{{Key: "updated_at", Value: -1}, {Key: "_id", Value: 1}}).SetLimit(51))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	var peers []cases.Case
	if err = cur.All(ctx, &peers); err != nil {
		return nil, err
	}
	out := &CrossCaseResult{Items: []CrossCaseMatch{}, Truncated: baseTruncated || len(peers) > 50}
	baseIndex := newIdentityIndex(base)
	if len(peers) > 50 {
		peers = peers[:50]
	}
	for _, peer := range peers {
		// Recheck live membership/RBAC on each read; never return hidden case names.
		nodes, truncated, err := s.caseIdentityNodes(ctx, peer.ID, a)
		if err != nil {
			return nil, err
		}
		out.CheckedCases++
		if truncated {
			out.Truncated = true
		}
		for _, match := range baseIndex.matches(newIdentityIndex(nodes), 101-len(out.Items)) {
			if len(out.Items) >= 100 {
				out.Truncated = true
				return out, nil
			}
			out.Items = append(out.Items, CrossCaseMatch{peer.ID, peer.Title, match.From.ID, entityName(match.From), match.To.ID, entityName(match.To), match.Reasons})
		}
	}
	sort.Slice(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		return a.CaseID+":"+a.FromID+":"+a.ToID < b.CaseID+":"+b.FromID+":"+b.ToID
	})
	return out, nil
}

// Cross-case analysis needs identity fields only: avoid loading arbitrary entity
// properties, graph edges and exact graph totals. Authorization stays live.
func (s *Service) caseIdentityNodes(ctx context.Context, id string, a Actor) ([]*entities.Entity, bool, error) {
	if _, err := s.access(ctx, id, a, false); err != nil {
		return nil, false, err
	}
	match := bson.M{}
	if !a.Admin {
		match["entity.classification"] = bson.M{"$in": classification.AllowedLabels(a.Clearance)}
	}
	pipe := []bson.M{{"$match": bson.M{"case_id": id}}, {"$group": bson.M{"_id": "$entity_id"}}, {"$lookup": bson.M{"from": "entities", "localField": "_id", "foreignField": "_id", "as": "entity"}}, {"$unwind": "$entity"}, {"$match": match}, {"$sort": bson.M{"_id": 1}}, {"$limit": 501}, {"$replaceRoot": bson.M{"newRoot": "$entity"}}, {"$project": bson.M{"_id": 1, "properties.name": 1, "properties.label": 1, "properties.phone": 1, "properties.email": 1, "properties.address": 1}}}
	cur, err := s.db.Collection("case_entities").Aggregate(ctx, pipe)
	if err != nil {
		return nil, false, err
	}
	defer cur.Close(ctx)
	nodes := []*entities.Entity{}
	if err = cur.All(ctx, &nodes); err != nil {
		return nil, false, err
	}
	truncated := len(nodes) > 500
	if truncated {
		nodes = nodes[:500]
	}
	return nodes, truncated, nil
}
func (h *Handler) CrossCase(c *gin.Context) {
	v, e := h.svc.CrossCase(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
