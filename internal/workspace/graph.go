package workspace

import (
	"context"
	"fmt"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/accesscontrol"
	"intelligence-platform/internal/classification"
	"intelligence-platform/internal/entities"
	"sort"
	"strings"
	"time"
	"unicode"
)

type CaseGraph struct {
	Nodes      []*entities.Entity       `json:"nodes"`
	Edges      []*entities.Relationship `json:"edges"`
	TotalNodes int                      `json:"total_nodes"`
	Truncated  bool                     `json:"truncated"`
}

func (s *Service) CaseGraph(ctx context.Context, id string, a Actor) (*CaseGraph, error) {
	if _, e := s.access(ctx, id, a, false); e != nil {
		return nil, e
	}
	match := bson.M{}
	if !a.Admin {
		match["entity.classification"] = bson.M{"$in": classification.AllowedLabels(a.Clearance)}
	}
	pipe := []bson.M{{"$match": bson.M{"case_id": id}}, {"$group": bson.M{"_id": "$entity_id"}}, {"$lookup": bson.M{"from": "entities", "localField": "_id", "foreignField": "_id", "as": "entity"}}, {"$unwind": "$entity"}, {"$match": match}, {"$facet": bson.M{"nodes": bson.A{bson.M{"$sort": bson.M{"_id": 1}}, bson.M{"$limit": 501}, bson.M{"$replaceRoot": bson.M{"newRoot": "$entity"}}}, "count": bson.A{bson.M{"$count": "total"}}}}}
	cur, e := s.db.Collection("case_entities").Aggregate(ctx, pipe)
	if e != nil {
		return nil, e
	}
	defer cur.Close(ctx)
	var rows []struct {
		Nodes []*entities.Entity `bson:"nodes"`
		Count []struct {
			Total int `bson:"total"`
		} `bson:"count"`
	}
	if e = cur.All(ctx, &rows); e != nil {
		return nil, e
	}
	out := &CaseGraph{Nodes: []*entities.Entity{}, Edges: []*entities.Relationship{}}
	if len(rows) > 0 {
		out.Nodes = rows[0].Nodes
		if len(rows[0].Count) > 0 {
			out.TotalNodes = rows[0].Count[0].Total
		}
	}
	if len(out.Nodes) > 500 {
		out.Nodes = out.Nodes[:500]
		out.Truncated = true
	}
	ids := []string{}
	for _, n := range out.Nodes {
		ids = append(ids, n.ID)
	}
	edges, e := s.db.Collection("relationships").Find(ctx, bson.M{"entity_id_from": bson.M{"$in": ids}, "entity_id_to": bson.M{"$in": ids}}, options.Find().SetSort(bson.D{{Key: "_id", Value: 1}}).SetLimit(3001))
	if e != nil {
		return nil, e
	}
	e = edges.All(ctx, &out.Edges)
	edges.Close(ctx)
	if e != nil {
		return nil, e
	}
	if len(out.Edges) > 3000 {
		out.Edges = out.Edges[:3000]
		out.Truncated = true
	}
	return out, nil
}

type LinkReason struct {
	Field string `json:"field"`
	Value string `json:"value"`
}
type LinkSuggestion struct {
	ID       string       `json:"id"`
	FromID   string       `json:"from_id"`
	ToID     string       `json:"to_id"`
	FromName string       `json:"from_name"`
	ToName   string       `json:"to_name"`
	Reasons  []LinkReason `json:"reasons"`
}
type LinkSuggestions struct {
	Items     []LinkSuggestion `json:"items"`
	Truncated bool             `json:"truncated"`
}

func entityName(e *entities.Entity) string {
	for _, key := range []string{"label", "name"} {
		if v, ok := e.Properties[key].(string); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return e.ID
}
func matchingValue(field string, v any) string {
	value, ok := v.(string)
	if !ok {
		return ""
	}
	value = strings.ToLower(strings.Join(strings.Fields(value), " "))
	switch field {
	case "phone":
		value = strings.Map(func(r rune) rune {
			if unicode.IsDigit(r) {
				return r
			}
			return -1
		}, value)
		if len(value) < 7 {
			return ""
		}
	case "email":
		if !strings.Contains(value, "@") {
			return ""
		}
	case "passport", "tin", "inn", "pinfl", "account", "iban", "plate":
		value = strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				return r
			}
			return -1
		}, value)
	}
	if len(value) < 4 || len(value) > 500 {
		return ""
	}
	return value
}
func suggestLinks(g *CaseGraph) *LinkSuggestions {
	type candidate struct {
		e      *entities.Entity
		reason LinkReason
	}
	buckets := map[string][]candidate{}
	existing := map[string]bool{}
	pair := func(a, b string) string {
		if a > b {
			a, b = b, a
		}
		return a + ":" + b
	}
	for _, r := range g.Edges {
		existing[pair(r.EntityIDFrom, r.EntityIDTo)] = true
	}
	for _, n := range g.Nodes {
		for _, field := range []string{"phone", "email", "address", "passport", "tin", "inn", "pinfl", "account", "iban", "plate", "domain", "ip"} {
			value := matchingValue(field, n.Properties[field])
			if value != "" {
				buckets[field+":"+value] = append(buckets[field+":"+value], candidate{n, LinkReason{field, value}})
			}
		}
	}
	keys := []string{}
	for key := range buckets {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := &LinkSuggestions{Items: []LinkSuggestion{}, Truncated: g.Truncated}
	indices := map[string]int{}
	for _, key := range keys {
		b := buckets[key]
		for i := 0; i < len(b); i++ {
			for j := i + 1; j < len(b); j++ {
				a, c := b[i], b[j]
				if a.e.ID == c.e.ID || existing[pair(a.e.ID, c.e.ID)] {
					continue
				}
				p := pair(a.e.ID, c.e.ID)
				if index, ok := indices[p]; ok {
					out.Items[index].Reasons = append(out.Items[index].Reasons, a.reason)
					continue
				}
				if len(out.Items) >= 100 {
					out.Truncated = true
					return out
				}
				if a.e.ID > c.e.ID {
					a, c = c, a
				}
				indices[p] = len(out.Items)
				out.Items = append(out.Items, LinkSuggestion{ID: digest(p), FromID: a.e.ID, ToID: c.e.ID, FromName: entityName(a.e), ToName: entityName(c.e), Reasons: []LinkReason{a.reason}})
			}
		}
	}
	return out
}
func (s *Service) LinkSuggestions(ctx context.Context, id string, a Actor) (*LinkSuggestions, error) {
	g, e := s.CaseGraph(ctx, id, a)
	if e != nil {
		return nil, e
	}
	return suggestLinks(g), nil
}

type AcceptLinkInput struct {
	FromID string `json:"from_id" binding:"required"`
	ToID   string `json:"to_id" binding:"required"`
	Type   string `json:"type" binding:"required,max=100"`
	Reason string `json:"reason" binding:"required,max=2000"`
}

func (s *Service) AcceptLink(ctx context.Context, id string, a Actor, in AcceptLinkInput) (*entities.Relationship, error) {
	if _, e := s.access(ctx, id, a, true); e != nil {
		return nil, e
	}
	if !validText(in.Type, 100) || !validText(in.Reason, 2000) {
		return nil, ErrInvalid
	}
	suggestions, e := s.LinkSuggestions(ctx, id, a)
	if e != nil {
		return nil, e
	}
	var found *LinkSuggestion
	for _, v := range suggestions.Items {
		if v.FromID == in.FromID && v.ToID == in.ToID {
			copy := v
			found = &copy
			break
		}
	}
	if found == nil {
		return nil, ErrConflict
	}
	source := fmt.Sprintf("Analyst-confirmed matching properties: %d", len(found.Reasons))
	r := &entities.Relationship{ID: digest([]string{"confirmed-link", id, found.ID}), EntityIDFrom: in.FromID, EntityIDTo: in.ToID, Type: strings.TrimSpace(in.Type), EvidenceSource: source, CreatedAt: time.Now().UTC(), Properties: map[string]interface{}{"suggestion_id": found.ID, "confirmed_by": a.ID, "confirmation_reason": strings.TrimSpace(in.Reason), "matching_fields": found.Reasons}}
	_, e = s.db.Collection("relationships").InsertOne(ctx, r)
	if mongo.IsDuplicateKeyError(e) {
		return nil, ErrConflict
	}
	return r, e
}
func (h *Handler) CaseGraph(c *gin.Context) {
	v, e := h.svc.CaseGraph(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) LinkSuggestions(c *gin.Context) {
	v, e := h.svc.LinkSuggestions(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) AcceptLink(c *gin.Context) {
	var in AcceptLinkInput
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.AcceptLink(c.Request.Context(), c.Param("id"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) graphPermission(action string) gin.HandlerFunc {
	return accesscontrol.RequirePermission(accesscontrol.NewRBACService(h.svc.db, h.svc.log), "entities", action)
}
