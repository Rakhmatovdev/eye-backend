package workspace

import (
	"context"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/classification"
	"intelligence-platform/internal/entities"
)

type Neighborhood struct {
	Nodes      []*entities.Entity       `json:"nodes"`
	Edges      []*entities.Relationship `json:"edges"`
	NextCursor string                   `json:"next_cursor"`
	HasMore    bool                     `json:"has_more"`
	Truncated  bool                     `json:"truncated"`
}

func (s *Service) Neighborhood(ctx context.Context, id, node, after string, a Actor) (*Neighborhood, error) {
	if !validText(node, 100) || len(after) > 100 {
		return nil, ErrInvalid
	}
	if _, err := s.access(ctx, id, a, false); err != nil {
		return nil, err
	}
	match := bson.M{"case_id": id, "entity_id": node}
	if err := s.db.Collection("case_entities").FindOne(ctx, match).Err(); err != nil {
		return nil, err
	}
	entityFilter := bson.M{"_id": node}
	if !a.Admin {
		entityFilter["classification"] = bson.M{"$in": classification.AllowedLabels(a.Clearance)}
	}
	var root entities.Entity
	if err := s.db.Collection("entities").FindOne(ctx, entityFilter).Decode(&root); err != nil {
		return nil, err
	}
	clearance := bson.M{}
	if !a.Admin {
		clearance["entity.classification"] = bson.M{"$in": classification.AllowedLabels(a.Clearance)}
	}
	pipe := []bson.M{{"$match": bson.M{"$or": bson.A{bson.M{"entity_id_from": node}, bson.M{"entity_id_to": node}}}}, {"$project": bson.M{"other": bson.M{"$cond": bson.A{bson.M{"$eq": bson.A{"$entity_id_from", node}}, "$entity_id_to", "$entity_id_from"}}}}, {"$group": bson.M{"_id": "$other"}}, {"$match": bson.M{"_id": bson.M{"$gt": after, "$ne": node}}}, {"$sort": bson.M{"_id": 1}}, {"$lookup": bson.M{"from": "case_entities", "let": bson.M{"neighbor": "$_id"}, "pipeline": bson.A{bson.M{"$match": bson.M{"case_id": id, "$expr": bson.M{"$eq": bson.A{"$entity_id", "$$neighbor"}}}}, bson.M{"$limit": 1}}, "as": "membership"}}, {"$match": bson.M{"membership.0": bson.M{"$exists": true}}}, {"$lookup": bson.M{"from": "entities", "localField": "_id", "foreignField": "_id", "as": "entity"}}, {"$unwind": "$entity"}, {"$match": clearance}, {"$limit": 101}, {"$replaceRoot": bson.M{"newRoot": "$entity"}}}
	cur, err := s.db.Collection("relationships").Aggregate(ctx, pipe)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	nodes := []*entities.Entity{}
	if err = cur.All(ctx, &nodes); err != nil {
		return nil, err
	}
	out := &Neighborhood{Nodes: []*entities.Entity{&root}, Edges: []*entities.Relationship{}, HasMore: len(nodes) > 100}
	if out.HasMore {
		nodes = nodes[:100]
	}
	if len(nodes) > 0 {
		out.NextCursor = nodes[len(nodes)-1].ID
	}
	out.Nodes = append(out.Nodes, nodes...)
	ids := []string{}
	for _, n := range out.Nodes {
		ids = append(ids, n.ID)
	}
	edges, err := s.db.Collection("relationships").Find(ctx, bson.M{"entity_id_from": bson.M{"$in": ids}, "entity_id_to": bson.M{"$in": ids}}, options.Find().SetSort(bson.D{{Key: "_id", Value: 1}}).SetLimit(1001))
	if err != nil {
		return nil, err
	}
	defer edges.Close(ctx)
	if err = edges.All(ctx, &out.Edges); err != nil {
		return nil, err
	}
	if len(out.Edges) > 1000 {
		out.Edges = out.Edges[:1000]
		out.Truncated = true
	}
	return out, nil
}
func (h *Handler) Neighborhood(c *gin.Context) {
	v, e := h.svc.Neighborhood(c.Request.Context(), c.Param("id"), c.Query("node"), c.Query("after"), actor(c))
	result(c, v, e)
}
