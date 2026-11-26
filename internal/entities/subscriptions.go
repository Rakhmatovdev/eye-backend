package entities

import (
	"context"
	"time"

	"intelligence-platform/internal/classification"

	"go.mongodb.org/mongo-driver/bson"
)

func subscriptionFilter(entType, label string, clearance int, admin bool) bson.M {
	f := bson.M{}
	if entType != "" && entType != "all" {
		f["type"] = entType
	}
	if label != "" && label != "all" {
		f["classification"] = label
	}
	if !admin {
		f["$and"] = bson.A{bson.M{"classification": bson.M{"$in": classification.AllowedLabels(clearance)}}}
	}
	return f
}

// NewSearchMatches uses the same smart search as interactive search. A stable
// date/ID cursor drains large imports without losing rows with equal dates.
func (s *Service) NewSearchMatches(ctx context.Context, query, entType, label string, clearance int, admin bool, after time.Time, afterID string, until time.Time) ([]*Entity, error) {
	f := subscriptionFilter(entType, label, clearance, admin)
	f["created_at"] = bson.M{"$lte": until}
	f["$or"] = bson.A{bson.M{"created_at": bson.M{"$gt": after}}, bson.M{"created_at": after, "_id": bson.M{"$gt": afterID}}}
	p := entitySearchPipeline(f, query)
	if query == "" {
		p = bson.A{bson.M{"$match": f}}
	}
	p = append(p, bson.M{"$sort": bson.D{{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}}}, bson.M{"$limit": 100})
	cur, err := s.entities().Aggregate(ctx, p)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	items := []*Entity{}
	err = cur.All(ctx, &items)
	return items, err
}

func (s *Service) MatchesSearch(ctx context.Context, id, query, entType, label string, clearance int, admin bool) (bool, error) {
	f := subscriptionFilter(entType, label, clearance, admin)
	f["_id"] = id
	p := entitySearchPipeline(f, query)
	if query == "" {
		p = bson.A{bson.M{"$match": f}}
	}
	p = append(p, bson.M{"$limit": 1}, bson.M{"$project": bson.M{"_id": 1}})
	cur, err := s.entities().Aggregate(ctx, p)
	if err != nil {
		return false, err
	}
	defer cur.Close(ctx)
	found := cur.Next(ctx)
	return found, cur.Err()
}
