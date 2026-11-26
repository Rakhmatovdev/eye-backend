package entities

import (
	"context"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// StreamAdminExport scans one cursor in stable ID order. It is used only by
// administrative export jobs. It avoids offset pagination and its duplicate
// or missing rows when entities change between independently fetched pages.
func (s *Service) StreamAdminExport(ctx context.Context, search, entType, level string, limit int, emit func(*Entity) error) (int, bool, error) {
	filter := bson.M{}
	if entType != "" && entType != "all" {
		filter["type"] = entType
	}
	if level != "" && level != "all" {
		filter["classification"] = level
	}
	p := bson.A{bson.M{"$match": filter}}
	if search != "" {
		p = entitySearchPipeline(filter, search)
	}
	p = append(p, bson.M{"$sort": bson.D{{Key: "_id", Value: 1}}}, bson.M{"$limit": limit + 1}, bson.M{"$project": bson.M{"_id": 1, "type": 1, "properties.label": 1, "properties.name": 1, "classification": 1, "source_id": 1, "created_at": 1, "updated_at": 1}})
	cur, err := s.entities().Aggregate(ctx, p, options.Aggregate().SetBatchSize(100))
	if err != nil {
		return 0, false, err
	}
	defer cur.Close(ctx)
	count := 0
	for cur.Next(ctx) {
		if count == limit {
			return count, true, nil
		}
		var e Entity
		if err = cur.Decode(&e); err != nil {
			return count, false, err
		}
		if err = emit(&e); err != nil {
			return count, false, err
		}
		count++
	}
	return count, false, cur.Err()
}
