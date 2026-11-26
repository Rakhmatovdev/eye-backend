package jobs

import (
	"context"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// GetStatuses returns a bounded status-only batch within the owner's scope.
// Request payloads and import output records are never decoded for a status poll.
func (s *Service) GetStatuses(ctx context.Context, ids []string, owner string) (map[string]Job, error) {
	if len(ids) > 100 || owner == "" {
		return nil, ErrInvalid
	}
	unique := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id == "" {
			return nil, ErrInvalid
		}
		unique[id] = true
	}
	out := make(map[string]Job, len(unique))
	if len(unique) == 0 {
		return out, nil
	}
	cur, err := s.col().Find(ctx, bson.M{"_id": bson.M{"$in": ids}, "owner": owner}, options.Find().SetProjection(bson.M{"_id": 1, "status": 1, "progress": 1, "total": 1, "error": 1, "result.errors": 1}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	for cur.Next(ctx) {
		var job Job
		if err = cur.Decode(&job); err != nil {
			return nil, err
		}
		out[job.ID] = job
	}
	if err = cur.Err(); err != nil {
		return nil, err
	}
	if len(out) != len(unique) {
		return nil, mongo.ErrNoDocuments
	}
	return out, nil
}
