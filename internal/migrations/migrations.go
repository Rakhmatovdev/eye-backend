package migrations

import (
	"context"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"time"
)

// Additive, idempotent migrations preserve compatibility with the prior release.
// Never run destructive schema rewrites as an automatic startup migration.
func Apply(ctx context.Context, db *mongo.Database) error {
	models := map[string][]mongo.IndexModel{"entities": {{Keys: bson.D{{Key: "updated_at", Value: -1}, {Key: "_id", Value: 1}}}, {Keys: bson.D{{Key: "source_id", Value: 1}, {Key: "updated_at", Value: -1}}}}, "integration_runs": {{Keys: bson.D{{Key: "connector_id", Value: 1}, {Key: "created_at", Value: -1}}}}}
	for collection, indexes := range models {
		if _, err := db.Collection(collection).Indexes().CreateMany(ctx, indexes); err != nil {
			return err
		}
	}
	_, err := db.Collection("schema_migrations").UpdateOne(ctx, bson.M{"_id": 1}, bson.M{"$setOnInsert": bson.M{"name": "professional_operations_indexes", "applied_at": time.Now().UTC(), "compatible_since": 1}}, options.Update().SetUpsert(true))
	return err
}
