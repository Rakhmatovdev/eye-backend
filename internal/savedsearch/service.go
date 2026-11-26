package savedsearch

import (
	"context"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
)

type Service struct {
	db  *mongo.Database
	log *zap.Logger
}

func NewService(db *mongo.Database, log *zap.Logger) *Service { return &Service{db: db, log: log} }
func (s *Service) collection() *mongo.Collection              { return s.db.Collection("saved_searches") }

func EnsureIndexes(ctx context.Context, db *mongo.Database) error {
	_, err := db.Collection("saved_searches").Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "user_id", Value: 1}, {Key: "name_key", Value: 1}},
		Options: options.Index().SetUnique(true).SetName("saved_search_user_name_unique"),
	})
	return err
}

func (s *Service) List(ctx context.Context, userID string) ([]*SavedSearch, error) {
	cur, err := s.collection().Find(ctx, bson.M{"user_id": userID}, options.Find().SetSort(bson.D{{Key: "updated_at", Value: -1}, {Key: "_id", Value: 1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	items := []*SavedSearch{}
	if err := cur.All(ctx, &items); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Service) Create(ctx context.Context, userID string, req SaveRequest) (*SavedSearch, error) {
	req, key, err := validate(req)
	if err != nil {
		return nil, err
	}
	count, err := s.collection().CountDocuments(ctx, bson.M{"user_id": userID})
	if err != nil {
		return nil, err
	}
	if count >= MaxPerUser {
		return nil, ErrLimit
	}
	now := time.Now()
	item := &SavedSearch{ID: uuid.NewString(), UserID: userID, Name: req.Name, NameKey: key, Query: req.Query, Type: req.Type, Classification: req.Classification, CreatedAt: now, UpdatedAt: now}
	item.AlertsEnabled, item.LastCheckedAt, item.LastEntityID = req.AlertsEnabled, now, ""
	if _, err = s.collection().InsertOne(ctx, item); err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	return item, nil
}

// Re-enabling starts a new subscription window; repeated requests do not reset it.
func (s *Service) SetAlerts(ctx context.Context, userID, id string, enabled bool) (*SavedSearch, error) {
	now := time.Now().UTC()
	set := bson.M{"alerts_enabled": enabled, "updated_at": now}
	if enabled {
		set["last_checked_at"], set["last_entity_id"] = now, ""
	}
	_, err := s.collection().UpdateOne(ctx, bson.M{"_id": id, "user_id": userID, "alerts_enabled": bson.M{"$ne": enabled}}, bson.M{"$set": set})
	if err != nil {
		return nil, err
	}
	var item SavedSearch
	err = s.collection().FindOne(ctx, bson.M{"_id": id, "user_id": userID}).Decode(&item)
	return &item, err
}

func (s *Service) Delete(ctx context.Context, userID, id string) error {
	res, err := s.collection().DeleteOne(ctx, bson.M{"_id": id, "user_id": userID})
	if err != nil {
		return err
	}
	if res.DeletedCount == 0 {
		return mongo.ErrNoDocuments
	}
	return nil
}
