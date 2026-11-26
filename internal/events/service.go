package events

import (
	"context"
	"errors"
	"time"

	"intelligence-platform/internal/classification"
	"intelligence-platform/pkg/pagination"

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

func NewService(db *mongo.Database, log *zap.Logger) *Service {
	return &Service{db: db, log: log}
}

func (s *Service) events() *mongo.Collection { return s.db.Collection("events") }

// List returns timeline events ascending by timestamp, optionally filtered by
// event type and/or the entity they belong to. When pg is nil, every match
// is returned (pre-pagination behaviour, total is 0 and should be ignored);
// otherwise a single page plus the total match count is returned.
func (s *Service) List(ctx context.Context, eventType, entityID string, pg *pagination.Params) ([]*Event, int64, error) {
	filter := bson.M{}
	if eventType != "" && eventType != "all" {
		filter["type"] = eventType
	}
	if entityID != "" {
		filter["entity_id"] = entityID
	}

	opts := options.Find().SetSort(bson.D{{Key: "timestamp", Value: 1}})
	var total int64
	if pg != nil {
		var err error
		total, err = s.events().CountDocuments(ctx, filter)
		if err != nil {
			return nil, 0, err
		}
		opts.SetSkip(pg.Skip()).SetLimit(pg.Take())
	}

	cur, err := s.events().Find(ctx, filter, opts)
	if err != nil {
		return nil, 0, err
	}
	defer cur.Close(ctx)

	list := []*Event{}
	if err := cur.All(ctx, &list); err != nil {
		return nil, 0, err
	}
	return list, total, nil
}

// ListAccessible hides events without a readable, existing entity link. An
// orphan must never become a clearance bypass through the global timeline.
func (s *Service) ListAccessible(ctx context.Context, eventType, entityID string, clearance int, admin bool, pg *pagination.Params) ([]*Event, int64, error) {
	if admin {
		return s.List(ctx, eventType, entityID, pg)
	}
	match := bson.M{}
	if eventType != "" && eventType != "all" {
		match["type"] = eventType
	}
	if entityID != "" {
		match["entity_id"] = entityID
	}
	pipeline := mongo.Pipeline{{{Key: "$match", Value: match}}, {{Key: "$lookup", Value: bson.M{"from": "entities", "localField": "entity_id", "foreignField": "_id", "as": "_entity"}}}, {{Key: "$unwind", Value: "$_entity"}}, {{Key: "$match", Value: bson.M{"_entity.classification": bson.M{"$in": classification.AllowedLabels(clearance)}}}}}
	if pg != nil {
		countPipe := append(mongo.Pipeline{}, pipeline...)
		countPipe = append(countPipe, bson.D{{Key: "$count", Value: "n"}})
		cur, err := s.db.Collection("events").Aggregate(ctx, countPipe)
		if err != nil {
			return nil, 0, err
		}
		var count []struct {
			N int64 `bson:"n"`
		}
		if err = cur.All(ctx, &count); err != nil {
			cur.Close(ctx)
			return nil, 0, err
		}
		cur.Close(ctx)
		var total int64
		if len(count) > 0 {
			total = count[0].N
		}
		pipeline = append(pipeline, bson.D{{Key: "$sort", Value: bson.D{{Key: "timestamp", Value: 1}}}}, bson.D{{Key: "$skip", Value: pg.Skip()}}, bson.D{{Key: "$limit", Value: pg.Take()}}, bson.D{{Key: "$project", Value: bson.M{"_entity": 0}}})
		cur, err = s.db.Collection("events").Aggregate(ctx, pipeline)
		if err != nil {
			return nil, 0, err
		}
		defer cur.Close(ctx)
		list := []*Event{}
		err = cur.All(ctx, &list)
		return list, total, err
	}
	pipeline = append(pipeline, bson.D{{Key: "$sort", Value: bson.D{{Key: "timestamp", Value: 1}}}}, bson.D{{Key: "$limit", Value: 1000}}, bson.D{{Key: "$project", Value: bson.M{"_entity": 0}}})
	cur, err := s.db.Collection("events").Aggregate(ctx, pipeline)
	if err != nil {
		return nil, 0, err
	}
	defer cur.Close(ctx)
	list := []*Event{}
	err = cur.All(ctx, &list)
	return list, 0, err
}

func (s *Service) Create(ctx context.Context, req CreateEventRequest) (*Event, error) {
	e := &Event{
		ID:          uuid.New().String(),
		Timestamp:   req.Timestamp,
		EntityID:    req.EntityID,
		Title:       req.Title,
		Description: req.Description,
		Type:        req.Type,
		Location:    req.Location,
		CreatedAt:   time.Now(),
	}
	if e.Type == "" {
		e.Type = "note"
	}
	if _, err := s.events().InsertOne(ctx, e); err != nil {
		return nil, err
	}
	return e, nil
}

var ErrEventEntityRequired = errors.New("event must reference an entity")
var ErrEventEntityForbidden = errors.New("entity is not readable at caller clearance")

func (s *Service) CreateAccessible(ctx context.Context, req CreateEventRequest, clearance int, admin bool) (*Event, error) {
	if req.EntityID == "" {
		return nil, ErrEventEntityRequired
	}
	var ent struct {
		Classification string `bson:"classification"`
	}
	err := s.db.Collection("entities").FindOne(ctx, bson.M{"_id": req.EntityID}).Decode(&ent)
	if err != nil {
		return nil, err
	}
	if !admin && !classification.CanRead(clearance, ent.Classification) {
		return nil, ErrEventEntityForbidden
	}
	return s.Create(ctx, req)
}
