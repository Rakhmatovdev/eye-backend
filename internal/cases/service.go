package cases

import (
	"context"
	"errors"
	"strings"
	"time"

	"intelligence-platform/internal/attachments"
	"intelligence-platform/internal/classification"
	"intelligence-platform/internal/entities"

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

var ErrCaseChanged = errors.New("case changed; reload before saving")

var ErrInvalidTitle = errors.New("case title must contain between 1 and 200 characters")

func validateTitle(title string) (string, error) {
	title = strings.TrimSpace(title)
	if n := len([]rune(title)); n == 0 || n > 200 {
		return "", ErrInvalidTitle
	}
	return title, nil
}

func NewService(db *mongo.Database, log *zap.Logger) *Service {
	return &Service{db: db, log: log}
}

func (s *Service) cases() *mongo.Collection        { return s.db.Collection("cases") }
func (s *Service) caseEntities() *mongo.Collection { return s.db.Collection("case_entities") }
func (s *Service) entities() *mongo.Collection     { return s.db.Collection("entities") }

func (s *Service) Create(ctx context.Context, ownerID string, req CreateCaseRequest) (*Case, error) {
	title, err := validateTitle(req.Title)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	c := &Case{
		ID:             uuid.New().String(),
		Title:          title,
		Description:    req.Description,
		Status:         "open",
		Priority:       req.Priority,
		Classification: req.Classification,
		OwnerID:        ownerID,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if _, err := s.cases().InsertOne(ctx, c); err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Service) List(ctx context.Context, ownerID string, clearance int, admin bool) ([]*Case, error) {
	filter, err := s.AccessibleFilter(ctx, ownerID, clearance, admin)
	if err != nil {
		return nil, err
	}
	cur, err := s.cases().Find(ctx, filter, options.Find().SetSort(bson.D{{Key: "updated_at", Value: -1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	var list []*Case
	if err := cur.All(ctx, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *Service) AccessibleFilter(ctx context.Context, userID string, clearance int, admin bool) (bson.M, error) {
	if admin {
		return bson.M{}, nil
	}
	labels := classification.AllowedLabels(clearance)
	projectIDs, err := s.db.Collection("project_members").Distinct(ctx, "project_id", bson.M{"user_id": userID})
	if err != nil {
		return nil, err
	}
	ownedProjects, err := s.db.Collection("projects").Distinct(ctx, "_id", bson.M{"owner_id": userID})
	if err != nil {
		return nil, err
	}
	projectIDs = append(projectIDs, ownedProjects...)
	// Cases assigned to a project are visible through membership, not through
	// the original creator's owner_id. Only detached cases retain owner-only access.
	ors := bson.A{bson.M{"owner_id": userID, "project_id": bson.M{"$in": bson.A{nil}}}}
	if len(projectIDs) > 0 {
		ors = append(ors, bson.M{"project_id": bson.M{"$in": projectIDs}})
	}
	return bson.M{"classification": bson.M{"$in": labels}, "$or": ors}, nil
}

func (s *Service) CanRead(ctx context.Context, caseID, userID string, clearance int, admin bool) error {
	if admin {
		return s.cases().FindOne(ctx, bson.M{"_id": caseID}).Err()
	}
	var item Case
	if err := s.cases().FindOne(ctx, bson.M{"_id": caseID}).Decode(&item); err != nil {
		return err
	}
	if !classification.CanRead(clearance, item.Classification) {
		return mongo.ErrNoDocuments
	}
	if item.ProjectID == nil && item.OwnerID == userID {
		return nil
	}
	if item.ProjectID == nil {
		return mongo.ErrNoDocuments
	}
	projectID := *item.ProjectID
	if err := s.db.Collection("projects").FindOne(ctx, bson.M{"_id": projectID, "owner_id": userID}).Err(); err == nil {
		return nil
	} else if !errors.Is(err, mongo.ErrNoDocuments) {
		return err
	}
	if err := s.db.Collection("project_members").FindOne(ctx, bson.M{"project_id": projectID, "user_id": userID}).Err(); err == nil {
		return nil
	} else if errors.Is(err, mongo.ErrNoDocuments) {
		return mongo.ErrNoDocuments
	} else {
		return err
	}
}

func (s *Service) CanWrite(ctx context.Context, caseID, userID string, clearance int, admin bool) error {
	if err := s.CanRead(ctx, caseID, userID, clearance, admin); err != nil {
		return err
	}
	if admin {
		return nil
	}
	var item Case
	if err := s.cases().FindOne(ctx, bson.M{"_id": caseID}).Decode(&item); err != nil {
		return err
	}
	if item.ProjectID == nil && item.OwnerID == userID {
		return nil
	}
	if item.ProjectID == nil {
		return mongo.ErrNoDocuments
	}
	projectID := *item.ProjectID
	if err := s.db.Collection("projects").FindOne(ctx, bson.M{"_id": projectID, "owner_id": userID}).Err(); err == nil {
		return nil
	} else if !errors.Is(err, mongo.ErrNoDocuments) {
		return err
	}
	if err := s.db.Collection("project_members").FindOne(ctx, bson.M{"project_id": projectID, "user_id": userID, "role": bson.M{"$in": bson.A{"analyst", "reviewer"}}}).Err(); err == nil {
		return nil
	} else if errors.Is(err, mongo.ErrNoDocuments) {
		return mongo.ErrNoDocuments
	} else {
		return err
	}
}

func (s *Service) Get(ctx context.Context, id string) (*Case, error) {
	c := &Case{}
	if err := s.cases().FindOne(ctx, bson.M{"_id": id}).Decode(c); err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Service) AddEntity(ctx context.Context, caseID, entityID, userID string) error {
	return s.AddEntityWithClearance(ctx, caseID, entityID, userID, 5, true)
}

func (s *Service) AddEntityWithClearance(ctx context.Context, caseID, entityID, userID string, clearance int, admin bool) error {
	if _, err := s.Get(ctx, caseID); err != nil {
		return err
	}
	var linked entities.Entity
	if err := s.entities().FindOne(ctx, bson.M{"_id": entityID}).Decode(&linked); err != nil {
		return err
	}
	if !admin && !classification.CanRead(clearance, linked.Classification) {
		return mongo.ErrNoDocuments
	}
	filter := bson.M{"case_id": caseID, "entity_id": entityID}
	update := bson.M{"$setOnInsert": bson.M{
		"case_id":    caseID,
		"entity_id":  entityID,
		"added_by":   userID,
		"created_at": time.Now(),
	}}
	_, err := s.caseEntities().UpdateOne(ctx, filter, update, options.Update().SetUpsert(true))
	return err
}

// Update applies a partial update to a case (title/description/status).
func (s *Service) Update(ctx context.Context, id string, req UpdateCaseRequest) (*Case, error) {
	set := bson.M{}
	if req.Title != nil {
		title, err := validateTitle(*req.Title)
		if err != nil {
			return nil, err
		}
		set["title"] = title
	}
	if req.Description != nil {
		set["description"] = *req.Description
	}
	if req.Status != nil {
		set["status"] = *req.Status
	}
	if len(set) == 0 {
		return s.Get(ctx, id)
	}
	set["updated_at"] = time.Now()
	if req.ExpectedUpdatedAt != nil {
		next := time.Now().UTC().Truncate(time.Millisecond)
		if !next.After(*req.ExpectedUpdatedAt) {
			next = req.ExpectedUpdatedAt.Add(time.Millisecond)
		}
		set["updated_at"] = next
	}

	filter := bson.M{"_id": id}
	if req.ExpectedUpdatedAt != nil {
		filter["updated_at"] = req.ExpectedUpdatedAt.UTC().Truncate(time.Millisecond)
	}
	res, err := s.cases().UpdateOne(ctx, filter, bson.M{"$set": set})
	if err != nil {
		return nil, err
	}
	if res.MatchedCount == 0 {
		if req.ExpectedUpdatedAt != nil {
			if _, e := s.Get(ctx, id); e == nil {
				return nil, ErrCaseChanged
			} else {
				return nil, e
			}
		}
		return nil, mongo.ErrNoDocuments
	}
	return s.Get(ctx, id)
}

// Delete removes a case and every case_items row that references it.
func (s *Service) Delete(ctx context.Context, id string) error {
	res, err := s.cases().DeleteOne(ctx, bson.M{"_id": id})
	if err != nil {
		return err
	}
	if res.DeletedCount == 0 {
		return mongo.ErrNoDocuments
	}
	if _, err := s.caseEntities().DeleteMany(ctx, bson.M{"case_id": id}); err != nil {
		return err
	}
	if err := attachments.DeleteAllForSubject(ctx, s.db, attachments.SubjectCase, id); err != nil {
		return err
	}
	return nil
}

// RemoveEntity removes a single entity from a case (does not delete the
// entity itself).
func (s *Service) RemoveEntity(ctx context.Context, caseID, entityID string) error {
	res, err := s.caseEntities().DeleteOne(ctx, bson.M{"case_id": caseID, "entity_id": entityID})
	if err != nil {
		return err
	}
	if res.DeletedCount == 0 {
		return mongo.ErrNoDocuments
	}
	return nil
}

func (s *Service) GetEntities(ctx context.Context, caseID string) ([]*entities.Entity, error) {
	return s.GetEntitiesAccessible(ctx, caseID, 0, false)
}

func (s *Service) GetEntitiesAccessible(ctx context.Context, caseID string, clearance int, admin bool) ([]*entities.Entity, error) {
	if _, err := s.Get(ctx, caseID); err != nil {
		return nil, err
	}
	ids, err := s.caseEntities().Distinct(ctx, "entity_id", bson.M{"case_id": caseID})
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return []*entities.Entity{}, nil
	}

	filter := bson.M{"_id": bson.M{"$in": ids}}
	if !admin {
		filter["classification"] = bson.M{"$in": classification.AllowedLabels(clearance)}
	}
	cur, err := s.entities().Find(ctx, filter)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	var list []*entities.Entity
	if err := cur.All(ctx, &list); err != nil {
		return nil, err
	}
	return list, nil
}
