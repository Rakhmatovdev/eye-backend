package workflow

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"intelligence-platform/internal/cases"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
)

var (
	ErrForbidden         = errors.New("workflow action is not allowed")
	ErrInvalidTransition = errors.New("invalid workflow transition")
	ErrInvalidWorkItem   = errors.New("invalid work item")
)

type Service struct {
	db         *mongo.Database
	caseAccess *cases.Service
	log        *zap.Logger
}

func NewService(db *mongo.Database, caseAccess *cases.Service, log *zap.Logger) *Service {
	return &Service{db: db, caseAccess: caseAccess, log: log}
}
func (s *Service) items() *mongo.Collection { return s.db.Collection("case_work_items") }

func (s *Service) Create(ctx context.Context, caseID, actorID string, clearance int, admin bool, req CreateRequest) (*WorkItem, error) {
	return s.create(ctx, caseID, actorID, clearance, admin, req, "")
}

// A stable template item ID makes retries safe after a partially completed batch.
func (s *Service) CreateTemplateItem(ctx context.Context, caseID, actorID string, clearance int, admin bool, req CreateRequest, templateID string, index int) (*WorkItem, error) {
	id := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("%s:template:%s:%d", caseID, templateID, index))).String()
	return s.create(ctx, caseID, actorID, clearance, admin, req, id)
}

func (s *Service) create(ctx context.Context, caseID, actorID string, clearance int, admin bool, req CreateRequest, stableID string) (*WorkItem, error) {
	if err := s.caseAccess.CanWrite(ctx, caseID, actorID, clearance, admin); err != nil {
		return nil, err
	}
	title := strings.TrimSpace(req.Title)
	if len([]rune(title)) == 0 || len([]rune(title)) > 200 || len([]rune(req.Description)) > 4000 {
		return nil, ErrInvalidWorkItem
	}
	if req.ReviewerID != "" && req.ReviewerID == req.AssigneeID {
		return nil, ErrInvalidWorkItem
	}
	if err := s.requireAssignmentTarget(ctx, caseID, req.AssigneeID, "analyst", admin); err != nil {
		return nil, err
	}
	if req.ReviewerID != "" {
		if err := s.requireAssignmentTarget(ctx, caseID, req.ReviewerID, "reviewer", admin); err != nil {
			return nil, err
		}
	}
	now := time.Now().UTC()
	item := &WorkItem{ID: uuid.NewString(), CaseID: caseID, Title: title, Description: strings.TrimSpace(req.Description), AssigneeID: req.AssigneeID, ReviewerID: req.ReviewerID, DueAt: req.DueAt, Status: "open", CreatedBy: actorID, CreatedAt: now, UpdatedAt: now, History: []HistoryItem{{ActorID: actorID, Action: "created", At: now}}}
	if stableID != "" {
		item.ID = stableID
		if _, err := s.items().UpdateOne(ctx, bson.M{"_id": stableID}, bson.M{"$setOnInsert": item}, options.Update().SetUpsert(true)); err != nil {
			return nil, err
		}
		return s.get(ctx, caseID, stableID)
	}
	if _, err := s.items().InsertOne(ctx, item); err != nil {
		return nil, err
	}
	item.Overdue = item.DueAt != nil && item.DueAt.Before(now)
	return item, nil
}

func (s *Service) List(ctx context.Context, caseID, actorID string, clearance int, admin bool) ([]*WorkItem, error) {
	if err := s.caseAccess.CanRead(ctx, caseID, actorID, clearance, admin); err != nil {
		return nil, err
	}
	cur, err := s.items().Find(ctx, bson.M{"case_id": caseID}, options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}, {Key: "_id", Value: 1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	items := []*WorkItem{}
	if err := cur.All(ctx, &items); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for _, item := range items {
		item.Overdue = item.DueAt != nil && item.DueAt.Before(now) && item.Status != "completed"
	}
	return items, nil
}

func (s *Service) Update(ctx context.Context, caseID, itemID, actorID string, clearance int, admin bool, req UpdateRequest) (*WorkItem, error) {
	if err := s.caseAccess.CanWrite(ctx, caseID, actorID, clearance, admin); err != nil {
		return nil, err
	}
	item := &WorkItem{}
	if err := s.items().FindOne(ctx, bson.M{"_id": itemID, "case_id": caseID}).Decode(item); err != nil {
		return nil, err
	}
	if item.Status != "open" && item.Status != "changes_requested" {
		return nil, ErrInvalidTransition
	}
	set := bson.M{}
	if req.Title != nil {
		title := strings.TrimSpace(*req.Title)
		if len([]rune(title)) == 0 || len([]rune(title)) > 200 {
			return nil, ErrInvalidWorkItem
		}
		set["title"] = title
	}
	if req.Description != nil {
		if len([]rune(*req.Description)) > 4000 {
			return nil, ErrInvalidWorkItem
		}
		set["description"] = strings.TrimSpace(*req.Description)
	}
	if req.AssigneeID != nil {
		if err := s.requireAssignmentTarget(ctx, caseID, *req.AssigneeID, "analyst", admin); err != nil {
			return nil, err
		}
		set["assignee_id"] = *req.AssigneeID
	}
	if req.ReviewerID != nil && *req.ReviewerID != "" {
		if err := s.requireAssignmentTarget(ctx, caseID, *req.ReviewerID, "reviewer", admin); err != nil {
			return nil, err
		}
		set["reviewer_id"] = *req.ReviewerID
	}
	if req.DueAt != nil {
		set["due_at"] = *req.DueAt
	}
	if len(set) == 0 {
		return item, nil
	}
	now := time.Now().UTC()
	set["updated_at"] = now
	result, err := s.items().UpdateOne(ctx, bson.M{"_id": itemID, "case_id": caseID, "status": item.Status}, bson.M{"$set": set, "$push": bson.M{"history": bson.M{"$each": bson.A{HistoryItem{ActorID: actorID, Action: "updated", At: now}}, "$slice": -100}}})
	if err != nil {
		return nil, err
	}
	if result.MatchedCount == 0 {
		return nil, ErrInvalidTransition
	}
	return s.get(ctx, caseID, itemID)
}

func (s *Service) Transition(ctx context.Context, caseID, itemID, actorID string, clearance int, admin bool, req TransitionRequest) (*WorkItem, error) {
	if err := s.caseAccess.CanRead(ctx, caseID, actorID, clearance, admin); err != nil {
		return nil, err
	}
	item, err := s.get(ctx, caseID, itemID)
	if err != nil {
		return nil, err
	}
	if req.Action == "submit_review" || req.Action == "complete" {
		if err := s.caseAccess.CanWrite(ctx, caseID, actorID, clearance, admin); err != nil {
			return nil, err
		}
		if actorID != item.AssigneeID && !admin {
			return nil, ErrForbidden
		}
	} else if !admin {
		if item.AssigneeID == actorID {
			return nil, ErrForbidden
		}
		if item.ReviewerID != "" && item.ReviewerID != actorID {
			return nil, ErrForbidden
		}
		if err := s.requireAssignmentTarget(ctx, caseID, actorID, "reviewer", false); err != nil {
			return nil, ErrForbidden
		}
	}
	to, err := nextStatus(item.Status, req.Action, req.Comment)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	result, err := s.items().UpdateOne(ctx, bson.M{"_id": itemID, "case_id": caseID, "status": item.Status}, bson.M{"$set": bson.M{"status": to, "updated_at": now}, "$push": bson.M{"history": bson.M{"$each": bson.A{HistoryItem{ActorID: actorID, Action: req.Action, Comment: strings.TrimSpace(req.Comment), At: now}}, "$slice": -100}}})
	if err != nil {
		return nil, err
	}
	if result.MatchedCount == 0 {
		return nil, ErrInvalidTransition
	}
	return s.get(ctx, caseID, itemID)
}

func nextStatus(current, action, comment string) (string, error) {
	switch action {
	case "submit_review":
		if current == "open" || current == "changes_requested" {
			return "in_review", nil
		}
	case "request_changes":
		if current == "in_review" && strings.TrimSpace(comment) != "" {
			return "changes_requested", nil
		}
	case "approve":
		if current == "in_review" {
			return "approved", nil
		}
	case "complete":
		if current == "approved" {
			return "completed", nil
		}
	case "reopen":
		if (current == "completed" || current == "approved") && strings.TrimSpace(comment) != "" {
			return "changes_requested", nil
		}
	}
	return "", ErrInvalidTransition
}

func (s *Service) get(ctx context.Context, caseID, id string) (*WorkItem, error) {
	item := &WorkItem{}
	if err := s.items().FindOne(ctx, bson.M{"_id": id, "case_id": caseID}).Decode(item); err != nil {
		return nil, err
	}
	item.Overdue = item.DueAt != nil && item.DueAt.Before(time.Now().UTC()) && item.Status != "completed"
	return item, nil
}

func (s *Service) requireAssignmentTarget(ctx context.Context, caseID, userID, role string, admin bool) error {
	if userID == "" {
		return ErrInvalidWorkItem
	}
	if err := s.db.Collection("users").FindOne(ctx, bson.M{"_id": userID, "status": "active"}).Err(); err != nil {
		return err
	}
	if admin {
		return nil
	}
	var item struct {
		OwnerID   string  `bson:"owner_id"`
		ProjectID *string `bson:"project_id"`
	}
	if err := s.db.Collection("cases").FindOne(ctx, bson.M{"_id": caseID}).Decode(&item); err != nil {
		return err
	}
	if item.ProjectID == nil {
		if item.OwnerID == userID && role == "analyst" {
			return nil
		}
		return ErrForbidden
	}
	projectID := *item.ProjectID
	if err := s.db.Collection("projects").FindOne(ctx, bson.M{"_id": projectID, "owner_id": userID}).Err(); err == nil {
		return nil
	} else if !errors.Is(err, mongo.ErrNoDocuments) {
		return err
	}
	if err := s.db.Collection("project_members").FindOne(ctx, bson.M{"project_id": projectID, "user_id": userID, "role": role}).Err(); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return ErrForbidden
		}
		return err
	}
	return nil
}
