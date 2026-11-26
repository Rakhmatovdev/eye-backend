package projects

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
	"intelligence-platform/internal/classification"
)

type Service struct {
	db  *mongo.Database
	log *zap.Logger
}

var ErrInvalidTitle = errors.New("project title must contain between 1 and 200 characters")
var ErrForbidden = errors.New("project access denied")
var ErrInvalidMembershipRole = errors.New("membership role must be viewer, analyst, or reviewer")

func validateTitle(title string) (string, error) {
	title = strings.TrimSpace(title)
	if len([]rune(title)) == 0 || len([]rune(title)) > 200 {
		return "", ErrInvalidTitle
	}
	return title, nil
}

func NewService(db *mongo.Database, log *zap.Logger) *Service {
	return &Service{db: db, log: log}
}

func (s *Service) projects() *mongo.Collection { return s.db.Collection("projects") }
func (s *Service) cases() *mongo.Collection    { return s.db.Collection("cases") }
func (s *Service) members() *mongo.Collection  { return s.db.Collection("project_members") }

func (s *Service) Create(ctx context.Context, ownerID string, req CreateProjectRequest) (*Project, error) {
	title, err := validateTitle(req.Title)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	p := &Project{
		ID:          uuid.New().String(),
		Title:       title,
		Description: req.Description,
		Status:      "active",
		OwnerID:     ownerID,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if _, err := s.projects().InsertOne(ctx, p); err != nil {
		return nil, err
	}
	return p, nil
}

func (s *Service) List(ctx context.Context, userID string, admin bool) ([]*Project, error) {
	filter := bson.M{}
	if !admin {
		memberIDs, err := s.members().Distinct(ctx, "project_id", bson.M{"user_id": userID})
		if err != nil {
			return nil, err
		}
		filter = bson.M{"$or": bson.A{bson.M{"owner_id": userID}, bson.M{"_id": bson.M{"$in": memberIDs}}}}
	}
	cur, err := s.projects().Find(ctx, filter, options.Find().SetSort(bson.D{{Key: "updated_at", Value: -1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	list := []*Project{}
	if err := cur.All(ctx, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *Service) Get(ctx context.Context, id string, userID string, admin bool) (*Project, error) {
	p := &Project{}
	filter := bson.M{"_id": id}
	role := ""
	if !admin {
		member := &Membership{}
		err := s.members().FindOne(ctx, bson.M{"project_id": id, "user_id": userID}).Decode(member)
		if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
			return nil, err
		}
		isMember := err == nil
		visible := bson.A{bson.M{"owner_id": userID}}
		if isMember {
			role = member.Role
			visible = append(visible, bson.M{"_id": id})
		}
		filter["$or"] = visible
	}
	if err := s.projects().FindOne(ctx, filter).Decode(p); err != nil {
		return nil, err
	}
	if admin {
		p.MyRole = "admin"
	} else if p.OwnerID == userID {
		p.MyRole = "owner"
	} else {
		p.MyRole = role
	}
	return p, nil
}

// Update applies a partial update to a project (title/description/status).
func (s *Service) Update(ctx context.Context, id, userID string, admin bool, req UpdateProjectRequest) (*Project, error) {
	if !admin {
		if err := s.requireOwner(ctx, id, userID); err != nil {
			return nil, err
		}
	}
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
		return s.Get(ctx, id, userID, admin)
	}
	set["updated_at"] = time.Now()

	res, err := s.projects().UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$set": set})
	if err != nil {
		return nil, err
	}
	if res.MatchedCount == 0 {
		return nil, mongo.ErrNoDocuments
	}
	return s.Get(ctx, id, userID, admin)
}

// Delete removes a project and detaches (does not delete) every case that
// belonged to it — mirrors cases.Service.Delete's cascade-cleanup shape, but
// unsets a field rather than deleting join rows, since project_id is a
// plain field on Case rather than a join collection (see cases.Case.ProjectID).
func (s *Service) Delete(ctx context.Context, id, userID string, admin bool) error {
	if !admin {
		if err := s.requireOwner(ctx, id, userID); err != nil {
			return err
		}
	}
	res, err := s.projects().DeleteOne(ctx, bson.M{"_id": id})
	if err != nil {
		return err
	}
	if res.DeletedCount == 0 {
		return mongo.ErrNoDocuments
	}
	if _, err := s.cases().UpdateMany(ctx, bson.M{"project_id": id}, bson.M{"$unset": bson.M{"project_id": ""}}); err != nil {
		return err
	}
	return nil
}

// GetCases returns every case currently assigned to this project.
func (s *Service) GetCases(ctx context.Context, projectID, userID string, clearance int, admin bool) ([]*CaseSummary, error) {
	if _, err := s.Get(ctx, projectID, userID, admin); err != nil {
		return nil, err
	}
	filter := bson.M{"project_id": projectID}
	if !admin {
		filter["classification"] = bson.M{"$in": classification.AllowedLabels(clearance)}
	}
	cur, err := s.cases().Find(ctx, filter, options.Find().SetSort(bson.D{{Key: "updated_at", Value: -1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	list := []*CaseSummary{}
	if err := cur.All(ctx, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// AddCase assigns an existing case to this project (overwriting any prior
// project assignment — a case belongs to at most one project at a time).
func (s *Service) AddCase(ctx context.Context, projectID, caseID, userID string, clearance int, admin bool) error {
	if err := s.requireRole(ctx, projectID, userID, admin, "analyst", "reviewer"); err != nil {
		return err
	}
	if _, err := s.Get(ctx, projectID, userID, admin); err != nil {
		return err
	}
	if !admin {
		var caseClassification struct {
			Classification string `bson:"classification"`
		}
		if err := s.cases().FindOne(ctx, bson.M{"_id": caseID}).Decode(&caseClassification); err != nil {
			return err
		}
		if !classification.CanRead(clearance, caseClassification.Classification) {
			return ErrForbidden
		}
	}
	var current struct {
		ProjectID *string `bson:"project_id"`
		OwnerID   string  `bson:"owner_id"`
	}
	if err := s.cases().FindOne(ctx, bson.M{"_id": caseID}).Decode(&current); err != nil {
		return err
	}
	if current.ProjectID != nil && *current.ProjectID != projectID {
		if err := s.requireRole(ctx, *current.ProjectID, userID, admin, "analyst", "reviewer"); err != nil {
			return err
		}
	}
	if !admin && current.ProjectID == nil && current.OwnerID != userID {
		return ErrForbidden
	}
	res, err := s.cases().UpdateOne(ctx, bson.M{"_id": caseID, "project_id": current.ProjectID}, bson.M{"$set": bson.M{"project_id": projectID, "updated_at": time.Now()}})
	if err != nil {
		return err
	}
	if res.MatchedCount == 0 {
		return mongo.ErrNoDocuments
	}
	return nil
}

// RemoveCase detaches a case from this project (only if it's currently
// assigned to it — a stale/wrong project_id in the URL leaves the case
// untouched rather than yanking it from whatever project it actually
// belongs to).
func (s *Service) RemoveCase(ctx context.Context, projectID, caseID, userID string, admin bool) error {
	if err := s.requireRole(ctx, projectID, userID, admin, "analyst", "reviewer"); err != nil {
		return err
	}
	res, err := s.cases().UpdateOne(ctx,
		bson.M{"_id": caseID, "project_id": projectID},
		bson.M{"$unset": bson.M{"project_id": ""}, "$set": bson.M{"updated_at": time.Now()}},
	)
	if err != nil {
		return err
	}
	if res.MatchedCount == 0 {
		return mongo.ErrNoDocuments
	}
	return nil
}

func (s *Service) requireOwner(ctx context.Context, projectID, userID string) error {
	if err := s.projects().FindOne(ctx, bson.M{"_id": projectID, "owner_id": userID}).Err(); err != nil {
		return err
	}
	return nil
}

func (s *Service) requireRole(ctx context.Context, projectID, userID string, admin bool, roles ...string) error {
	if err := s.projects().FindOne(ctx, bson.M{"_id": projectID}).Err(); err != nil {
		return err
	}
	if admin {
		return nil
	}
	if err := s.projects().FindOne(ctx, bson.M{"_id": projectID, "owner_id": userID}).Err(); err == nil {
		return nil
	} else if !errors.Is(err, mongo.ErrNoDocuments) {
		return err
	}
	f := bson.M{"project_id": projectID, "user_id": userID}
	if len(roles) > 0 {
		f["role"] = bson.M{"$in": roles}
	}
	if err := s.members().FindOne(ctx, f).Err(); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return ErrForbidden
		}
		return err
	}
	return nil
}

func (s *Service) AddMember(ctx context.Context, projectID, actorID string, admin bool, req AddMemberRequest) (*Membership, error) {
	if !admin {
		if err := s.requireOwner(ctx, projectID, actorID); err != nil {
			return nil, err
		}
	}
	if req.Role != "viewer" && req.Role != "analyst" && req.Role != "reviewer" {
		return nil, ErrInvalidMembershipRole
	}
	project := &Project{}
	if err := s.projects().FindOne(ctx, bson.M{"_id": projectID}).Decode(project); err != nil {
		return nil, err
	}
	target := strings.TrimSpace(req.UserID)
	if target == "" {
		return nil, mongo.ErrNoDocuments
	}
	if target == project.OwnerID {
		return nil, ErrForbidden
	}
	var resolvedUser struct {
		ID    string `bson:"_id"`
		Name  string `bson:"name"`
		Email string `bson:"email"`
	}
	userFilter := bson.M{
		"status": "active",
		"$or": bson.A{
			bson.M{"_id": target},
			bson.M{"email": bson.M{"$regex": "^" + regexp.QuoteMeta(target) + "$", "$options": "i"}},
		},
	}
	if err := s.db.Collection("users").FindOne(ctx, userFilter).Decode(&resolvedUser); err != nil {
		return nil, err
	}
	resolvedID := resolvedUser.ID
	if resolvedID == "" {
		resolvedID = target
	}
	if resolvedID == project.OwnerID {
		return nil, ErrForbidden
	}
	m := &Membership{ProjectID: projectID, UserID: resolvedID, UserName: resolvedUser.Name, UserEmail: resolvedUser.Email, Role: req.Role, AddedBy: actorID, CreatedAt: time.Now()}
	_, err := s.members().UpdateOne(ctx, bson.M{"project_id": projectID, "user_id": resolvedID}, bson.M{"$set": bson.M{"role": req.Role, "added_by": actorID}, "$setOnInsert": bson.M{"project_id": projectID, "user_id": resolvedID, "created_at": m.CreatedAt}}, options.Update().SetUpsert(true))
	if err != nil {
		return nil, err
	}
	if err := s.members().FindOne(ctx, bson.M{"project_id": projectID, "user_id": resolvedID}).Decode(m); err != nil {
		return nil, err
	}
	m.UserName = resolvedUser.Name
	m.UserEmail = resolvedUser.Email
	return m, nil
}

func (s *Service) SearchCandidates(ctx context.Context, projectID, actorID string, admin bool, query string) ([]*MemberCandidate, error) {
	if !admin {
		if err := s.requireOwner(ctx, projectID, actorID); err != nil {
			return nil, err
		}
	}
	project := &Project{}
	if err := s.projects().FindOne(ctx, bson.M{"_id": projectID}).Decode(project); err != nil {
		return nil, err
	}
	memberIDs, err := s.members().Distinct(ctx, "user_id", bson.M{"project_id": projectID})
	if err != nil {
		return nil, err
	}
	excluded := append(memberIDs, project.OwnerID)
	filter := bson.M{
		"status": "active",
		"_id":    bson.M{"$nin": excluded},
	}
	if q := strings.TrimSpace(query); q != "" && len([]rune(q)) <= 100 {
		rx := bson.M{"$regex": regexp.QuoteMeta(q), "$options": "i"}
		filter["$or"] = bson.A{
			bson.M{"name": rx},
			bson.M{"email": rx},
			bson.M{"_id": rx},
		}
	}
	opts := options.Find().
		SetProjection(bson.M{"_id": 1, "name": 1, "email": 1, "role": 1, "clearance_level": 1}).
		SetSort(bson.D{{Key: "name", Value: 1}, {Key: "_id", Value: 1}}).
		SetLimit(20)
	cur, err := s.db.Collection("users").Find(ctx, filter, opts)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	candidates := []*MemberCandidate{}
	if err := cur.All(ctx, &candidates); err != nil {
		return nil, err
	}
	return candidates, nil
}

func (s *Service) ListMembers(ctx context.Context, projectID, actorID string, admin bool) ([]*Membership, error) {
	if err := s.requireRole(ctx, projectID, actorID, admin); err != nil {
		return nil, err
	}
	cur, err := s.members().Find(ctx, bson.M{"project_id": projectID}, options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	list := []*Membership{}
	if err := cur.All(ctx, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *Service) RemoveMember(ctx context.Context, projectID, userID, actorID string, admin bool) error {
	if !admin {
		if err := s.requireOwner(ctx, projectID, actorID); err != nil {
			return err
		}
	}
	p := &Project{}
	if err := s.projects().FindOne(ctx, bson.M{"_id": projectID}).Decode(p); err != nil {
		return err
	}
	if userID == p.OwnerID {
		return ErrForbidden
	}
	res, err := s.members().DeleteOne(ctx, bson.M{"project_id": projectID, "user_id": userID})
	if err != nil {
		return err
	}
	if res.DeletedCount == 0 {
		return mongo.ErrNoDocuments
	}
	return nil
}
