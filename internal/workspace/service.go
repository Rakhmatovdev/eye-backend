package workspace

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
	"intelligence-platform/internal/ai"
	"intelligence-platform/internal/attachments"
	"intelligence-platform/internal/cases"
	"intelligence-platform/internal/classification"
	"intelligence-platform/internal/projects"
	"intelligence-platform/internal/users"
)

var ErrInvalid = errors.New("invalid workspace input")
var ErrForbidden = errors.New("workspace action is not allowed")
var ErrConflict = errors.New("this version has already been reviewed")

type Service struct {
	db       *mongo.Database
	cases    *cases.Service
	files    *attachments.Service
	log      *zap.Logger
	ai       *ai.Service
	delivery DeliveryConfig
}

func NewService(db *mongo.Database, c *cases.Service, f *attachments.Service, log *zap.Logger) *Service {
	return &Service{db: db, cases: c, files: f, log: log}
}
func (s *Service) SetAI(service *ai.Service)            { s.ai = service }
func (s *Service) ConfigureDelivery(cfg DeliveryConfig) { s.delivery = cfg }
func (s *Service) EnsureIndexes(ctx context.Context) error {
	indexes := map[string][]mongo.IndexModel{
		"case_quality_monitors":  {{Keys: bson.D{{Key: "enabled", Value: 1}, {Key: "next_at", Value: 1}}}},
		"case_quality_decisions": {{Keys: bson.D{{Key: "case_id", Value: 1}, {Key: "key", Value: 1}}}},
		"case_matrix_history":    {{Keys: bson.D{{Key: "case_id", Value: 1}, {Key: "record.plan_id", Value: 1}, {Key: "record.plan_revision", Value: 1}, {Key: "record.requirement_id", Value: 1}, {Key: "record.version", Value: -1}}}},
		"case_brief_versions":    {{Keys: bson.D{{Key: "case_id", Value: 1}, {Key: "plan.updated_at", Value: -1}}}},
		"case_brief_matrix":      {{Keys: bson.D{{Key: "case_id", Value: 1}, {Key: "plan_id", Value: 1}, {Key: "plan_revision", Value: 1}}}},
		"case_analytics_sources": {
			{Keys: bson.D{{Key: "case_id", Value: 1}, {Key: "created_at", Value: -1}}},
			{Keys: bson.D{{Key: "kind", Value: 1}, {Key: "next_at", Value: 1}}},
		},
		"case_analytics_monitors": {
			{Keys: bson.D{{Key: "enabled", Value: 1}, {Key: "next_at", Value: 1}}},
		},
		"case_analytics_history": {
			{Keys: bson.D{{Key: "plan_id", Value: 1}, {Key: "user_id", Value: 1}, {Key: "scope", Value: 1}, {Key: "revision", Value: 1}, {Key: "at", Value: 1}}},
			{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(0)},
		},
		"case_analytics_observations": {
			{Keys: bson.D{{Key: "source_id", Value: 1}, {Key: "observed_at", Value: -1}}},
			{Keys: bson.D{{Key: "imported_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(90 * 86400)},
		},
		"events": {
			{Keys: bson.D{{Key: "entity_id", Value: 1}, {Key: "timestamp", Value: -1}}},
		},
		"case_work_items": {
			{Keys: bson.D{{Key: "case_id", Value: 1}, {Key: "status", Value: 1}, {Key: "due_at", Value: 1}}},
		},
		"cases": {
			{Keys: bson.D{{Key: "updated_at", Value: -1}, {Key: "_id", Value: 1}}},
			{Keys: bson.D{{Key: "project_id", Value: 1}, {Key: "updated_at", Value: -1}, {Key: "_id", Value: 1}}},
			{Keys: bson.D{{Key: "owner_id", Value: 1}, {Key: "project_id", Value: 1}, {Key: "updated_at", Value: -1}, {Key: "_id", Value: 1}}},
		},
		"relationships": {
			{Keys: bson.D{{Key: "entity_id_from", Value: 1}, {Key: "entity_id_to", Value: 1}, {Key: "_id", Value: 1}}},
			{Keys: bson.D{{Key: "entity_id_to", Value: 1}, {Key: "entity_id_from", Value: 1}}},
		},
	}
	for collection, models := range indexes {
		if _, err := s.db.Collection(collection).Indexes().CreateMany(ctx, models); err != nil {
			return err
		}
	}
	if _, err := s.db.Collection("case_presence").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(0)}); err != nil {
		return err
	}
	if _, err := s.db.Collection("saved_searches").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "alerts_enabled", Value: 1}, {Key: "last_checked_at", Value: 1}}}); err != nil {
		return err
	}
	if _, err := s.db.Collection("entities").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "created_at", Value: 1}, {Key: "_id", Value: 1}}}); err != nil {
		return err
	}
	if _, err := s.db.Collection("case_entity_watches").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "case_id", Value: 1}, {Key: "user_id", Value: 1}}}); err != nil {
		return err
	}
	for _, name := range []string{"case_evidence", "case_comments", "case_report_versions", "case_graph_views", "case_conflict_reviews", "case_analytics_briefs"} {
		if _, err := s.db.Collection(name).Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "case_id", Value: 1}, {Key: "created_at", Value: -1}}}); err != nil {
			return err
		}
	}
	if _, err := s.db.Collection("case_report_versions").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "case_id", Value: 1}, {Key: "version", Value: 1}}, Options: options.Index().SetUnique(true)}); err != nil {
		return err
	}
	_, err := s.db.Collection("workspace_notifications").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "user_id", Value: 1}, {Key: "created_at", Value: -1}}},
		{Keys: bson.D{{Key: "created_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(90 * 24 * 3600)},
	})
	return err
}
func (s *Service) access(ctx context.Context, id string, a Actor, write bool) (*cases.Case, error) {
	var err error
	if write {
		err = s.cases.CanWrite(ctx, id, a.ID, a.Clearance, a.Admin)
	} else {
		err = s.cases.CanRead(ctx, id, a.ID, a.Clearance, a.Admin)
	}
	if err != nil {
		return nil, err
	}
	return s.cases.Get(ctx, id)
}
func visible(label string, a Actor) bool {
	return a.Admin || classification.CanRead(a.Clearance, label)
}
func scoped(caseID string, a Actor) bson.M {
	f := bson.M{"case_id": caseID}
	if !a.Admin {
		f["classification"] = bson.M{"$in": classification.AllowedLabels(a.Clearance)}
	}
	return f
}
func validText(v string, max int) bool {
	n := len([]rune(strings.TrimSpace(v)))
	return n > 0 && n <= max
}
func unique(values []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range values {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func (s *Service) Context(ctx context.Context, id string, a Actor) (*Context, error) {
	c, err := s.access(ctx, id, a, false)
	if err != nil {
		return nil, err
	}
	roles := map[string]string{c.OwnerID: "owner"}
	if c.ProjectID != nil {
		roles = map[string]string{}
		var p projects.Project
		if err = s.db.Collection("projects").FindOne(ctx, bson.M{"_id": *c.ProjectID}).Decode(&p); err != nil {
			return nil, err
		}
		roles[p.OwnerID] = "owner"
		cur, err := s.db.Collection("project_members").Find(ctx, bson.M{"project_id": *c.ProjectID})
		if err != nil {
			return nil, err
		}
		var members []projects.Membership
		err = cur.All(ctx, &members)
		cur.Close(ctx)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			if _, exists := roles[m.UserID]; !exists {
				roles[m.UserID] = m.Role
			}
		}
	}
	ids := []string{}
	for id := range roles {
		ids = append(ids, id)
	}
	// Administrators may participate without project membership, but never expose
	// the complete user directory to an ordinary case member.
	f := bson.M{"status": "active", "_id": bson.M{"$in": ids}}
	if a.Admin {
		f = bson.M{"status": "active", "$or": bson.A{bson.M{"_id": bson.M{"$in": ids}}, bson.M{"role": "admin"}}}
	}
	cur, err := s.db.Collection("users").Find(ctx, f, options.Find().SetSort(bson.D{{Key: "first_name", Value: 1}, {Key: "_id", Value: 1}}))
	if err != nil {
		return nil, err
	}
	var us []users.User
	err = cur.All(ctx, &us)
	cur.Close(ctx)
	if err != nil {
		return nil, err
	}
	out := &Context{Participants: []Participant{}, CanWrite: s.cases.CanWrite(ctx, id, a.ID, a.Clearance, a.Admin) == nil, CanReview: a.Admin || roles[a.ID] == "owner" || roles[a.ID] == "reviewer"}
	for _, u := range us {
		if !classification.CanRead(u.ClearanceLevel, c.Classification) && u.Role != "admin" {
			continue
		}
		role := roles[u.ID]
		if u.Role == "admin" {
			role = "admin"
		}
		name := strings.TrimSpace(u.FirstName + " " + u.LastName)
		if name == "" {
			name = u.Email
		}
		out.Participants = append(out.Participants, Participant{u.ID, name, role})
	}
	return out, nil
}
func (s *Service) Evidence(ctx context.Context, id string, a Actor) ([]Evidence, error) {
	if _, err := s.access(ctx, id, a, false); err != nil {
		return nil, err
	}
	cur, err := s.db.Collection("case_evidence").Find(ctx, scoped(id, a), options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	out := []Evidence{}
	err = cur.All(ctx, &out)
	return out, err
}
func (s *Service) AddEvidence(ctx context.Context, id string, a Actor, in EvidenceInput) (*Evidence, error) {
	c, err := s.access(ctx, id, a, true)
	if err != nil {
		return nil, err
	}
	if !validText(in.Title, 200) || !validText(in.Source, 2000) || !validText(in.Conclusion, 8000) || len(in.AttachmentIDs) > 20 {
		return nil, ErrInvalid
	}
	if in.Reliability != "unassessed" && in.Reliability != "low" && in.Reliability != "medium" && in.Reliability != "high" {
		return nil, ErrInvalid
	}
	if in.Assessment != "observation" && in.Assessment != "inference" && in.Assessment != "disputed" {
		return nil, ErrInvalid
	}
	e := &Evidence{ID: uuid.NewString(), CaseID: id, Title: strings.TrimSpace(in.Title), Source: strings.TrimSpace(in.Source), Conclusion: strings.TrimSpace(in.Conclusion), Reliability: in.Reliability, Assessment: in.Assessment, Classification: c.Classification, Files: []FileReference{}, CreatedBy: a.ID, CreatedAt: time.Now().UTC()}
	if err := s.validateClaims(ctx, id, a, in.Claims, &e.Classification); err != nil {
		return nil, err
	}
	e.Claims = in.Claims
	for _, fid := range unique(in.AttachmentIDs) {
		f, err := s.files.Get(ctx, attachments.SubjectCase, id, fid)
		if err != nil {
			return nil, err
		}
		e.Files = append(e.Files, FileReference{f.ID, f.Filename, f.SHA256})
	}
	e.SnapshotSHA256 = evidenceChecksum(*e)
	_, err = s.db.Collection("case_evidence").InsertOne(ctx, e)
	return e, err
}
func (s *Service) Comments(ctx context.Context, id string, a Actor) ([]Comment, error) {
	if _, err := s.access(ctx, id, a, false); err != nil {
		return nil, err
	}
	cur, err := s.db.Collection("case_comments").Find(ctx, scoped(id, a), options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	out := []Comment{}
	err = cur.All(ctx, &out)
	return out, err
}
func (s *Service) AddComment(ctx context.Context, id string, a Actor, in CommentInput) (*Comment, error) {
	c, err := s.access(ctx, id, a, true)
	if err != nil {
		return nil, err
	}
	if !validText(in.Body, 8000) || len(in.MentionIDs) > 20 {
		return nil, ErrInvalid
	}
	context, err := s.Context(ctx, id, a)
	if err != nil {
		return nil, err
	}
	people := map[string]Participant{}
	for _, p := range context.Participants {
		people[p.ID] = p
	}
	author, ok := people[a.ID]
	if !ok {
		return nil, ErrForbidden
	}
	item := &Comment{ID: uuid.NewString(), CaseID: id, Body: strings.TrimSpace(in.Body), Mentions: []Participant{}, Author: author, Classification: c.Classification, CreatedAt: time.Now().UTC()}
	for _, uid := range unique(in.MentionIDs) {
		p, ok := people[uid]
		if !ok {
			return nil, ErrInvalid
		}
		item.Mentions = append(item.Mentions, p)
	}
	_, err = s.db.Collection("case_comments").InsertOne(ctx, item)
	// The reminder worker also retries mention delivery; a notification write
	// failure must not cause a successfully saved comment to be posted twice.
	if err == nil {
		if e := s.deliverMentions(ctx, *item); e != nil {
			s.log.Warn("mention delivery deferred", zap.Error(e))
		}
	}
	return item, err
}
func (s *Service) Reports(ctx context.Context, id string, a Actor) ([]Report, error) {
	if _, err := s.access(ctx, id, a, false); err != nil {
		return nil, err
	}
	cur, err := s.db.Collection("case_report_versions").Find(ctx, scoped(id, a), options.Find().SetSort(bson.D{{Key: "version", Value: -1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	out := []Report{}
	err = cur.All(ctx, &out)
	return out, err
}
func (s *Service) Report(ctx context.Context, id, rid string, a Actor) (*Report, error) {
	if _, err := s.access(ctx, id, a, false); err != nil {
		return nil, err
	}
	f := scoped(id, a)
	f["_id"] = rid
	r := &Report{}
	err := s.db.Collection("case_report_versions").FindOne(ctx, f).Decode(r)
	return r, err
}
func (s *Service) AddReport(ctx context.Context, id string, a Actor, in ReportInput) (*Report, error) {
	c, err := s.access(ctx, id, a, true)
	if err != nil {
		return nil, err
	}
	if !validText(in.Summary, 16000) || len(in.EvidenceIDs) > 100 {
		return nil, ErrInvalid
	}
	r := &Report{ID: uuid.NewString(), CaseID: id, Title: c.Title, Summary: strings.TrimSpace(in.Summary), Classification: c.Classification, Status: "draft", CreatedBy: a.ID, CreatedAt: time.Now().UTC(), Evidence: []Evidence{}}
	for _, eid := range unique(in.EvidenceIDs) {
		f := scoped(id, a)
		f["_id"] = eid
		var e Evidence
		if err = s.db.Collection("case_evidence").FindOne(ctx, f).Decode(&e); err != nil {
			return nil, err
		}
		r.Evidence = append(r.Evidence, e)
		el, _ := classification.RequiredLevel(e.Classification)
		rl, _ := classification.RequiredLevel(r.Classification)
		if el > rl {
			r.Classification = e.Classification
		}
	}
	var counter struct {
		Version int `bson:"version"`
	}
	err = s.db.Collection("workspace_counters").FindOneAndUpdate(ctx, bson.M{"_id": "report:" + id}, bson.M{"$inc": bson.M{"version": 1}}, options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After)).Decode(&counter)
	if err != nil {
		return nil, err
	}
	r.Version = counter.Version
	// Hash the immutable content only; approval metadata is recorded separately.
	r.SHA256, err = reportChecksum(*r)
	if err != nil {
		return nil, err
	}
	_, err = s.db.Collection("case_report_versions").InsertOne(ctx, r)
	return r, err
}
func (s *Service) ReviewReport(ctx context.Context, id, rid string, a Actor, in ReviewInput) (*Report, error) {
	r, err := s.Report(ctx, id, rid, a)
	if err != nil {
		return nil, err
	}
	info, err := s.Context(ctx, id, a)
	if err != nil {
		return nil, err
	}
	if !info.CanReview || r.CreatedBy == a.ID {
		return nil, ErrForbidden
	}
	if (in.Decision != "approved" && in.Decision != "changes_requested") || len([]rune(in.Comment)) > 2000 || (in.Decision == "changes_requested" && !validText(in.Comment, 2000)) {
		return nil, ErrInvalid
	}
	now := time.Now().UTC()
	result, err := s.db.Collection("case_report_versions").UpdateOne(ctx, bson.M{"_id": rid, "case_id": id, "status": "draft"}, bson.M{"$set": bson.M{"status": in.Decision, "reviewed_by": a.ID, "reviewed_at": now, "review_comment": strings.TrimSpace(in.Comment)}})
	if err != nil {
		return nil, err
	}
	if result.MatchedCount == 0 {
		return nil, ErrConflict
	}
	return s.Report(ctx, id, rid, a)
}
func (s *Service) Preferences(ctx context.Context, a Actor) (*Preferences, error) {
	p := &Preferences{UserID: a.ID, Widgets: []string{"stats", "cases", "alerts", "patterns", "tools"}, PinnedProjectIDs: []string{}}
	err := s.db.Collection("workspace_preferences").FindOne(ctx, bson.M{"_id": a.ID}).Decode(p)
	if errors.Is(err, mongo.ErrNoDocuments) {
		err = nil
	}
	return p, err
}
func (s *Service) SavePreferences(ctx context.Context, a Actor, p Preferences) (*Preferences, error) {
	allowed := map[string]bool{"stats": true, "cases": true, "alerts": true, "patterns": true, "tools": true}
	if len(p.Widgets) > 5 || len(p.PinnedProjectIDs) > 20 {
		return nil, ErrInvalid
	}
	for _, w := range p.Widgets {
		if !allowed[w] {
			return nil, ErrInvalid
		}
	}
	svc := projects.NewService(s.db, s.log)
	for _, id := range p.PinnedProjectIDs {
		if _, err := svc.Get(ctx, id, a.ID, a.Admin); err != nil {
			return nil, err
		}
	}
	p.UserID = a.ID
	p.Widgets = unique(p.Widgets)
	p.PinnedProjectIDs = unique(p.PinnedProjectIDs)
	_, err := s.db.Collection("workspace_preferences").ReplaceOne(ctx, bson.M{"_id": a.ID}, p, options.Replace().SetUpsert(true))
	return &p, err
}
