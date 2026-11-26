package alerts

import (
	"context"
	"strings"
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

func (s *Service) watchlist() *mongo.Collection { return s.db.Collection("watchlist") }
func (s *Service) rules() *mongo.Collection     { return s.db.Collection("alert_rules") }
func (s *Service) alerts() *mongo.Collection    { return s.db.Collection("alerts") }
func (s *Service) entities() *mongo.Collection  { return s.db.Collection("entities") }

/* -------------------------------- Watchlist ------------------------------- */

func (s *Service) ListWatchlist(ctx context.Context) ([]*WatchlistEntry, error) {
	cur, err := s.watchlist().Find(ctx, bson.M{}, options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	list := []*WatchlistEntry{}
	if err := cur.All(ctx, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *Service) ListWatchlistAccessible(ctx context.Context, clearance int, admin bool) ([]*WatchlistEntry, error) {
	if admin {
		return s.ListWatchlist(ctx)
	}
	p := mongo.Pipeline{{{Key: "$lookup", Value: bson.M{"from": "entities", "localField": "entity_id", "foreignField": "_id", "as": "_entity"}}}, {{Key: "$unwind", Value: "$_entity"}}, {{Key: "$match", Value: bson.M{"_entity.classification": bson.M{"$in": classification.AllowedLabels(clearance)}}}}, {{Key: "$sort", Value: bson.D{{Key: "created_at", Value: -1}}}}, {{Key: "$limit", Value: 1000}}, {{Key: "$project", Value: bson.M{"_entity": 0}}}}
	cur, err := s.db.Collection("watchlist").Aggregate(ctx, p)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	list := []*WatchlistEntry{}
	err = cur.All(ctx, &list)
	return list, err
}

func (s *Service) AddWatchlistAccessible(ctx context.Context, req AddWatchlistRequest, createdBy string, clearance int, admin bool) (*WatchlistEntry, error) {
	var ent struct {
		Classification string `bson:"classification"`
	}
	err := s.entities().FindOne(ctx, bson.M{"_id": req.EntityID}).Decode(&ent)
	if err == mongo.ErrNoDocuments {
		return nil, ErrEntityNotFound
	}
	if err != nil {
		return nil, err
	}
	if !admin && !classification.CanRead(clearance, ent.Classification) {
		return nil, ErrEntityForbidden
	}
	return s.AddWatchlist(ctx, req, createdBy)
}

// AddWatchlist adds an entity to the watchlist, resolving its display label
// from the entity's properties at insert time. Dedupes on entity_id: a
// second attempt to watchlist the same entity returns ErrAlreadyWatchlisted
// (surfaced by the handler as 409 Conflict).
func (s *Service) AddWatchlist(ctx context.Context, req AddWatchlistRequest, createdBy string) (*WatchlistEntry, error) {
	var ent struct {
		Properties map[string]interface{} `bson:"properties"`
	}
	if err := s.entities().FindOne(ctx, bson.M{"_id": req.EntityID}).Decode(&ent); err != nil {
		if err == mongo.ErrNoDocuments {
			return nil, ErrEntityNotFound
		}
		return nil, err
	}

	label := resolveLabel(ent.Properties)
	if label == "" {
		label = req.EntityID
	}

	entry := &WatchlistEntry{
		ID:          uuid.New().String(),
		EntityID:    req.EntityID,
		EntityLabel: label,
		Note:        req.Note,
		CreatedBy:   createdBy,
		CreatedAt:   time.Now(),
	}
	if _, err := s.watchlist().InsertOne(ctx, entry); err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return nil, ErrAlreadyWatchlisted
		}
		return nil, err
	}
	return entry, nil
}

func (s *Service) DeleteWatchlist(ctx context.Context, id string) error {
	res, err := s.watchlist().DeleteOne(ctx, bson.M{"_id": id})
	if err != nil {
		return err
	}
	if res.DeletedCount == 0 {
		return mongo.ErrNoDocuments
	}
	return nil
}

func (s *Service) DeleteWatchlistOwned(ctx context.Context, id, owner string, admin bool) error {
	f := bson.M{"_id": id}
	if !admin {
		f["created_by"] = owner
	}
	res, err := s.watchlist().DeleteOne(ctx, f)
	if err != nil {
		return err
	}
	if res.DeletedCount == 0 {
		return ErrWatchlistNotFound
	}
	return nil
}

/* --------------------------------- Alerts --------------------------------- */

// ListAlerts returns a page of alerts, newest first, optionally filtered by
// acknowledged status and/or severity.
func (s *Service) ListAlerts(ctx context.Context, acknowledged *bool, severity string, pg pagination.Params) ([]*Alert, int64, error) {
	filter := bson.M{}
	if acknowledged != nil {
		filter["acknowledged"] = *acknowledged
	}
	if severity != "" {
		filter["severity"] = severity
	}

	total, err := s.alerts().CountDocuments(ctx, filter)
	if err != nil {
		return nil, 0, err
	}

	opts := options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}}).SetSkip(pg.Skip()).SetLimit(pg.Take())
	cur, err := s.alerts().Find(ctx, filter, opts)
	if err != nil {
		return nil, 0, err
	}
	defer cur.Close(ctx)

	list := []*Alert{}
	if err := cur.All(ctx, &list); err != nil {
		return nil, 0, err
	}
	for _, alert := range list {
		if alert.State == "" {
			if alert.Acknowledged {
				alert.State = "acknowledged"
			} else {
				alert.State = "new"
			}
		}
	}
	return list, total, nil
}

// ListAlertsAccessible conceals entity, threat, and detection alerts when the
// linked entity is above the caller's clearance. Unlinked alerts are admin-only.
func (s *Service) ListAlertsAccessible(ctx context.Context, ack *bool, severity string, pg pagination.Params, clearance int, admin bool) ([]*Alert, int64, error) {
	if admin {
		return s.ListAlerts(ctx, ack, severity, pg)
	}
	match := bson.M{}
	if ack != nil {
		match["acknowledged"] = *ack
	}
	if severity != "" {
		match["severity"] = severity
	}
	p := alertAccessPipeline(match, clearance)
	countPipe := append(mongo.Pipeline{}, p...)
	countPipe = append(countPipe, bson.D{{Key: "$count", Value: "n"}})
	cur, err := s.alerts().Aggregate(ctx, countPipe)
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
	p = append(p, bson.D{{Key: "$sort", Value: bson.D{{Key: "created_at", Value: -1}, {Key: "_id", Value: 1}}}}, bson.D{{Key: "$skip", Value: pg.Skip()}}, bson.D{{Key: "$limit", Value: pg.Take()}}, bson.D{{Key: "$unset", Value: bson.A{"_direct", "_threat", "_threat_entity", "_detection", "_detection_entity"}}})
	cur, err = s.alerts().Aggregate(ctx, p)
	if err != nil {
		return nil, 0, err
	}
	defer cur.Close(ctx)
	list := []*Alert{}
	err = cur.All(ctx, &list)
	return list, total, err
}

func alertAccessPipeline(match bson.M, clearance int) mongo.Pipeline {
	allowed := classification.AllowedLabels(clearance)
	readable := bson.A{bson.M{"_direct.classification": bson.M{"$in": allowed}}, bson.M{"_threat_entity.classification": bson.M{"$in": allowed}}, bson.M{"_detection_entity.classification": bson.M{"$in": allowed}}}
	requirements := bson.A{bson.M{"$or": readable}}
	for field, joined := range map[string]string{"entity_id": "_direct", "threat_id": "_threat_entity", "detection_id": "_detection_entity"} {
		requirements = append(requirements, bson.M{"$or": bson.A{bson.M{field: bson.M{"$in": bson.A{"", nil}}}, bson.M{joined + ".classification": bson.M{"$in": allowed}}}})
	}
	return mongo.Pipeline{
		bson.D{{Key: "$match", Value: match}},
		bson.D{{Key: "$lookup", Value: bson.M{"from": "entities", "localField": "entity_id", "foreignField": "_id", "as": "_direct"}}},
		bson.D{{Key: "$lookup", Value: bson.M{"from": "mil_threats", "localField": "threat_id", "foreignField": "_id", "as": "_threat"}}},
		bson.D{{Key: "$lookup", Value: bson.M{"from": "entities", "localField": "_threat.entity_id", "foreignField": "_id", "as": "_threat_entity"}}},
		bson.D{{Key: "$lookup", Value: bson.M{"from": "detections", "localField": "detection_id", "foreignField": "_id", "as": "_detection"}}},
		bson.D{{Key: "$lookup", Value: bson.M{"from": "entities", "localField": "_detection.entity_id", "foreignField": "_id", "as": "_detection_entity"}}},
		bson.D{{Key: "$match", Value: bson.M{"$and": requirements}}},
	}
}

func (s *Service) CanAccessAlert(ctx context.Context, id string, clearance int, admin bool) error {
	if admin {
		return nil
	}
	cur, err := s.alerts().Aggregate(ctx, alertAccessPipeline(bson.M{"_id": id}, clearance))
	if err != nil {
		return err
	}
	defer cur.Close(ctx)
	if cur.Next(ctx) {
		return nil
	}
	if err = cur.Err(); err != nil {
		return err
	}
	return ErrEntityForbidden
}

// AckAlert acknowledges an alert, recording who and when.
func (s *Service) AckAlert(ctx context.Context, id, ackBy, actorID string) (*Alert, error) {
	now := time.Now()
	res, err := s.alerts().UpdateOne(ctx, bson.M{"_id": id}, bson.M{
		"$set":  bson.M{"acknowledged": true, "ack_by": ackBy, "ack_at": now, "state": "acknowledged"},
		"$push": bson.M{"history": bson.M{"$each": bson.A{AlertHistoryItem{ActorID: actorID, Action: "acknowledged", At: now}}, "$slice": -100}},
	})
	if err != nil {
		return nil, err
	}
	if res.MatchedCount == 0 {
		return nil, mongo.ErrNoDocuments
	}

	a := &Alert{}
	if err := s.alerts().FindOne(ctx, bson.M{"_id": id}).Decode(a); err != nil {
		return nil, err
	}
	return a, nil
}

func nextAlertState(current, next, note string) error {
	if current == "" {
		current = "new"
	}
	allowed := map[string][]string{
		"new":            {"acknowledged", "investigating", "resolved", "false_positive"},
		"acknowledged":   {"new", "investigating", "resolved", "false_positive"},
		"investigating":  {"acknowledged", "resolved", "false_positive"},
		"resolved":       {"investigating"},
		"false_positive": {"investigating"},
	}
	found := false
	for _, value := range allowed[current] {
		if value == next {
			found = true
			break
		}
	}
	if !found || ((next == "resolved" || next == "false_positive" || current == "resolved" || current == "false_positive") && strings.TrimSpace(note) == "") {
		return ErrInvalidAlertState
	}
	return nil
}

func (s *Service) ChangeAlertState(ctx context.Context, id, actorID, state, note string) (*Alert, error) {
	a := &Alert{}
	if err := s.alerts().FindOne(ctx, bson.M{"_id": id}).Decode(a); err != nil {
		return nil, err
	}
	current := a.State
	if current == "" && a.Acknowledged {
		current = "acknowledged"
	}
	if err := nextAlertState(current, state, note); err != nil {
		return nil, err
	}
	now := time.Now()
	filter := bson.M{"_id": id}
	if a.State == "" {
		filter["$or"] = bson.A{bson.M{"state": bson.M{"$exists": false}}, bson.M{"state": ""}}
	} else {
		filter["state"] = a.State
	}
	set := bson.M{"state": state, "acknowledged": state != "new"}
	if state == "acknowledged" {
		set["ack_by"] = actorID
		set["ack_at"] = now
	}
	if state == "resolved" || state == "false_positive" {
		set["resolved_by"] = actorID
		set["resolved_at"] = now
		set["resolution_note"] = strings.TrimSpace(note)
	}
	if state == "investigating" {
		set["resolved_by"] = ""
		set["resolved_at"] = nil
		set["resolution_note"] = ""
	}
	if state == "new" {
		set["ack_by"] = ""
		set["ack_at"] = nil
	}
	result, err := s.alerts().UpdateOne(ctx, filter, bson.M{"$set": set, "$push": bson.M{"history": bson.M{"$each": bson.A{AlertHistoryItem{ActorID: actorID, Action: "state:" + state, Note: strings.TrimSpace(note), At: now}}, "$slice": -100}}})
	if err != nil {
		return nil, err
	}
	if result.MatchedCount == 0 {
		return nil, ErrInvalidAlertState
	}
	return s.getAlert(ctx, id)
}

func (s *Service) AssignAlert(ctx context.Context, id, actorID, userID string) (*Alert, error) {
	if err := s.db.Collection("users").FindOne(ctx, bson.M{"_id": userID, "status": "active"}).Err(); err != nil {
		return nil, err
	}
	current := &Alert{}
	if err := s.alerts().FindOne(ctx, bson.M{"_id": id}).Decode(current); err != nil {
		return nil, err
	}
	if current.State == "resolved" || current.State == "false_positive" {
		return nil, ErrInvalidAlertState
	}
	now := time.Now()
	result, err := s.alerts().UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$set": bson.M{"assigned_to": userID}, "$push": bson.M{"history": bson.M{"$each": bson.A{AlertHistoryItem{ActorID: actorID, Action: "assigned:" + userID, At: now}}, "$slice": -100}}})
	if err != nil {
		return nil, err
	}
	if result.MatchedCount == 0 {
		return nil, mongo.ErrNoDocuments
	}
	return s.getAlert(ctx, id)
}

func (s *Service) getAlert(ctx context.Context, id string) (*Alert, error) {
	a := &Alert{}
	if err := s.alerts().FindOne(ctx, bson.M{"_id": id}).Decode(a); err != nil {
		return nil, err
	}
	if a.State == "" {
		if a.Acknowledged {
			a.State = "acknowledged"
		} else {
			a.State = "new"
		}
	}
	return a, nil
}

/* ------------------------------- Rule CRUD -------------------------------- */

func (s *Service) ListRules(ctx context.Context) ([]*AlertRule, error) {
	cur, err := s.rules().Find(ctx, bson.M{}, options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	list := []*AlertRule{}
	if err := cur.All(ctx, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *Service) CreateRule(ctx context.Context, req RuleRequest) (*AlertRule, error) {
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	rule := &AlertRule{
		ID:        "rule-" + uuid.New().String()[:8],
		Name:      req.Name,
		Type:      req.Type,
		Enabled:   enabled,
		Severity:  req.Severity,
		Params:    req.Params,
		CreatedAt: time.Now(),
	}
	if rule.Params == nil {
		rule.Params = map[string]interface{}{}
	}
	if _, err := s.rules().InsertOne(ctx, rule); err != nil {
		return nil, err
	}
	return rule, nil
}

func (s *Service) UpdateRule(ctx context.Context, id string, req RuleRequest) (*AlertRule, error) {
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	params := req.Params
	if params == nil {
		params = map[string]interface{}{}
	}
	set := bson.M{
		"name":     req.Name,
		"type":     req.Type,
		"enabled":  enabled,
		"severity": req.Severity,
		"params":   params,
	}
	res, err := s.rules().UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$set": set})
	if err != nil {
		return nil, err
	}
	if res.MatchedCount == 0 {
		return nil, mongo.ErrNoDocuments
	}

	rule := &AlertRule{}
	if err := s.rules().FindOne(ctx, bson.M{"_id": id}).Decode(rule); err != nil {
		return nil, err
	}
	return rule, nil
}

func (s *Service) DeleteRule(ctx context.Context, id string) error {
	res, err := s.rules().DeleteOne(ctx, bson.M{"_id": id})
	if err != nil {
		return err
	}
	if res.DeletedCount == 0 {
		return mongo.ErrNoDocuments
	}
	return nil
}

// EnsureIndexes creates the unique indexes the watchlist/alerts collections
// rely on: one entity may only appear once on the watchlist, and the
// evaluator's (rule_id, subject_key) upsert dedupe relies on that pair being
// unique. Called from internal/seed on startup.
func EnsureIndexes(ctx context.Context, db *mongo.Database) error {
	if _, err := db.Collection("watchlist").Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "entity_id", Value: 1}},
		Options: options.Index().SetUnique(true),
	}); err != nil {
		return err
	}
	if _, err := db.Collection("alerts").Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "rule_id", Value: 1}, {Key: "subject_key", Value: 1}},
		Options: options.Index().SetUnique(true),
	}); err != nil {
		return err
	}
	return nil
}
