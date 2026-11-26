package entities

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/mongo/readconcern"
	"go.mongodb.org/mongo-driver/mongo/writeconcern"
)

var (
	ErrInvalidMerge  = errors.New("merge requires two distinct entities of the same type and explicit confirmation")
	ErrMergeConflict = errors.New("entity merge changed since it was created; undo refused to prevent data loss")
	ErrMergeTooLarge = errors.New("entity has too many linked records to merge in one safe transaction")
)

const maxMergeChanges = 200

type MergeRequest struct {
	ExpectedWinnerUpdatedAt *time.Time `json:"expected_winner_updated_at"`
	ExpectedLoserUpdatedAt  *time.Time `json:"expected_loser_updated_at"`
	LoserID                 string     `json:"loser_entity_id" binding:"required"`
	Reason                  string     `json:"reason" binding:"required,max=2000"`
	Confirm                 bool       `json:"confirm"`
}
type UndoMergeRequest struct {
	Reason string `json:"reason" binding:"required,max=2000"`
}
type mergeChange struct {
	Collection string `bson:"collection"`
	Before     bson.M `bson:"before"`
	After      bson.M `bson:"after,omitempty"`
}
type mergeRecord struct {
	ID           string        `bson:"_id"`
	WinnerBefore bson.M        `bson:"winner_before"`
	WinnerAfter  bson.M        `bson:"winner_after"`
	Loser        bson.M        `bson:"loser"`
	Changes      []mergeChange `bson:"changes"`
	Reason       string        `bson:"reason"`
	ActorID      string        `bson:"actor_id"`
	CreatedAt    time.Time     `bson:"created_at"`
	UndoneAt     *time.Time    `bson:"undone_at,omitempty"`
	UndoneBy     string        `bson:"undone_by,omitempty"`
	UndoReason   string        `bson:"undo_reason,omitempty"`
}

type MergeResult struct {
	MergeID    string  `json:"merge_id"`
	Winner     *Entity `json:"winner"`
	LoserID    string  `json:"loser_entity_id"`
	Reassigned int     `json:"references_reassigned"`
	Removed    int     `json:"duplicate_or_self_references_removed"`
}

var mergeCollections = []string{"relationships", "case_entities", "attachments.files", "detections", "events", "alerts", "watchlist", "mil_threats", "sensors"}

// MergeEntity is intentionally admin-only at the route. The winner survives;
// the loser and every supported reference are archived and changed atomically.
func (s *Service) MergeEntity(ctx context.Context, winnerID string, req MergeRequest, actorID string) (*MergeResult, error) {
	if !req.Confirm || req.LoserID == "" || req.LoserID == winnerID || strings.TrimSpace(req.Reason) == "" {
		return nil, ErrInvalidMerge
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	session, err := s.db.Client().StartSession()
	if err != nil {
		return nil, err
	}
	defer session.EndSession(ctx)
	mergeID := uuid.NewString()
	now := time.Now().UTC()
	result := &MergeResult{MergeID: mergeID, LoserID: req.LoserID}
	_, err = session.WithTransaction(ctx, func(sc mongo.SessionContext) (interface{}, error) {
		result = &MergeResult{MergeID: mergeID, LoserID: req.LoserID}
		var winner, loser Entity
		winnerResult := s.entities().FindOne(sc, bson.M{"_id": winnerID})
		if err := winnerResult.Decode(&winner); err != nil {
			return nil, err
		}
		loserResult := s.entities().FindOne(sc, bson.M{"_id": req.LoserID})
		if err := loserResult.Decode(&loser); err != nil {
			return nil, err
		}
		var winnerBefore, loserBefore bson.M
		if err := winnerResult.Decode(&winnerBefore); err != nil {
			return nil, err
		}
		if err := loserResult.Decode(&loserBefore); err != nil {
			return nil, err
		}
		if winner.ID == loser.ID || winner.Type == "" || winner.Type != loser.Type {
			return nil, ErrInvalidMerge
		}
		if req.ExpectedWinnerUpdatedAt != nil && !winner.UpdatedAt.Equal(*req.ExpectedWinnerUpdatedAt) || req.ExpectedLoserUpdatedAt != nil && !loser.UpdatedAt.Equal(*req.ExpectedLoserUpdatedAt) {
			return nil, ErrMergeConflict
		}
		changes := []mergeChange{}
		for _, name := range mergeCollections {
			filter := bson.M{}
			if name == "relationships" {
				filter = bson.M{"$or": bson.A{bson.M{"entity_id_from": loser.ID}, bson.M{"entity_id_to": loser.ID}}}
			} else if name == "attachments.files" {
				filter = bson.M{"metadata.subject_type": "entity", "metadata.subject_id": loser.ID}
			} else {
				filter["entity_id"] = loser.ID
			}
			cur, e := s.db.Collection(name).Find(sc, filter, options.Find().SetLimit(maxMergeChanges+1))
			if e != nil {
				return nil, e
			}
			var docs []bson.M
			e = cur.All(sc, &docs)
			_ = cur.Close(sc)
			if e != nil {
				return nil, e
			}
			if len(docs) > maxMergeChanges-len(changes) {
				return nil, ErrMergeTooLarge
			}
			// Prepare exact pre/post images. Unique case links and watchlist
			// collisions are retained as reversible journal changes.
			for _, before := range docs {
				after := cloneDoc(before)
				remove := false
				switch name {
				case "relationships":
					from, _ := after["entity_id_from"].(string)
					to, _ := after["entity_id_to"].(string)
					if from == loser.ID {
						from = winner.ID
					}
					if to == loser.ID {
						to = winner.ID
					}
					if from == to {
						remove = true
					} else {
						after["entity_id_from"], after["entity_id_to"] = from, to
					}
				case "attachments.files":
					meta, ok := after["metadata"].(bson.M)
					if !ok {
						return nil, fmt.Errorf("invalid attachment metadata")
					}
					meta["subject_id"] = winner.ID
					after["metadata"] = meta
				default:
					if name == "case_entities" || name == "watchlist" {
						key := bson.M{"entity_id": winner.ID}
						if name == "case_entities" {
							key["case_id"] = before["case_id"]
						}
						var existing bson.M
						e := s.db.Collection(name).FindOne(sc, key).Decode(&existing)
						if e == nil {
							if name == "watchlist" {
								post := cloneDoc(existing)
								post["note"] = mergeNotes(asString(post["note"]), asString(before["note"]), req.LoserID)
								changes = append(changes, mergeChange{Collection: name, Before: existing, After: post})
							}
							remove = true
						} else if !errors.Is(e, mongo.ErrNoDocuments) {
							return nil, e
						}
					}
					if !remove {
						after["entity_id"] = winner.ID
					}
				}
				if remove {
					changes = append(changes, mergeChange{Collection: name, Before: before})
				} else {
					changes = append(changes, mergeChange{Collection: name, Before: before, After: after})
				}
			}
		}
		props := cloneMap(winner.Properties)
		if len(changes) > maxMergeChanges {
			return nil, ErrMergeTooLarge
		}
		for key, val := range loser.Properties {
			if blankValue(props[key]) {
				props[key] = val
			}
		}
		winnerAfter := cloneDoc(winnerBefore)
		winnerAfter["properties"], winnerAfter["classification"] = props, mostRestrictive(winner.Classification, loser.Classification)
		winnerAfter["source_id"], winnerAfter["updated_at"] = firstNonBlank(winner.SourceID, loser.SourceID), now
		record := mergeRecord{ID: mergeID, WinnerBefore: winnerBefore, WinnerAfter: winnerAfter, Loser: loserBefore, Changes: changes, Reason: strings.TrimSpace(req.Reason), ActorID: actorID, CreatedAt: now}
		if _, e := s.db.Collection("entity_merge_history").InsertOne(sc, record); e != nil {
			return nil, e
		}
		for _, change := range changes {
			col := s.db.Collection(change.Collection)
			if change.After == nil {
				res, e := col.DeleteOne(sc, bson.M{"_id": change.Before["_id"]})
				if e != nil {
					return nil, e
				}
				if res.DeletedCount != 1 {
					return nil, ErrMergeConflict
				}
			} else {
				res, e := col.ReplaceOne(sc, bson.M{"_id": change.Before["_id"]}, change.After)
				if e != nil {
					return nil, e
				}
				if res.MatchedCount != 1 {
					return nil, ErrMergeConflict
				}
			}
		}
		winnerRes, e := s.entities().ReplaceOne(sc, bson.M{"_id": winner.ID}, winnerAfter)
		if e != nil {
			return nil, e
		}
		if winnerRes.MatchedCount != 1 {
			return nil, ErrMergeConflict
		}
		loserRes, e := s.entities().DeleteOne(sc, bson.M{"_id": loser.ID})
		if e != nil {
			return nil, e
		}
		if loserRes.DeletedCount != 1 {
			return nil, ErrMergeConflict
		}
		result.Winner = &Entity{ID: winner.ID, Type: winner.Type, Properties: props, Classification: record.WinnerAfter["classification"].(string), SourceID: record.WinnerAfter["source_id"].(string), CreatedAt: winner.CreatedAt, UpdatedAt: now}
		for _, change := range changes {
			if change.After == nil {
				result.Removed++
			} else {
				result.Reassigned++
			}
		}
		return nil, nil
	}, options.Transaction().SetReadConcern(readconcern.Snapshot()).SetWriteConcern(writeconcern.Majority()))
	if err != nil {
		return nil, err
	}
	return result, nil
}

// UndoMerge restores every captured record only if none has changed since the
// merge. New references made to the surviving entity remain attached to it.
func (s *Service) UndoMerge(ctx context.Context, id, actorID, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return ErrInvalidMerge
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	session, err := s.db.Client().StartSession()
	if err != nil {
		return err
	}
	defer session.EndSession(ctx)
	_, err = session.WithTransaction(ctx, func(sc mongo.SessionContext) (interface{}, error) {
		var rec mergeRecord
		if err := s.db.Collection("entity_merge_history").FindOne(sc, bson.M{"_id": id, "undone_at": bson.M{"$exists": false}}).Decode(&rec); err != nil {
			return nil, err
		}
		var currentWinner bson.M
		if err := s.entities().FindOne(sc, bson.M{"_id": rec.WinnerAfter["_id"]}).Decode(&currentWinner); err != nil {
			return nil, ErrMergeConflict
		}
		if !sameDoc(currentWinner, rec.WinnerAfter) {
			return nil, ErrMergeConflict
		}
		if err := s.entities().FindOne(sc, bson.M{"_id": rec.Loser["_id"]}).Err(); err == nil {
			return nil, ErrMergeConflict
		} else if !errors.Is(err, mongo.ErrNoDocuments) {
			return nil, err
		}
		for _, change := range rec.Changes {
			var current bson.M
			err := s.db.Collection(change.Collection).FindOne(sc, bson.M{"_id": change.Before["_id"]}).Decode(&current)
			if change.After == nil {
				if !errors.Is(err, mongo.ErrNoDocuments) {
					return nil, ErrMergeConflict
				}
			} else if err != nil || !sameDoc(current, change.After) {
				return nil, ErrMergeConflict
			}
		}
		for _, change := range rec.Changes {
			col := s.db.Collection(change.Collection)
			if change.After == nil {
				if _, err := col.InsertOne(sc, change.Before); err != nil {
					return nil, err
				}
			} else {
				if _, err := col.ReplaceOne(sc, bson.M{"_id": change.Before["_id"]}, change.Before); err != nil {
					return nil, err
				}
			}
		}
		if _, err := s.entities().ReplaceOne(sc, bson.M{"_id": rec.WinnerAfter["_id"]}, rec.WinnerBefore); err != nil {
			return nil, err
		}
		if _, err := s.entities().InsertOne(sc, rec.Loser); err != nil {
			return nil, err
		}
		now := time.Now().UTC()
		_, err := s.db.Collection("entity_merge_history").UpdateOne(sc, bson.M{"_id": id, "undone_at": bson.M{"$exists": false}}, bson.M{"$set": bson.M{"undone_at": now, "undone_by": actorID, "undo_reason": strings.TrimSpace(reason)}})
		if err == nil {
			return nil, nil
		}
		return nil, err
	}, options.Transaction().SetReadConcern(readconcern.Snapshot()).SetWriteConcern(writeconcern.Majority()))
	return err
}

func entityDoc(e Entity) bson.M {
	return bson.M{"_id": e.ID, "type": e.Type, "properties": e.Properties, "classification": e.Classification, "source_id": e.SourceID, "created_at": e.CreatedAt, "updated_at": e.UpdatedAt}
}
func cloneDoc(in bson.M) bson.M {
	out := bson.M{}
	for k, v := range in {
		if child, ok := v.(bson.M); ok {
			out[k] = cloneDoc(child)
		} else {
			out[k] = v
		}
	}
	return out
}
func cloneMap(in map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{}
	for k, v := range in {
		out[k] = v
	}
	return out
}
func asString(v interface{}) string { s, _ := v.(string); return s }
func blankValue(v interface{}) bool { return v == nil || v == "" }
func firstNonBlank(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
func mergeNotes(a, b, id string) string {
	if strings.TrimSpace(b) == "" || a == b {
		return a
	}
	line := "Merged entity " + id + ": " + strings.TrimSpace(b)
	if strings.TrimSpace(a) == "" {
		return line
	}
	combined := []rune(a + "\n" + line)
	return string(combined[:min(len(combined), 10000)])
}
func mostRestrictive(a, b string) string {
	levels := map[string]int{"public": 0, "internal": 1, "confidential": 3, "secret": 5}
	if _, ok := levels[a]; !ok {
		return "secret"
	}
	if _, ok := levels[b]; !ok {
		return "secret"
	}
	if levels[b] > levels[a] {
		return b
	}
	return a
}
func sameDoc(a, b bson.M) bool {
	// Both snapshots were decoded from BSON. Map iteration/key order is not
	// data; array order, BSON numeric types and every field value still are.
	return reflect.DeepEqual(a, b)
}

type MergeHistoryEntry struct {
	ID         string     `json:"id"`
	WinnerID   string     `json:"winner_entity_id"`
	LoserID    string     `json:"loser_entity_id"`
	Reason     string     `json:"reason"`
	ActorID    string     `json:"actor_id"`
	CreatedAt  time.Time  `json:"created_at"`
	UndoneAt   *time.Time `json:"undone_at,omitempty"`
	UndoneBy   string     `json:"undone_by,omitempty"`
	UndoReason string     `json:"undo_reason,omitempty"`
}

func (s *Service) MergeHistory(ctx context.Context, limit int) ([]MergeHistoryEntry, error) {
	if limit < 1 || limit > 100 {
		limit = 50
	}
	cur, err := s.db.Collection("entity_merge_history").Find(ctx, bson.M{}, options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}}).SetLimit(int64(limit)))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	var rows []mergeRecord
	err = cur.All(ctx, &rows)
	out := make([]MergeHistoryEntry, 0, len(rows))
	for _, r := range rows {
		winner, _ := r.WinnerAfter["_id"].(string)
		loser, _ := r.Loser["_id"].(string)
		out = append(out, MergeHistoryEntry{ID: r.ID, WinnerID: winner, LoserID: loser, Reason: r.Reason, ActorID: r.ActorID, CreatedAt: r.CreatedAt, UndoneAt: r.UndoneAt, UndoneBy: r.UndoneBy, UndoReason: r.UndoReason})
	}
	return out, err
}

func EnsureMergeIndexes(ctx context.Context, db *mongo.Database) error {
	_, err := db.Collection("entity_merge_history").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "created_at", Value: -1}}})
	return err
}
