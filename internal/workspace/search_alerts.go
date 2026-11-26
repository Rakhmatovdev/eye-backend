package workspace

import (
	"context"
	"errors"
	"time"

	"intelligence-platform/internal/accesscontrol"
	"intelligence-platform/internal/entities"
	"intelligence-platform/internal/savedsearch"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

func (s *Service) sweepSearchAlerts(ctx context.Context, now time.Time) error {
	cur, err := s.db.Collection("saved_searches").Find(ctx, bson.M{"alerts_enabled": true}, options.Find().SetSort(bson.D{{Key: "last_checked_at", Value: 1}, {Key: "_id", Value: 1}}).SetLimit(100))
	if err != nil {
		return err
	}
	defer cur.Close(ctx)
	entitySvc := entities.NewService(s.db, s.log)
	for cur.Next(ctx) {
		var search savedsearch.SavedSearch
		if err = cur.Decode(&search); err != nil {
			return err
		}
		a, err := s.recipient(ctx, search.UserID)
		if errors.Is(err, mongo.ErrNoDocuments) {
			if err = s.searchCheckpoint(ctx, search, now, ""); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if !a.Admin {
			allowed, err := accesscontrol.NewRBACService(s.db, s.log).HasPermission(ctx, a.ID, "entities", "read")
			if err != nil {
				return err
			}
			if !allowed {
				if err = s.searchCheckpoint(ctx, search, now, ""); err != nil {
					return err
				}
				continue
			}
		}
		matches, err := entitySvc.NewSearchMatches(ctx, search.Query, search.Type, search.Classification, a.Clearance, a.Admin, search.LastCheckedAt, search.LastEntityID, now)
		if err != nil {
			return err
		}
		for _, entity := range matches {
			n := Notification{ID: notificationID("search_match", search.ID, entity.ID), UserID: search.UserID, SearchID: search.ID, SubjectID: entity.ID, Kind: "search_match", Title: search.Name, Classification: entity.Classification, CreatedAt: now}
			_, err = s.db.Collection("workspace_notifications").UpdateOne(ctx, bson.M{"_id": n.ID}, bson.M{"$setOnInsert": n}, options.Update().SetUpsert(true))
			if err != nil && !mongo.IsDuplicateKeyError(err) {
				return err
			}
		}
		checkpoint, lastID := now, ""
		if len(matches) == 100 {
			last := matches[len(matches)-1]
			checkpoint, lastID = last.CreatedAt, last.ID
		}
		err = s.searchCheckpoint(ctx, search, checkpoint, lastID)
		if err != nil {
			return err
		}
	}
	return cur.Err()
}

func (s *Service) searchCheckpoint(ctx context.Context, search savedsearch.SavedSearch, at time.Time, id string) error {
	_, err := s.db.Collection("saved_searches").UpdateOne(ctx, bson.M{"_id": search.ID, "alerts_enabled": true, "updated_at": search.UpdatedAt, "last_checked_at": search.LastCheckedAt, "last_entity_id": search.LastEntityID}, bson.M{"$set": bson.M{"last_checked_at": at, "last_entity_id": id}})
	return err
}

func (s *Service) activeSearchNotification(ctx context.Context, n Notification, a Actor) (bool, error) {
	if !a.Admin {
		allowed, err := accesscontrol.NewRBACService(s.db, s.log).HasPermission(ctx, a.ID, "entities", "read")
		if err != nil || !allowed {
			return false, err
		}
	}
	var search savedsearch.SavedSearch
	err := s.db.Collection("saved_searches").FindOne(ctx, bson.M{"_id": n.SearchID, "user_id": a.ID, "alerts_enabled": true}).Decode(&search)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return entities.NewService(s.db, s.log).MatchesSearch(ctx, n.SubjectID, search.Query, search.Type, search.Classification, a.Clearance, a.Admin)
}
