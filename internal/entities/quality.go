package entities

import (
	"context"
	"intelligence-platform/internal/classification"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

// QualityOverview is a live, read-only summary of common ontology hygiene
// issues. Duplicate groups are suggestions only and never trigger a merge.
type QualityOverview struct {
	CheckedAt                time.Time        `json:"checked_at"`
	StaleAfterDays           int              `json:"stale_after_days"`
	StaleEntities            int64            `json:"stale_entities"`
	OrphanRelationships      int64            `json:"orphan_relationships"`
	UnsourcedRelationships   int64            `json:"unsourced_relationships"`
	UnhashedAttachments      int64            `json:"unhashed_attachments"`
	DuplicateGroupsTruncated bool             `json:"duplicate_groups_truncated"`
	TotalEntities            int64            `json:"total_entities"`
	MissingIdentity          int64            `json:"missing_identity"`
	MissingSource            int64            `json:"missing_source"`
	MissingClassification    int64            `json:"missing_classification"`
	DuplicateGroups          []DuplicateGroup `json:"duplicate_groups"`
}

type DuplicateGroup struct {
	Type  string   `json:"type" bson:"_id.type"`
	Key   string   `json:"key" bson:"_id.key"`
	Count int64    `json:"count" bson:"count"`
	IDs   []string `json:"entity_ids" bson:"ids"`
}

func (s *Service) QualityOverview(ctx context.Context) (*QualityOverview, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	coll := s.entities()
	out := &QualityOverview{CheckedAt: time.Now().UTC(), StaleAfterDays: 90, DuplicateGroups: []DuplicateGroup{}}
	var err error
	if out.TotalEntities, err = coll.CountDocuments(ctx, bson.M{}); err != nil {
		return nil, err
	}
	if out.MissingIdentity, err = coll.CountDocuments(ctx, bson.M{"$expr": bson.M{"$and": bson.A{
		bson.M{"$eq": bson.A{qualityString("$properties.label"), ""}},
		bson.M{"$eq": bson.A{qualityString("$properties.name"), ""}},
	}}}); err != nil {
		return nil, err
	}
	if out.MissingSource, err = coll.CountDocuments(ctx, bson.M{"$expr": bson.M{"$eq": bson.A{qualityString("$source_id"), ""}}}); err != nil {
		return nil, err
	}
	if out.MissingClassification, err = coll.CountDocuments(ctx, bson.M{"$expr": bson.M{"$not": bson.A{bson.M{"$in": bson.A{"$classification", classification.AllowedLabels(5)}}}}}); err != nil {
		return nil, err
	}
	if err := s.qualityEvidenceCounts(ctx, out); err != nil {
		return nil, err
	}
	label, name := qualityString("$properties.label"), qualityString("$properties.name")
	identityKey := bson.M{"$toLower": bson.M{"$cond": bson.A{bson.M{"$ne": bson.A{label, ""}}, label, name}}}
	pipeline := mongo.Pipeline{
		bson.D{{Key: "$project", Value: bson.M{"_quality_key": identityKey, "type": qualityString("$type")}}},
		bson.D{{Key: "$match", Value: bson.M{"_quality_key": bson.M{"$ne": ""}, "type": bson.M{"$ne": ""}}}},
		bson.D{{Key: "$group", Value: bson.M{"_id": bson.M{"type": "$type", "key": "$_quality_key"}, "count": bson.M{"$sum": 1}, "ids": bson.M{"$topN": bson.M{"n": 10, "sortBy": bson.D{{Key: "_id", Value: 1}}, "output": "$_id"}}}}},
		bson.D{{Key: "$match", Value: bson.M{"count": bson.M{"$gt": 1}}}},
		bson.D{{Key: "$sort", Value: bson.D{{Key: "count", Value: -1}, {Key: "_id.type", Value: 1}, {Key: "_id.key", Value: 1}}}},
		bson.D{{Key: "$limit", Value: 101}},
	}
	cur, err := coll.Aggregate(ctx, pipeline)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	var raw []struct {
		ID struct {
			Type string `bson:"type"`
			Key  string `bson:"key"`
		} `bson:"_id"`
		Count int64    `bson:"count"`
		IDs   []string `bson:"ids"`
	}
	if err := cur.All(ctx, &raw); err != nil {
		return nil, err
	}
	out.DuplicateGroupsTruncated = len(raw) > 100
	if out.DuplicateGroupsTruncated {
		raw = raw[:100]
	}
	for _, g := range raw {
		out.DuplicateGroups = append(out.DuplicateGroups, DuplicateGroup{Type: g.ID.Type, Key: g.ID.Key, Count: g.Count, IDs: g.IDs})
	}
	return out, nil
}

// Non-string legacy properties are missing values, never query errors.
func qualityString(ref string) bson.M {
	return bson.M{"$trim": bson.M{"input": qualityRawString(ref)}}
}

func qualityRawString(ref string) bson.M {
	return bson.M{"$cond": bson.A{bson.M{"$eq": bson.A{bson.M{"$type": ref}, "string"}}, ref, ""}}
}

func (s *Service) qualityEvidenceCounts(ctx context.Context, out *QualityOverview) error {
	checks := []struct {
		collection string
		filter     bson.M
		target     *int64
	}{
		{"entities", bson.M{"$or": bson.A{
			bson.M{"updated_at": bson.M{"$lt": out.CheckedAt.AddDate(0, 0, -out.StaleAfterDays)}},
			bson.M{"$expr": bson.M{"$ne": bson.A{bson.M{"$type": "$updated_at"}, "date"}}},
		}}, &out.StaleEntities},
		{"relationships", bson.M{"$expr": bson.M{"$and": bson.A{
			bson.M{"$eq": bson.A{qualityString("$evidence_source"), ""}},
			bson.M{"$eq": bson.A{bson.M{"$size": bson.M{"$filter": bson.M{
				"input": bson.M{"$cond": bson.A{bson.M{"$isArray": "$evidence_ids"}, "$evidence_ids", bson.A{}}},
				"as":    "e", "cond": bson.M{"$ne": bson.A{qualityString("$$e"), ""}},
			}}}, 0}},
		}}}, &out.UnsourcedRelationships},
		{"attachments.files", bson.M{"$expr": bson.M{"$not": bson.A{bson.M{"$regexMatch": bson.M{"input": qualityRawString("$metadata.sha256"), "regex": "^[a-f0-9]{64}$"}}}}}, &out.UnhashedAttachments},
	}
	for _, check := range checks {
		count, err := s.db.Collection(check.collection).CountDocuments(ctx, check.filter)
		if err != nil {
			return err
		}
		*check.target = count
	}
	pipeline := mongo.Pipeline{}
	for _, endpoint := range []struct{ field, as string }{{"entity_id_from", "_from"}, {"entity_id_to", "_to"}} {
		pipeline = append(pipeline, bson.D{{Key: "$lookup", Value: bson.M{
			"from": "entities", "localField": endpoint.field, "foreignField": "_id", "as": endpoint.as,
			"pipeline": bson.A{bson.M{"$project": bson.M{"_id": 1}}},
		}}})
	}
	pipeline = append(pipeline,
		bson.D{{Key: "$match", Value: bson.M{"$or": bson.A{bson.M{"_from": bson.M{"$size": 0}}, bson.M{"_to": bson.M{"$size": 0}}}}}},
		bson.D{{Key: "$count", Value: "n"}},
	)
	cur, err := s.relationships().Aggregate(ctx, pipeline)
	if err != nil {
		return err
	}
	defer cur.Close(ctx)
	var counts []struct {
		N int64 `bson:"n"`
	}
	if err := cur.All(ctx, &counts); err != nil {
		return err
	}
	if len(counts) > 0 {
		out.OrphanRelationships = counts[0].N
	}
	return nil
}
