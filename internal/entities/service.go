package entities

import (
	"context"
	"time"

	"intelligence-platform/internal/attachments"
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

func (s *Service) entities() *mongo.Collection      { return s.db.Collection("entities") }
func (s *Service) relationships() *mongo.Collection { return s.db.Collection("relationships") }
func (s *Service) caseEntities() *mongo.Collection  { return s.db.Collection("case_entities") }

// nestedValueMaxDepth bounds how many levels of array/object nesting
// stringifyValueExpr unrolls — see searchEntities for why this is a static,
// finite unroll rather than a real recursive aggregation operator.
const nestedValueMaxDepth = 3

// stringifyValueExpr builds a Mongo aggregation expression that reduces the
// value at ref (an aggregation field-path/variable reference, e.g. "$$kv.v")
// to a single searchable string:
//   - a plain scalar is $convert'ed to string (falling back to "" on
//     error/null, e.g. for a literal null property value);
//   - an array has each element stringified (recursively, one depth level
//     consumed) and space-joined;
//   - an object has each of its values stringified (recursively) and
//     space-joined, via $objectToArray to enumerate them.
//
// depth is decremented on every recursive call and stops unrolling at 0,
// falling back to the scalar conversion — this is what keeps the generated
// expression finite instead of trying to model arbitrary recursion, which
// MongoDB's aggregation language has no primitive for short of $function.
func stringifyValueExpr(ref interface{}, depth int) bson.M {
	scalar := bson.M{"$convert": bson.M{
		"input":   ref,
		"to":      "string",
		"onError": "",
		"onNull":  "",
	}}
	if depth <= 0 {
		return scalar
	}

	joinReduce := func(input interface{}, elementRef string) bson.M {
		return bson.M{"$reduce": bson.M{
			"input":        input,
			"initialValue": "",
			"in": bson.M{"$concat": bson.A{
				"$$value",
				bson.M{"$cond": bson.A{bson.M{"$eq": bson.A{"$$value", ""}}, "", " "}},
				stringifyValueExpr(elementRef, depth-1),
			}},
		}}
	}

	return bson.M{"$switch": bson.M{
		"branches": bson.A{
			bson.M{"case": bson.M{"$isArray": ref}, "then": joinReduce(ref, "$$this")},
			bson.M{"case": bson.M{"$eq": bson.A{bson.M{"$type": ref}, "object"}}, "then": joinReduce(bson.M{"$objectToArray": ref}, "$$this.v")},
		},
		"default": scalar,
	}}
}

func (s *Service) CreateEntity(ctx context.Context, req CreateEntityRequest) (*Entity, error) {
	now := time.Now()
	e := &Entity{
		ID:             uuid.New().String(),
		Type:           req.Type,
		Properties:     req.Properties,
		Classification: req.Classification,
		SourceID:       req.SourceID,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if e.Properties == nil {
		e.Properties = map[string]interface{}{}
	}
	if _, err := s.entities().InsertOne(ctx, e); err != nil {
		return nil, err
	}
	return e, nil
}

func (s *Service) GetEntity(ctx context.Context, id string) (*Entity, error) {
	e := &Entity{}
	if err := s.entities().FindOne(ctx, bson.M{"_id": id}).Decode(e); err != nil {
		return nil, err
	}
	return e, nil
}

func (s *Service) CheckClearance(ctx context.Context, id string, clearance int, admin bool) error {
	if admin {
		return s.entities().FindOne(ctx, bson.M{"_id": id}).Err()
	}
	var row struct {
		Classification string `bson:"classification"`
	}
	if err := s.entities().FindOne(ctx, bson.M{"_id": id}).Decode(&row); err != nil {
		return err
	}
	if !classification.CanRead(clearance, row.Classification) {
		return mongo.ErrNoDocuments
	}
	return nil
}

// ListEntities returns entities matching the optional search/type filters. If
// pg is nil, pagination is not applied and every matching entity is returned
// (preserves pre-pagination behaviour for callers that don't send
// ?page=/&limit=). The returned int64 is the total match count (0 when pg is
// nil, since callers that skip pagination don't need it).
func (s *Service) ListEntities(ctx context.Context, search, entType string, pg *pagination.Params) ([]*Entity, int64, error) {
	return s.ListEntitiesFiltered(ctx, search, entType, "", pg)
}

// ListEntitiesFiltered shares filters between paginated search and exports.
func (s *Service) ListEntitiesFiltered(ctx context.Context, search, entType, classification string, pg *pagination.Params) ([]*Entity, int64, error) {
	filter := bson.M{}
	if classification != "" && classification != "all" {
		filter["classification"] = classification
	}
	if entType != "" && entType != "all" {
		filter["type"] = entType
	}
	return s.listWithFilter(ctx, filter, search, pg)
}

func (s *Service) ListEntitiesAccessible(ctx context.Context, search, entType, selectedClassification string, clearance int, admin bool, pg *pagination.Params) ([]*Entity, int64, error) {
	filter := bson.M{}
	if !admin {
		allowed := classification.AllowedLabels(clearance)
		if selectedClassification != "" && selectedClassification != "all" {
			found := false
			for _, label := range allowed {
				if label == selectedClassification {
					found = true
					break
				}
			}
			if !found {
				return []*Entity{}, 0, nil
			}
			filter["classification"] = selectedClassification
		} else {
			filter["classification"] = bson.M{"$in": allowed}
		}
	} else if selectedClassification != "" && selectedClassification != "all" {
		filter["classification"] = selectedClassification
	}
	if entType != "" && entType != "all" {
		filter["type"] = entType
	}
	return s.listWithFilter(ctx, filter, search, pg)
}

func (s *Service) listWithFilter(ctx context.Context, filter bson.M, search string, pg *pagination.Params) ([]*Entity, int64, error) {
	if search != "" {
		return s.searchEntities(ctx, filter, search, pg)
	}

	if pg == nil {
		cur, err := s.entities().Find(ctx, filter)
		if err != nil {
			return nil, 0, err
		}
		defer cur.Close(ctx)

		var all []*Entity
		if err := cur.All(ctx, &all); err != nil {
			return nil, 0, err
		}
		return all, 0, nil
	}

	total, err := s.entities().CountDocuments(ctx, filter)
	if err != nil {
		return nil, 0, err
	}
	opts := options.Find().SetSort(bson.D{{Key: "updated_at", Value: -1}, {Key: "_id", Value: 1}}).SetSkip(pg.Skip()).SetLimit(pg.Take())
	cur, err := s.entities().Find(ctx, filter, opts)
	if err != nil {
		return nil, 0, err
	}
	defer cur.Close(ctx)

	list := []*Entity{}
	if err := cur.All(ctx, &list); err != nil {
		return nil, 0, err
	}
	return list, total, nil
}

// UpdateEntity applies a partial update to an entity.
func (s *Service) UpdateEntity(ctx context.Context, id string, req UpdateEntityRequest) (*Entity, error) {
	set := bson.M{}
	if req.Type != nil {
		set["type"] = *req.Type
	}
	if req.Classification != nil {
		set["classification"] = *req.Classification
	}
	if req.Properties != nil {
		props := req.Properties
		if req.Label != nil {
			props["label"] = *req.Label
		}
		set["properties"] = props
	} else if req.Label != nil {
		set["properties.label"] = *req.Label
	}
	if len(set) == 0 {
		return s.GetEntity(ctx, id)
	}
	set["updated_at"] = time.Now()

	res, err := s.entities().UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$set": set})
	if err != nil {
		return nil, err
	}
	if res.MatchedCount == 0 {
		return nil, mongo.ErrNoDocuments
	}
	return s.GetEntity(ctx, id)
}

// DeleteEntity removes an entity along with every relationship it
// participates in (as either endpoint) and every case_items row referencing
// it, so no dangling references survive the delete.
func (s *Service) DeleteEntity(ctx context.Context, id string) error {
	res, err := s.entities().DeleteOne(ctx, bson.M{"_id": id})
	if err != nil {
		return err
	}
	if res.DeletedCount == 0 {
		return mongo.ErrNoDocuments
	}

	if _, err := s.relationships().DeleteMany(ctx, bson.M{
		"$or": bson.A{
			bson.M{"entity_id_from": id},
			bson.M{"entity_id_to": id},
		},
	}); err != nil {
		return err
	}

	if _, err := s.caseEntities().DeleteMany(ctx, bson.M{"entity_id": id}); err != nil {
		return err
	}

	if err := attachments.DeleteAllForSubject(ctx, s.db, attachments.SubjectEntity, id); err != nil {
		return err
	}

	return nil
}

// DeleteRelationship removes a single relationship by ID.
func (s *Service) DeleteRelationship(ctx context.Context, id string, clearance int, admin bool) error {
	var rel Relationship
	if err := s.relationships().FindOne(ctx, bson.M{"_id": id}).Decode(&rel); err != nil {
		return err
	}
	if err := s.CheckClearance(ctx, rel.EntityIDFrom, clearance, admin); err != nil {
		return err
	}
	if err := s.CheckClearance(ctx, rel.EntityIDTo, clearance, admin); err != nil {
		return err
	}
	res, err := s.relationships().DeleteOne(ctx, bson.M{"_id": id})
	if err != nil {
		return err
	}
	if res.DeletedCount == 0 {
		return mongo.ErrNoDocuments
	}
	return nil
}

// searchEntities implements the `search` query param as a real Mongo query
// (an aggregation pipeline) instead of loading every entity matching `filter`
// into the application and filtering in Go. It preserves the previous
// in-application semantics exactly: an entity matches when its `type` field
// or the stringified value of any key under its free-form `properties`
// sub-document contains the search term, case-insensitively. `properties` is
// arbitrary/schemaless BSON, so rather than requiring a known field name we
// use $objectToArray to enumerate its keys and $regexMatch each stringified
// value — the query-level equivalent of the old per-entity Go loop. The
// wildcard index on properties.$** (internal/seed/seed.go) lets Mongo use an
// index for the `type`-only and exact-property-path cases; the free-form
// per-value scan still requires examining each candidate document, same as
// any schemaless "search every field" query.
//
// Arrays of scalars (e.g. a `tags: ["a", "b"]` property) and nested
// sub-documents (an object-valued property, arrays of objects, or objects
// nested inside those) are all handled: stringifyValueExpr recurses into
// arrays and objects up to nestedValueMaxDepth levels, stringifying and
// space-joining every scalar it finds along the way, so a search term
// matching any leaf value — however deeply nested — matches the entity.
// The recursion is unrolled at query-build time in Go (not a MongoDB
// $function/server-side-JS call, which many Atlas tiers disable and which
// would add its own attack surface) into a fixed-depth, static aggregation
// expression — same tradeoff as any bounded-depth schemaless traversal.
//
// The search term is escaped with regexp.QuoteMeta before being used as a
// Mongo regex — same ReDoS-prevention pattern as the audit and users search
// (internal/audit/service.go, internal/users/service.go): a literal
// substring match, never a user-supplied regex.
func (s *Service) searchEntities(ctx context.Context, filter bson.M, search string, pg *pagination.Params) ([]*Entity, int64, error) {
	pipeline := entitySearchPipeline(filter, search)
	return s.runEntitySearch(ctx, pipeline, pg)
}

func entitySearchPipeline(filter bson.M, search string) bson.A {
	patterns := smartSearchPatterns(search)
	stringifyValue := stringifyValueExpr("$$kv.v", nestedValueMaxDepth)
	propertyMatches := bson.A{}
	typeMatches := bson.A{}
	for _, rx := range patterns {
		propertyMatches = append(propertyMatches, bson.M{"$regexMatch": bson.M{"input": stringifyValue, "regex": rx, "options": "i"}})
		typeMatches = append(typeMatches, bson.M{"type": bson.M{"$regex": rx, "$options": "i"}})
	}

	pipeline := bson.A{}
	if len(filter) > 0 {
		pipeline = append(pipeline, bson.M{"$match": filter})
	}
	pipeline = append(pipeline,
		// For each entity, collect the properties entries whose value
		// (stringified per stringifyValue above) contains the search term.
		bson.M{"$addFields": bson.M{
			"_prop_matches": bson.M{
				"$filter": bson.M{
					"input": bson.M{"$objectToArray": bson.M{"$ifNull": bson.A{"$properties", bson.M{}}}},
					"as":    "kv",
					"cond":  bson.M{"$or": propertyMatches},
				},
			},
		}},
		bson.M{"$match": bson.M{
			"$or": append(typeMatches, bson.M{"$expr": bson.M{"$gt": bson.A{bson.M{"$size": "$_prop_matches"}, 0}}}),
		}},
		bson.M{"$unset": "_prop_matches"},
	)
	return pipeline
}

func (s *Service) runEntitySearch(ctx context.Context, pipeline bson.A, pg *pagination.Params) ([]*Entity, int64, error) {

	if pg == nil {
		cur, err := s.entities().Aggregate(ctx, pipeline)
		if err != nil {
			return nil, 0, err
		}
		defer cur.Close(ctx)

		list := []*Entity{}
		if err := cur.All(ctx, &list); err != nil {
			return nil, 0, err
		}
		return list, 0, nil
	}

	facetPipeline := append(pipeline, bson.M{"$facet": bson.M{
		"data":  bson.A{bson.M{"$sort": bson.D{{Key: "updated_at", Value: -1}, {Key: "_id", Value: 1}}}, bson.M{"$skip": pg.Skip()}, bson.M{"$limit": pg.Take()}},
		"total": bson.A{bson.M{"$count": "count"}},
	}})

	cur, err := s.entities().Aggregate(ctx, facetPipeline)
	if err != nil {
		return nil, 0, err
	}
	defer cur.Close(ctx)

	var facetResult []struct {
		Data  []*Entity `bson:"data"`
		Total []struct {
			Count int64 `bson:"count"`
		} `bson:"total"`
	}
	if err := cur.All(ctx, &facetResult); err != nil {
		return nil, 0, err
	}
	if len(facetResult) == 0 {
		return []*Entity{}, 0, nil
	}

	res := facetResult[0]
	if res.Data == nil {
		res.Data = []*Entity{}
	}
	var total int64
	if len(res.Total) > 0 {
		total = res.Total[0].Count
	}
	return res.Data, total, nil
}

func (s *Service) CreateRelationship(ctx context.Context, req CreateRelationshipRequest) (*Relationship, error) {
	if req.EntityIDFrom == req.EntityIDTo || (req.Confidence != nil && (*req.Confidence < 0 || *req.Confidence > 1)) || len([]rune(req.EvidenceSource)) > 200 || len(req.EvidenceIDs) > 20 {
		return nil, ErrInvalidRelationshipEvidence
	}
	if req.ValidFrom != nil && req.ValidTo != nil && req.ValidTo.Before(*req.ValidFrom) {
		return nil, ErrInvalidRelationshipEvidence
	}
	for _, entityID := range []string{req.EntityIDFrom, req.EntityIDTo} {
		if err := s.entities().FindOne(ctx, bson.M{"_id": entityID}).Err(); err != nil {
			return nil, err
		}
	}
	r := &Relationship{
		ID:             uuid.New().String(),
		EntityIDFrom:   req.EntityIDFrom,
		EntityIDTo:     req.EntityIDTo,
		Type:           req.Type,
		EvidenceSource: req.EvidenceSource,
		EvidenceIDs:    req.EvidenceIDs,
		Confidence:     req.Confidence,
		ValidFrom:      req.ValidFrom,
		ValidTo:        req.ValidTo,
		Properties:     req.Properties,
		CreatedAt:      time.Now(),
	}
	if r.Properties == nil {
		r.Properties = map[string]interface{}{}
	}
	if _, err := s.relationships().InsertOne(ctx, r); err != nil {
		return nil, err
	}
	return r, nil
}

func (s *Service) Expand(ctx context.Context, nodeID string) ([]*Entity, []*Relationship, error) {
	return s.ExpandAccessible(ctx, nodeID, 5, true)
}

func (s *Service) ExpandAccessible(ctx context.Context, nodeID string, clearance int, admin bool) ([]*Entity, []*Relationship, error) {
	allowedIDs, err := s.accessibleEntityIDs(ctx, clearance, admin)
	if err != nil {
		return nil, nil, err
	}
	if !allowedIDs[nodeID] {
		return nil, nil, mongo.ErrNoDocuments
	}
	cur, err := s.relationships().Find(ctx, bson.M{
		"$or": bson.A{
			bson.M{"entity_id_from": nodeID},
			bson.M{"entity_id_to": nodeID},
		},
	})
	if err != nil {
		return nil, nil, err
	}
	defer cur.Close(ctx)

	var rels []*Relationship
	if err := cur.All(ctx, &rels); err != nil {
		return nil, nil, err
	}

	nodeIDs := map[string]bool{nodeID: true}
	visibleRels := make([]*Relationship, 0, len(rels))
	for _, r := range rels {
		if !allowedIDs[r.EntityIDFrom] || !allowedIDs[r.EntityIDTo] {
			continue
		}
		visibleRels = append(visibleRels, r)
		nodeIDs[r.EntityIDFrom] = true
		nodeIDs[r.EntityIDTo] = true
	}

	entities, err := s.entitiesByIDs(ctx, keys(nodeIDs))
	if err != nil {
		return nil, nil, err
	}
	return entities, visibleRels, nil
}

func (s *Service) FindPath(ctx context.Context, startID, endID string) ([]*Entity, []*Relationship, error) {
	return s.FindPathAccessible(ctx, startID, endID, 5, true)
}

func (s *Service) FindPathAccessible(ctx context.Context, startID, endID string, clearance int, admin bool) ([]*Entity, []*Relationship, error) {
	allowedIDs, err := s.accessibleEntityIDs(ctx, clearance, admin)
	if err != nil {
		return nil, nil, err
	}
	if !allowedIDs[startID] || !allowedIDs[endID] {
		return nil, nil, mongo.ErrNoDocuments
	}
	// Load the full relationship set and BFS over an undirected graph.
	cur, err := s.relationships().Find(ctx, bson.M{})
	if err != nil {
		return nil, nil, err
	}
	defer cur.Close(ctx)

	var allRels []*Relationship
	if err := cur.All(ctx, &allRels); err != nil {
		return nil, nil, err
	}
	visibleRels := make([]*Relationship, 0, len(allRels))
	for _, r := range allRels {
		if allowedIDs[r.EntityIDFrom] && allowedIDs[r.EntityIDTo] {
			visibleRels = append(visibleRels, r)
		}
	}
	allRels = visibleRels

	adj := map[string][]string{}
	for _, r := range allRels {
		adj[r.EntityIDFrom] = append(adj[r.EntityIDFrom], r.EntityIDTo)
		adj[r.EntityIDTo] = append(adj[r.EntityIDTo], r.EntityIDFrom)
	}

	// BFS with predecessor tracking (depth cap of 5 mirrors the old CTE).
	prev := map[string]string{startID: ""}
	depth := map[string]int{startID: 0}
	queue := []string{startID}
	found := startID == endID
	for len(queue) > 0 && !found {
		cur := queue[0]
		queue = queue[1:]
		if depth[cur] >= 5 {
			continue
		}
		for _, nb := range adj[cur] {
			if _, seen := prev[nb]; seen {
				continue
			}
			prev[nb] = cur
			depth[nb] = depth[cur] + 1
			if nb == endID {
				found = true
				break
			}
			queue = append(queue, nb)
		}
	}

	if _, ok := prev[endID]; !ok {
		return []*Entity{}, []*Relationship{}, nil
	}

	// Reconstruct the path start -> end.
	var path []string
	for at := endID; at != ""; at = prev[at] {
		path = append([]string{at}, path...)
		if at == startID {
			break
		}
	}
	pathSet := map[string]bool{}
	for _, id := range path {
		pathSet[id] = true
	}

	entities, err := s.entitiesByIDs(ctx, path)
	if err != nil {
		return nil, nil, err
	}

	// Relationships whose endpoints are both on the path.
	var rels []*Relationship
	for _, r := range allRels {
		if pathSet[r.EntityIDFrom] && pathSet[r.EntityIDTo] {
			rels = append(rels, r)
		}
	}
	return entities, rels, nil
}

func (s *Service) accessibleEntityIDs(ctx context.Context, clearance int, admin bool) (map[string]bool, error) {
	filter := bson.M{}
	if !admin {
		filter["classification"] = bson.M{"$in": classification.AllowedLabels(clearance)}
	}
	cur, err := s.entities().Find(ctx, filter, options.Find().SetProjection(bson.M{"_id": 1}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	var docs []struct {
		ID string `bson:"_id"`
	}
	if err := cur.All(ctx, &docs); err != nil {
		return nil, err
	}
	ids := make(map[string]bool, len(docs))
	for _, doc := range docs {
		ids[doc.ID] = true
	}
	return ids, nil
}

func (s *Service) entitiesByIDs(ctx context.Context, ids []string) ([]*Entity, error) {
	if len(ids) == 0 {
		return []*Entity{}, nil
	}
	cur, err := s.entities().Find(ctx, bson.M{"_id": bson.M{"$in": ids}})
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	var list []*Entity
	if err := cur.All(ctx, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
