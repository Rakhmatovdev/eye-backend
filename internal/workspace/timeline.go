package workspace

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"intelligence-platform/internal/classification"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

type TimelineItem struct {
	ID        string    `json:"id" bson:"id"`
	Kind      string    `json:"kind" bson:"kind"`
	SubjectID string    `json:"subject_id" bson:"subject_id"`
	Title     string    `json:"title" bson:"title"`
	Source    string    `json:"source" bson:"source"`
	ActorID   string    `json:"actor_id" bson:"actor_id"`
	At        time.Time `json:"at" bson:"at"`
}
type CaseTimeline struct {
	Items []TimelineItem `json:"items" bson:"items"`
	Total int64          `json:"total"`
	Page  int            `json:"page"`
	Limit int            `json:"limit"`
}

func timelineProjection(kind, title, date, actor, source string) bson.D {
	return bson.D{{Key: "$project", Value: bson.M{"_id": 0, "id": bson.M{"$concat": bson.A{kind + ":", bson.M{"$toString": "$_id"}}}, "kind": bson.M{"$literal": kind}, "subject_id": bson.M{"$toString": "$_id"}, "title": title, "at": date, "actor_id": bson.M{"$ifNull": bson.A{actor, ""}}, "source": bson.M{"$ifNull": bson.A{source, ""}}}}}
}

// All sources are scoped before union, so pagination/counts cannot reveal
// another case or entities above the caller's clearance.
func (s *Service) Timeline(ctx context.Context, id string, a Actor, kind string, page, limit int) (*CaseTimeline, error) {
	if page < 1 || page > 100000 || limit < 1 || limit > 100 {
		return nil, ErrInvalid
	}
	allowedKinds := map[string]bool{"": true, "all": true, "case": true, "evidence": true, "comment": true, "report": true, "task": true, "file": true, "entity": true, "event": true}
	if !allowedKinds[kind] {
		return nil, ErrInvalid
	}
	if _, err := s.access(ctx, id, a, false); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	entityMatch := bson.M{}
	if !a.Admin {
		entityMatch["classification"] = bson.M{"$in": classification.AllowedLabels(a.Clearance)}
	}
	// Get only identifiers for entities currently linked to this case.
	links := mongo.Pipeline{
		{{Key: "$match", Value: bson.M{"case_id": id}}},
		{{Key: "$lookup", Value: bson.M{"from": "entities", "localField": "entity_id", "foreignField": "_id", "as": "entity"}}},
		{{Key: "$unwind", Value: "$entity"}},
	}
	if !a.Admin {
		links = append(links, bson.D{{Key: "$match", Value: bson.M{"entity.classification": entityMatch["classification"]}}})
	}
	links = append(links, bson.D{{Key: "$project", Value: bson.M{"_id": 0, "id": "$entity._id"}}})
	cur, err := s.db.Collection("case_entities").Aggregate(ctx, links)
	if err != nil {
		return nil, err
	}
	var linked []struct {
		ID string `bson:"id"`
	}
	err = cur.All(ctx, &linked)
	cur.Close(ctx)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for _, e := range linked {
		ids = append(ids, e.ID)
	}
	p := mongo.Pipeline{{{Key: "$match", Value: bson.M{"_id": id}}}, timelineProjection("case", "$title", "$created_at", "$owner_id", "")}
	add := func(collection string, match bson.M, projection bson.D) {
		p = append(p, bson.D{{Key: "$unionWith", Value: bson.M{"coll": collection, "pipeline": mongo.Pipeline{{{Key: "$match", Value: match}}, projection}}}})
	}
	add("case_evidence", scoped(id, a), timelineProjection("evidence", "$title", "$created_at", "$created_by", "$source"))
	add("case_comments", scoped(id, a), timelineProjection("comment", "$body", "$created_at", "$author.id", ""))
	add("case_report_versions", scoped(id, a), timelineProjection("report", "$title", "$created_at", "$created_by", "$sha256"))
	add("case_work_items", bson.M{"case_id": id}, timelineProjection("task", "$title", "$updated_at", "$created_by", "$status"))
	add("attachments.files", bson.M{"metadata.subject_type": "case", "metadata.subject_id": id}, timelineProjection("file", "$filename", "$uploadDate", "$metadata.uploaded_by", "$metadata.evidence_source"))
	add("entities", bson.M{"_id": bson.M{"$in": ids}}, timelineProjection("entity", "$type", "$updated_at", "", "$source_id"))
	add("events", bson.M{"entity_id": bson.M{"$in": ids}}, timelineProjection("event", "$title", "$timestamp", "", "$location"))
	if kind != "" && kind != "all" {
		p = append(p, bson.D{{Key: "$match", Value: bson.M{"kind": kind}}})
	}
	p = append(p, bson.D{{Key: "$facet", Value: bson.M{
		"items":  mongo.Pipeline{{{Key: "$sort", Value: bson.D{{Key: "at", Value: -1}, {Key: "id", Value: 1}}}}, {{Key: "$skip", Value: int64(page-1) * int64(limit)}}, {{Key: "$limit", Value: limit}}},
		"counts": mongo.Pipeline{{{Key: "$count", Value: "total"}}},
	}}})
	cur, err = s.db.Collection("cases").Aggregate(ctx, p)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	var rows []struct {
		Items  []TimelineItem `bson:"items"`
		Counts []struct {
			Total int64 `bson:"total"`
		} `bson:"counts"`
	}
	if err = cur.All(ctx, &rows); err != nil {
		return nil, err
	}
	out := &CaseTimeline{Items: []TimelineItem{}, Page: page, Limit: limit}
	if len(rows) > 0 {
		out.Items = rows[0].Items
		if len(rows[0].Counts) > 0 {
			out.Total = rows[0].Counts[0].Total
		}
	}
	return out, nil
}

func (h *Handler) Timeline(c *gin.Context) {
	page, e1 := strconv.Atoi(c.DefaultQuery("page", "1"))
	limit, e2 := strconv.Atoi(c.DefaultQuery("limit", "30"))
	if e1 != nil || e2 != nil {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid pagination"})
		return
	}
	v, e := h.svc.Timeline(c.Request.Context(), c.Param("id"), actor(c), c.Query("kind"), page, limit)
	result(c, v, e)
}
