package workspace

import (
	"context"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"strconv"
)

type MatrixHistoryRow struct {
	ID             string            `json:"-" bson:"_id"`
	CaseID         string            `json:"-" bson:"case_id"`
	Classification string            `json:"-" bson:"classification"`
	Record         BriefMatrixRecord `json:"record" bson:"record"`
}
type MatrixHistory struct {
	Rows []MatrixHistoryRow `json:"rows"`
	Next int                `json:"next"`
}

func historyRow(r BriefMatrixRecord) MatrixHistoryRow {
	return MatrixHistoryRow{ID: digest([]any{r.ID, r.Version}), CaseID: r.CaseID, Classification: r.Classification, Record: r}
}
func (s *Service) saveMatrixHistory(ctx context.Context, record, current *BriefMatrixRecord, exists bool, a Actor) error {
	session, e := s.db.Client().StartSession()
	if e != nil {
		return e
	}
	defer session.EndSession(ctx)
	_, e = session.WithTransaction(ctx, func(sc mongo.SessionContext) (any, error) {
		lock, err := s.db.Collection("case_analytics_briefs").UpdateOne(sc, bson.M{"_id": record.PlanID, "case_id": record.CaseID, "revision": record.PlanRevision}, bson.M{"$inc": bson.M{"matrix_lock": 1}})
		if err != nil {
			return nil, err
		}
		if lock.MatchedCount != 1 {
			return nil, ErrConflict
		}
		if err = s.validateDependencies(sc, record, a); err != nil {
			return nil, err
		}
		col := s.db.Collection("case_brief_matrix")
		if !exists {
			if _, err := col.InsertOne(sc, record); err != nil {
				if mongo.IsDuplicateKeyError(err) {
					return nil, ErrConflict
				}
				return nil, err
			}
		} else {
			result, err := col.ReplaceOne(sc, bson.M{"_id": record.ID, "version": current.Version}, record)
			if err != nil {
				return nil, err
			}
			if result.MatchedCount != 1 {
				return nil, ErrConflict
			}
			// Retain the existing baseline at the first edit after this feature is installed.
			row := historyRow(*current)
			if _, err = s.db.Collection("case_matrix_history").UpdateOne(sc, bson.M{"_id": row.ID}, bson.M{"$setOnInsert": row}, options.Update().SetUpsert(true)); err != nil {
				return nil, err
			}
		}
		_, err = s.db.Collection("case_matrix_history").InsertOne(sc, historyRow(*record))
		return nil, err
	})
	return e
}
func (s *Service) MatrixHistory(ctx context.Context, id, planID, reqID string, a Actor, before int) (*MatrixHistory, error) {
	plan, e := s.brief(ctx, id, planID, a, false)
	if e != nil {
		return nil, e
	}
	if !knownRequirement(plan, reqID) || before < 0 {
		return nil, ErrInvalid
	}
	f := scoped(id, a)
	f["record.plan_id"] = planID
	f["record.plan_revision"] = plan.Revision
	f["record.requirement_id"] = reqID
	if before > 0 {
		f["record.version"] = bson.M{"$lt": before}
	}
	cur, e := s.db.Collection("case_matrix_history").Find(ctx, f, options.Find().SetSort(bson.D{{Key: "record.version", Value: -1}}).SetLimit(11))
	if e != nil {
		return nil, e
	}
	defer cur.Close(ctx)
	out := &MatrixHistory{Rows: []MatrixHistoryRow{}}
	if e = cur.All(ctx, &out.Rows); e != nil {
		return nil, e
	}
	if len(out.Rows) > 10 {
		out.Rows = out.Rows[:10]
		out.Next = out.Rows[9].Record.Version
	}
	// History retains text, but never exposes IDs of references that are hidden now.
	eids, tids := []string{}, []string{}
	for _, row := range out.Rows {
		eids = append(eids, row.Record.EvidenceIDs...)
		tids = append(tids, row.Record.TaskIDs...)
	}
	ef := scoped(id, a)
	ef["_id"] = bson.M{"$in": unique(eids)}
	ev, e := s.matrixReferences(ctx, "case_evidence", ef, 0)
	if e != nil {
		return nil, e
	}
	tasks, e := s.matrixReferences(ctx, "case_work_items", bson.M{"case_id": id, "_id": bson.M{"$in": unique(tids)}}, 0)
	if e != nil {
		return nil, e
	}
	em, tm := map[string]bool{}, map[string]bool{}
	for _, r := range ev {
		em[r.ID] = true
	}
	for _, r := range tasks {
		tm[r.ID] = true
	}
	for i := range out.Rows {
		r := &out.Rows[i].Record
		oldE, oldT := r.EvidenceIDs, r.TaskIDs
		r.EvidenceIDs = []string{}
		r.TaskIDs = []string{}
		for _, v := range oldE {
			if em[v] {
				r.EvidenceIDs = append(r.EvidenceIDs, v)
			}
		}
		for _, v := range oldT {
			if tm[v] {
				r.TaskIDs = append(r.TaskIDs, v)
			}
		}
	}
	return out, nil
}
func (h *Handler) MatrixHistory(c *gin.Context) {
	before, e := strconv.Atoi(c.DefaultQuery("before", "0"))
	if e != nil {
		result(c, nil, ErrInvalid)
		return
	}
	v, e := h.svc.MatrixHistory(c.Request.Context(), c.Param("id"), c.Param("briefId"), c.Param("requirementId"), actor(c), before)
	result(c, v, e)
}
