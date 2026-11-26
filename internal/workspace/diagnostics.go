package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/classification"
)

type EvidenceClaim struct {
	EntityID  string     `json:"entity_id" bson:"entity_id"`
	Field     string     `json:"field" bson:"field"`
	Value     string     `json:"value" bson:"value"`
	ValidFrom *time.Time `json:"valid_from,omitempty" bson:"valid_from,omitempty"`
	ValidTo   *time.Time `json:"valid_to,omitempty" bson:"valid_to,omitempty"`
}

var claimField = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func (s *Service) validateClaims(ctx context.Context, id string, a Actor, claims []EvidenceClaim, label *string) error {
	if len(claims) > 20 {
		return ErrInvalid
	}
	if len(claims) == 0 {
		return nil
	}
	entities, err := s.cases.GetEntitiesAccessible(ctx, id, a.Clearance, a.Admin)
	if err != nil {
		return err
	}
	allowed := map[string]bool{}
	for _, e := range entities {
		allowed[e.ID] = true
		for _, claim := range claims {
			if claim.EntityID == e.ID {
				if _, ok := classification.RequiredLevel(e.Classification); !ok {
					return ErrInvalid
				}
				*label = higherClassification(*label, e.Classification)
			}
		}
	}
	seen := map[string]bool{}
	for i := range claims {
		c := &claims[i]
		c.Field = strings.ToLower(strings.TrimSpace(c.Field))
		c.Value = strings.TrimSpace(c.Value)
		if !allowed[c.EntityID] || !claimField.MatchString(c.Field) || !validText(c.Value, 2000) || seen[c.EntityID+":"+c.Field] {
			return ErrInvalid
		}
		if c.ValidFrom != nil {
			v := c.ValidFrom.UTC().Truncate(time.Millisecond)
			c.ValidFrom = &v
		}
		if c.ValidTo != nil {
			v := c.ValidTo.UTC().Truncate(time.Millisecond)
			c.ValidTo = &v
		}
		if c.ValidFrom != nil && c.ValidTo != nil && !c.ValidFrom.Before(*c.ValidTo) {
			return ErrInvalid
		}
		seen[c.EntityID+":"+c.Field] = true
	}
	return nil
}

type ConflictSide struct {
	EvidenceID string        `json:"evidence_id"`
	Title      string        `json:"title"`
	Source     string        `json:"source"`
	Claim      EvidenceClaim `json:"claim"`
}
type ClaimConflict struct {
	ID             string          `json:"id"`
	Fingerprint    string          `json:"fingerprint"`
	EntityID       string          `json:"entity_id"`
	Field          string          `json:"field"`
	Sides          [2]ConflictSide `json:"sides"`
	Status         string          `json:"status"`
	Reason         string          `json:"reason,omitempty"`
	ReviewedBy     string          `json:"reviewed_by,omitempty"`
	ReviewedAt     *time.Time      `json:"reviewed_at,omitempty"`
	classification string
}
type ConflictReview struct {
	ID             string    `json:"-" bson:"_id"`
	CaseID         string    `json:"-" bson:"case_id"`
	Fingerprint    string    `json:"fingerprint" bson:"fingerprint"`
	Status         string    `json:"status" bson:"status"`
	Reason         string    `json:"reason" bson:"reason"`
	ReviewedBy     string    `json:"reviewed_by" bson:"reviewed_by"`
	ReviewedAt     time.Time `json:"reviewed_at" bson:"reviewed_at"`
	Classification string    `json:"-" bson:"classification"`
}
type ConflictReviewInput struct {
	Fingerprint string `json:"fingerprint" binding:"required,len=64"`
	Status      string `json:"status" binding:"required,oneof=confirmed dismissed resolved"`
	Reason      string `json:"reason" binding:"required,max=2000"`
}
type ReadinessCheck struct {
	Key     string `json:"key"`
	Passed  bool   `json:"passed"`
	Missing int64  `json:"missing"`
	Tab     string `json:"tab"`
}
type CaseDiagnostics struct {
	UpdatedAt     time.Time        `json:"updated_at"`
	Description   string           `json:"description"`
	Score         int              `json:"score"`
	Checks        []ReadinessCheck `json:"checks"`
	Conflicts     []ClaimConflict  `json:"conflicts"`
	Truncated     bool             `json:"truncated"`
	EvidenceCount int64            `json:"evidence_count"`
	ClaimsCount   int              `json:"claims_count"`
}

func digest(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func normalizedClaim(v string) string { return strings.ToLower(strings.Join(strings.Fields(v), " ")) }
func claimOverlap(a, b EvidenceClaim) bool {
	return !(a.ValidTo != nil && b.ValidFrom != nil && !a.ValidTo.After(*b.ValidFrom) || b.ValidTo != nil && a.ValidFrom != nil && !b.ValidTo.After(*a.ValidFrom))
}
func detectConflicts(evidence []Evidence, allowed map[string]bool) ([]ClaimConflict, bool, int) {
	type entry struct {
		e Evidence
		c EvidenceClaim
	}
	groups := map[string][]entry{}
	count := 0
	truncated := false
	for _, e := range evidence {
		for _, c := range e.Claims {
			if !allowed[c.EntityID] {
				continue
			}
			if count >= 2000 {
				truncated = true
				continue
			}
			count++
			key := c.EntityID + ":" + c.Field
			groups[key] = append(groups[key], entry{e, c})
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []ClaimConflict{}
	for _, key := range keys {
		g := groups[key]
		sort.Slice(g, func(i, j int) bool { return g[i].e.ID < g[j].e.ID })
		for i := 0; i < len(g); i++ {
			for j := i + 1; j < len(g); j++ {
				l, r := g[i], g[j]
				if l.e.ID == r.e.ID || normalizedClaim(l.c.Value) == normalizedClaim(r.c.Value) || !claimOverlap(l.c, r.c) {
					continue
				}
				if len(out) >= 100 {
					return out, true, count
				}
				sides := [2]ConflictSide{{l.e.ID, l.e.Title, l.e.Source, l.c}, {r.e.ID, r.e.Title, r.e.Source, r.c}}
				cls := l.e.Classification
				cls = higherClassification(cls, r.e.Classification)
				out = append(out, ClaimConflict{ID: digest([]string{l.c.EntityID, l.c.Field, l.e.ID, r.e.ID}), Fingerprint: digest([]any{sides, evidenceChecksum(l.e), evidenceChecksum(r.e)}), EntityID: l.c.EntityID, Field: l.c.Field, Sides: sides, Status: "open", classification: cls})
			}
		}
	}
	return out, truncated, count
}
func (s *Service) Diagnostics(ctx context.Context, id string, a Actor) (*CaseDiagnostics, error) {
	c, err := s.access(ctx, id, a, false)
	if err != nil {
		return nil, err
	}
	entities, err := s.cases.GetEntitiesAccessible(ctx, id, a.Clearance, a.Admin)
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	for _, e := range entities {
		allowed[e.ID] = true
	}
	col := s.db.Collection("case_evidence")
	filter := scoped(id, a)
	total, err := col.CountDocuments(ctx, filter)
	if err != nil {
		return nil, err
	}
	cur, err := col.Find(ctx, filter, options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}, {Key: "_id", Value: 1}}).SetLimit(501))
	if err != nil {
		return nil, err
	}
	ev := []Evidence{}
	err = cur.All(ctx, &ev)
	cur.Close(ctx)
	if err != nil {
		return nil, err
	}
	truncated := len(ev) > 500
	if truncated {
		ev = ev[:500]
	}
	conflicts, cut, claimCount := detectConflicts(ev, allowed)
	out := &CaseDiagnostics{Checks: []ReadinessCheck{}, Conflicts: conflicts, Truncated: truncated || cut, EvidenceCount: total, ClaimsCount: claimCount}
	out.Description = c.Description
	out.UpdatedAt = c.UpdatedAt
	reviewFilter := scoped(id, a)
	ids := []string{}
	for _, v := range conflicts {
		ids = append(ids, id+":"+v.ID)
	}
	reviewFilter["_id"] = bson.M{"$in": ids}
	reviews, err := s.db.Collection("case_conflict_reviews").Find(ctx, reviewFilter, options.Find().SetProjection(bson.M{"history": 0}))
	if err != nil {
		return nil, err
	}
	defer reviews.Close(ctx)
	byID := map[string]ConflictReview{}
	for reviews.Next(ctx) {
		var r ConflictReview
		if err := reviews.Decode(&r); err != nil {
			return nil, err
		}
		byID[r.ID] = r
	}
	if err := reviews.Err(); err != nil {
		return nil, err
	}
	unresolved := int64(0)
	for i := range out.Conflicts {
		v := &out.Conflicts[i]
		r, ok := byID[id+":"+v.ID]
		if ok && r.Fingerprint == v.Fingerprint {
			v.Status = r.Status
			v.Reason = r.Reason
			v.ReviewedBy = r.ReviewedBy
			t := r.ReviewedAt
			v.ReviewedAt = &t
		}
		if v.Status == "open" || v.Status == "confirmed" {
			unresolved++
		}
	}
	add := func(key, tab string, passed bool, missing int64) {
		out.Checks = append(out.Checks, ReadinessCheck{key, passed, missing, tab})
	}
	add("description", "board", strings.TrimSpace(c.Description) != "", boolMissing(strings.TrimSpace(c.Description) == ""))
	add("entities", "canvas", len(entities) > 0, boolMissing(len(entities) == 0))
	add("evidence", "evidence", total > 0, boolMissing(total == 0))
	missingLinks := int64(0)
	for _, e := range ev {
		for _, claim := range e.Claims {
			if !allowed[claim.EntityID] {
				missingLinks++
			}
		}
	}
	add("claim_links", "evidence", !out.Truncated && missingLinks == 0, missingLinks)
	for _, rule := range []struct {
		key string
		f   bson.M
	}{{"sources", bson.M{"$or": bson.A{bson.M{"source": bson.M{"$exists": false}}, bson.M{"source": bson.M{"$regex": `^\s*$`}}}}}, {"assessment", bson.M{"$or": bson.A{bson.M{"reliability": bson.M{"$nin": bson.A{"low", "medium", "high"}}}, bson.M{"assessment": "disputed"}}}}, {"checksums", bson.M{"$or": bson.A{bson.M{"snapshot_sha256": bson.M{"$exists": false}}, bson.M{"snapshot_sha256": ""}}}}} {
		f := bson.M{"$and": bson.A{filter, rule.f}}
		n, e := col.CountDocuments(ctx, f)
		if e != nil {
			return nil, e
		}
		add(rule.key, "evidence", total > 0 && n == 0, n)
	}
	tasks := s.db.Collection("case_work_items")
	taskCount, err := tasks.CountDocuments(ctx, bson.M{"case_id": id})
	if err != nil {
		return nil, err
	}
	pending, err := tasks.CountDocuments(ctx, bson.M{"case_id": id, "status": bson.M{"$ne": "completed"}})
	if err != nil {
		return nil, err
	}
	add("tasks", "board", taskCount > 0 && pending == 0, pending)
	var report Report
	rf := scoped(id, a)
	rc, err := s.db.Collection("case_report_versions").Find(ctx, rf, options.Find().SetSort(bson.D{{Key: "version", Value: -1}}).SetLimit(1))
	if err != nil {
		return nil, err
	}
	exists := rc.Next(ctx)
	if exists {
		err = rc.Decode(&report)
	}
	if err == nil {
		err = rc.Err()
	}
	rc.Close(ctx)
	if err != nil {
		return nil, err
	}
	grounded := exists && strings.TrimSpace(report.Summary) != "" && len(report.Evidence) > 0
	add("report", "reports", grounded, boolMissing(!grounded))
	add("approval", "reports", exists && report.Status == "approved", boolMissing(!exists || report.Status != "approved"))
	add("conflicts", "diagnostics", !out.Truncated && unresolved == 0, unresolved)
	for _, check := range out.Checks {
		if check.Passed {
			out.Score++
		}
	}
	out.Score = out.Score * 100 / len(out.Checks)
	return out, nil
}
func boolMissing(v bool) int64 {
	if v {
		return 1
	}
	return 0
}
func (s *Service) ReviewConflict(ctx context.Context, id, cid string, a Actor, in ConflictReviewInput) (*ConflictReview, error) {
	c, err := s.access(ctx, id, a, true)
	if err != nil {
		return nil, err
	}
	w, err := s.Context(ctx, id, a)
	if err != nil {
		return nil, err
	}
	if !w.CanReview {
		return nil, ErrForbidden
	}
	if !validText(in.Reason, 2000) || (in.Status != "confirmed" && in.Status != "dismissed" && in.Status != "resolved") {
		return nil, ErrInvalid
	}
	d, err := s.Diagnostics(ctx, id, a)
	if err != nil {
		return nil, err
	}
	for _, v := range d.Conflicts {
		if v.ID != cid {
			continue
		}
		if v.Fingerprint != in.Fingerprint {
			return nil, ErrConflict
		}
		cls := v.classification
		cls = higherClassification(cls, c.Classification)
		r := &ConflictReview{ID: id + ":" + cid, CaseID: id, Fingerprint: in.Fingerprint, Status: in.Status, Reason: strings.TrimSpace(in.Reason), ReviewedBy: a.ID, ReviewedAt: time.Now().UTC(), Classification: cls}
		_, err = s.db.Collection("case_conflict_reviews").UpdateOne(ctx, bson.M{"_id": r.ID}, bson.M{"$set": bson.M{"case_id": id, "fingerprint": r.Fingerprint, "status": r.Status, "reason": r.Reason, "reviewed_by": r.ReviewedBy, "reviewed_at": r.ReviewedAt, "classification": r.Classification}, "$push": bson.M{"history": bson.M{"fingerprint": r.Fingerprint, "status": r.Status, "reason": r.Reason, "reviewed_by": r.ReviewedBy, "reviewed_at": r.ReviewedAt}}}, options.Update().SetUpsert(true))
		return r, err
	}
	return nil, ErrConflict
}
func higherClassification(a, b string) string {
	al, _ := classification.RequiredLevel(a)
	bl, _ := classification.RequiredLevel(b)
	if bl > al {
		return b
	}
	return a
}
func (h *Handler) Diagnostics(c *gin.Context) {
	v, e := h.svc.Diagnostics(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) ReviewConflict(c *gin.Context) {
	var in ConflictReviewInput
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.ReviewConflict(c.Request.Context(), c.Param("id"), c.Param("conflictId"), actor(c), in)
	result(c, v, e)
}
