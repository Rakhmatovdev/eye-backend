package workspace

import (
	"context"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

type BriefVersion struct {
	ID             string         `json:"key" bson:"_id"`
	CaseID         string         `json:"-" bson:"case_id"`
	PlanID         string         `json:"plan_id" bson:"plan_id"`
	Classification string         `json:"-" bson:"classification"`
	Plan           AnalyticsBrief `json:"plan" bson:"plan"`
}
type BriefVersions struct {
	Versions []BriefVersion `json:"versions"`
	Limited  bool           `json:"limited"`
}
type RequirementChange struct {
	Kind   string            `json:"kind"`
	Before *BriefRequirement `json:"before"`
	After  *BriefRequirement `json:"after"`
	Match  string            `json:"match"`
}
type BriefDiff struct {
	Before    BriefVersion        `json:"before"`
	After     BriefVersion        `json:"after"`
	Changes   []RequirementChange `json:"changes"`
	Unchanged int                 `json:"unchanged"`
	Algorithm string              `json:"algorithm"`
}

func versionOf(p AnalyticsBrief) BriefVersion {
	return BriefVersion{ID: digest([]any{p.ID, p.Revision}), CaseID: p.CaseID, PlanID: p.ID, Classification: p.Classification, Plan: p}
}
func (s *Service) archiveBrief(ctx context.Context, p AnalyticsBrief) error {
	v := versionOf(p)
	_, err := s.db.Collection("case_brief_versions").UpdateOne(ctx, bson.M{"_id": v.ID}, bson.M{"$setOnInsert": v}, options.Update().SetUpsert(true))
	return err
}
func (s *Service) BriefVersions(ctx context.Context, id string, a Actor) (*BriefVersions, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, e := s.access(ctx, id, a, false); e != nil {
		return nil, e
	}
	// Archive rows are returned only while their parent plan remains accessible.
	cur, e := s.db.Collection("case_analytics_briefs").Find(ctx, scoped(id, a), options.Find().SetSort(bson.D{{Key: "updated_at", Value: -1}, {Key: "_id", Value: 1}}).SetLimit(51))
	if e != nil {
		return nil, e
	}
	defer cur.Close(ctx)
	plans := []AnalyticsBrief{}
	if e = cur.All(ctx, &plans); e != nil {
		return nil, e
	}
	out := &BriefVersions{Versions: []BriefVersion{}, Limited: len(plans) > 50}
	if len(plans) > 50 {
		plans = plans[:50]
	}
	ids := []string{}
	seen := map[string]bool{}
	for _, p := range plans {
		v := versionOf(p)
		out.Versions = append(out.Versions, v)
		seen[v.ID] = true
		ids = append(ids, p.ID)
	}
	f := scoped(id, a)
	f["plan_id"] = bson.M{"$in": ids}
	cur, e = s.db.Collection("case_brief_versions").Find(ctx, f, options.Find().SetSort(bson.D{{Key: "plan.updated_at", Value: -1}, {Key: "_id", Value: 1}}).SetLimit(101))
	if e != nil {
		return nil, e
	}
	defer cur.Close(ctx)
	archived := []BriefVersion{}
	if e = cur.All(ctx, &archived); e != nil {
		return nil, e
	}
	if len(archived) > 100 {
		out.Limited = true
		archived = archived[:100]
	}
	for _, v := range archived {
		if !seen[v.ID] {
			out.Versions = append(out.Versions, v)
			seen[v.ID] = true
		}
	}
	sort.Slice(out.Versions, func(i, j int) bool {
		if out.Versions[i].Plan.UpdatedAt.Equal(out.Versions[j].Plan.UpdatedAt) {
			return out.Versions[i].ID < out.Versions[j].ID
		}
		return out.Versions[i].Plan.UpdatedAt.After(out.Versions[j].Plan.UpdatedAt)
	})
	return out, nil
}
func (s *Service) briefVersion(ctx context.Context, id, planID string, revision int, a Actor) (BriefVersion, error) {
	p, e := s.brief(ctx, id, planID, a, false)
	if e != nil {
		return BriefVersion{}, e
	}
	if p.Revision == revision {
		return versionOf(*p), nil
	}
	f := scoped(id, a)
	f["_id"] = digest([]any{planID, revision})
	var v BriefVersion
	e = s.db.Collection("case_brief_versions").FindOne(ctx, f).Decode(&v)
	return v, e
}

// Numbering and punctuation are ignored; ambiguous or weak matches stay added/removed.
var requirementNumber = regexp.MustCompile(`^\s*\d+[.)]\s+`)

func requirementText(text string) string {
	text = requirementNumber.ReplaceAllString(text, "")
	// Preserve mathematical, decimal, percentage, sign and identifier punctuation.
	// Only numbering, case and whitespace are presentation differences.
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune { return unicode.ToLower(r) }, text)), " ")
}
func textSimilarity(a, b string) float64 {
	aa, bb := map[string]bool{}, map[string]bool{}
	for _, v := range strings.Fields(a) {
		aa[v] = true
	}
	for _, v := range strings.Fields(b) {
		bb[v] = true
	}
	if len(aa) < 3 || len(bb) < 3 {
		return 0
	}
	both := 0
	for v := range aa {
		if bb[v] {
			both++
		}
	}
	return float64(both) / float64(len(aa)+len(bb)-both)
}
func sameMapping(a, b BriefRequirement) bool {
	return a.Metric == b.Metric && a.SourceID == b.SourceID && a.Operator == b.Operator && ((a.Target == nil && b.Target == nil) || (a.Target != nil && b.Target != nil && *a.Target == *b.Target))
}
func diffRequirements(before, after []BriefRequirement, samePlan bool) ([]RequirementChange, int) {
	used := map[int]bool{}
	matches := map[int]int{}
	methods := map[int]string{}
	for i, b := range before {
		for j, c := range after {
			if !used[j] && ((samePlan && b.ID == c.ID) || requirementText(b.Text) == requirementText(c.Text)) {
				matches[i] = j
				used[j] = true
				methods[i] = "exact"
				break
			}
		}
	}
	// Mutual unique best match, with a margin, avoids pairing repeated similar requirements.
	for i, b := range before {
		if _, ok := matches[i]; ok {
			continue
		}
		best, second, jj := 0., 0., -1
		for j, c := range after {
			if used[j] {
				continue
			}
			score := textSimilarity(requirementText(b.Text), requirementText(c.Text))
			if score > best {
				second = best
				best = score
				jj = j
			} else if score > second {
				second = score
			}
		}
		if jj < 0 || best < 0.65 || best-second < 0.1 {
			continue
		}
		ambiguous := false
		for k, other := range before {
			if k == i {
				continue
			}
			if _, ok := matches[k]; ok {
				continue
			}
			if textSimilarity(requirementText(other.Text), requirementText(after[jj].Text)) >= best-0.1 {
				ambiguous = true
			}
		}
		if !ambiguous {
			matches[i] = jj
			used[jj] = true
			methods[i] = "text_similarity"
		}
	}
	changes := []RequirementChange{}
	unchanged := 0
	for i, b := range before {
		b := b
		if j, ok := matches[i]; ok {
			c := after[j]
			if requirementText(b.Text) == requirementText(c.Text) && sameMapping(b, c) {
				unchanged++
			} else {
				changes = append(changes, RequirementChange{"changed", &b, &c, methods[i]})
			}
		} else {
			changes = append(changes, RequirementChange{"removed", &b, nil, ""})
		}
	}
	for j, c := range after {
		c := c
		if !used[j] {
			changes = append(changes, RequirementChange{"added", nil, &c, ""})
		}
	}
	return changes, unchanged
}
func (s *Service) CompareBriefVersions(ctx context.Context, id string, a Actor, bp string, br int, ap string, ar int) (*BriefDiff, error) {
	if br < 1 || ar < 1 || bp == "" || ap == "" || (bp == ap && br == ar) {
		return nil, ErrInvalid
	}
	b, e := s.briefVersion(ctx, id, bp, br, a)
	if e != nil {
		return nil, e
	}
	c, e := s.briefVersion(ctx, id, ap, ar, a)
	if e != nil {
		return nil, e
	}
	changes, n := diffRequirements(b.Plan.Requirements, c.Plan.Requirements, bp == ap)
	return &BriefDiff{b, c, changes, n, "text-and-mapping-v1"}, nil
}
func (h *Handler) BriefVersions(c *gin.Context) {
	v, e := h.svc.BriefVersions(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) CompareBriefVersions(c *gin.Context) {
	var in struct {
		BeforePlan     string `json:"before_plan"`
		BeforeRevision int    `json:"before_revision"`
		AfterPlan      string `json:"after_plan"`
		AfterRevision  int    `json:"after_revision"`
	}
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.CompareBriefVersions(c.Request.Context(), c.Param("id"), actor(c), in.BeforePlan, in.BeforeRevision, in.AfterPlan, in.AfterRevision)
	result(c, v, e)
}
