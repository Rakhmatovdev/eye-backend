package workspace

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/pkg/csvsafe"
)

var ErrInvalidACHMatrix = errors.New("invalid ACH matrix: requires at least 2 hypotheses and 1 evidence item")

// ACHRating values (-2 to +2):
// -2: Strongly Inconsistent (CC)
// -1: Inconsistent (C)
//  0: Neutral / Not Applicable (N/A)
// +1: Consistent (I)
// +2: Strongly Consistent (II)
const (
	ACHStronglyInconsistent = -2
	ACHInconsistent         = -1
	ACHNeutral              = 0
	ACHConsistent           = 1
	ACHStronglyConsistent   = 2
)

type ACHHypothesis struct {
	ID                    string  `json:"id" bson:"id"`
	Title                 string  `json:"title" bson:"title"`
	Description           string  `json:"description" bson:"description"`
	InconsistencyCount    int     `json:"inconsistency_count" bson:"inconsistency_count"`
	WeightedInconsistency float64 `json:"weighted_inconsistency" bson:"weighted_inconsistency"`
	LikelihoodRank        int     `json:"likelihood_rank" bson:"likelihood_rank"`
}

type ACHEvidence struct {
	ID            string  `json:"id" bson:"id"`
	Label         string  `json:"label" bson:"label"`
	SourceRef     string  `json:"source_ref,omitempty" bson:"source_ref,omitempty"`
	Credibility   float64 `json:"credibility" bson:"credibility"`     // 0.1 to 1.0 (default 1.0)
	Relevance     float64 `json:"relevance" bson:"relevance"`         // 0.1 to 1.0 (default 1.0)
	Diagnosticity float64 `json:"diagnosticity" bson:"diagnosticity"` // Calculated: variance across hypotheses
}

type ACHMatrix struct {
	CaseID     string          `json:"case_id" bson:"_id"`
	Hypotheses []ACHHypothesis `json:"hypotheses" bson:"hypotheses"`
	Evidence   []ACHEvidence   `json:"evidence" bson:"evidence"`
	Ratings    map[string]int  `json:"ratings" bson:"ratings"` // key: "evidenceId:hypothesisId" -> -2..+2
	Notes      map[string]string `json:"notes,omitempty" bson:"notes,omitempty"`
	UpdatedBy  string          `json:"updated_by" bson:"updated_by"`
	UpdatedAt  time.Time       `json:"updated_at" bson:"updated_at"`
}

type ACHAnalysisResult struct {
	CaseID            string          `json:"case_id"`
	Hypotheses        []ACHHypothesis `json:"hypotheses"`
	Evidence          []ACHEvidence   `json:"evidence"`
	MostLikelyID      string          `json:"most_likely_hypothesis_id"`
	MostLikelyTitle   string          `json:"most_likely_title"`
	TotalInconsistencies int          `json:"total_inconsistencies"`
	CalculatedAt      time.Time       `json:"calculated_at"`
}

// ComputeACHResults performs Richards Heuer's Analysis of Competing Hypotheses calculation.
func ComputeACHResults(caseID string, hypotheses []ACHHypothesis, evidence []ACHEvidence, ratings map[string]int) (*ACHAnalysisResult, error) {
	if len(hypotheses) < 2 {
		return nil, ErrInvalidACHMatrix
	}

	result := &ACHAnalysisResult{
		CaseID:       caseID,
		Hypotheses:   make([]ACHHypothesis, len(hypotheses)),
		Evidence:     make([]ACHEvidence, len(evidence)),
		CalculatedAt: time.Now().UTC(),
	}
	copy(result.Hypotheses, hypotheses)
	copy(result.Evidence, evidence)

	// 1. Calculate Diagnosticity for each evidence item
	// Diagnosticity = Variance of consistency ratings across all hypotheses.
	// Evidence that is equally consistent or neutral with everything has 0 diagnosticity.
	for i := range result.Evidence {
		ev := &result.Evidence[i]
		if ev.Credibility <= 0 {
			ev.Credibility = 1.0
		}
		if ev.Relevance <= 0 {
			ev.Relevance = 1.0
		}

		vals := make([]float64, 0, len(result.Hypotheses))
		var sum float64
		for _, h := range result.Hypotheses {
			key := fmt.Sprintf("%s:%s", ev.ID, h.ID)
			score := float64(ratings[key])
			vals = append(vals, score)
			sum += score
		}

		mean := sum / float64(len(result.Hypotheses))
		var varSum float64
		for _, v := range vals {
			diff := v - mean
			varSum += diff * diff
		}
		variance := varSum / float64(len(result.Hypotheses))
		ev.Diagnosticity = math.Round(math.Sqrt(variance)*100) / 100
	}

	// 2. Calculate Inconsistency Scores for each Hypothesis
	// In ACH, hypotheses are evaluated by which has the FEWEST inconsistencies.
	totalIncon := 0
	for i := range result.Hypotheses {
		h := &result.Hypotheses[i]
		inconCount := 0
		var weightedIncon float64

		for _, ev := range result.Evidence {
			key := fmt.Sprintf("%s:%s", ev.ID, h.ID)
			rating := ratings[key]

			if rating < 0 {
				inconCount++
				totalIncon++
				// Weight = Credibility * Relevance * InconsistencyMagnitude
				magnitude := float64(-rating) // 1 for -1, 2 for -2
				weight := ev.Credibility * ev.Relevance * magnitude
				weightedIncon += weight
			}
		}

		h.InconsistencyCount = inconCount
		h.WeightedInconsistency = math.Round(weightedIncon*100) / 100
	}

	result.TotalInconsistencies = totalIncon

	// 3. Rank Hypotheses by Weighted Inconsistency (Ascending: least inconsistent = rank 1)
	type hypRank struct {
		index int
		score float64
	}
	ranks := make([]hypRank, len(result.Hypotheses))
	for i, h := range result.Hypotheses {
		ranks[i] = hypRank{index: i, score: h.WeightedInconsistency}
	}

	sort.Slice(ranks, func(i, j int) bool {
		return ranks[i].score < ranks[j].score
	})

	for rankIdx, r := range ranks {
		result.Hypotheses[r.index].LikelihoodRank = rankIdx + 1
	}

	if len(ranks) > 0 {
		topIdx := ranks[0].index
		result.MostLikelyID = result.Hypotheses[topIdx].ID
		result.MostLikelyTitle = result.Hypotheses[topIdx].Title
	}

	return result, nil
}

// GetCaseACH returns the stored ACH matrix for a case or initializes a template.
func (s *Service) GetCaseACH(ctx context.Context, caseID string, actor Actor) (*ACHMatrix, *ACHAnalysisResult, error) {
	if _, err := s.access(ctx, caseID, actor, false); err != nil {
		return nil, nil, err
	}

	var m ACHMatrix
	err := s.db.Collection("case_ach").FindOne(ctx, bson.M{"_id": caseID}).Decode(&m)
	if err != nil {
		// Initialize blank ACH template
		m = ACHMatrix{
			CaseID:     caseID,
			Hypotheses: []ACHHypothesis{},
			Evidence:   []ACHEvidence{},
			Ratings:    make(map[string]int),
			Notes:      make(map[string]string),
			UpdatedAt:  time.Now().UTC(),
		}
		return &m, nil, nil
	}

	res, _ := ComputeACHResults(caseID, m.Hypotheses, m.Evidence, m.Ratings)
	return &m, res, nil
}

// SaveCaseACH saves the updated ACH matrix and returns the evaluated diagnosis.
func (s *Service) SaveCaseACH(ctx context.Context, caseID string, matrix *ACHMatrix, actor Actor) (*ACHAnalysisResult, error) {
	if _, err := s.access(ctx, caseID, actor, true); err != nil {
		return nil, err
	}

	if matrix.Ratings == nil {
		matrix.Ratings = make(map[string]int)
	}
	if matrix.Notes == nil {
		matrix.Notes = make(map[string]string)
	}
	matrix.CaseID = caseID
	matrix.UpdatedBy = actor.ID
	matrix.UpdatedAt = time.Now().UTC()

	var analysis *ACHAnalysisResult
	if len(matrix.Hypotheses) >= 2 {
		var err error
		analysis, err = ComputeACHResults(caseID, matrix.Hypotheses, matrix.Evidence, matrix.Ratings)
		if err != nil {
			return nil, err
		}
		// Persist calculated ranks back to hypotheses
		matrix.Hypotheses = analysis.Hypotheses
		matrix.Evidence = analysis.Evidence
	}

	_, err := s.db.Collection("case_ach").UpdateOne(ctx,
		bson.M{"_id": caseID},
		bson.M{"$set": matrix},
		options.Update().SetUpsert(true),
	)
	if err != nil {
		return nil, err
	}

	return analysis, nil
}

// ExportACHCSV generates a formatted CSV export of the Heuer ACH Matrix and likelihood analysis.
func (s *Service) ExportACHCSV(ctx context.Context, caseID string, actor Actor, w io.Writer) error {
	m, res, err := s.GetCaseACH(ctx, caseID, actor)
	if err != nil {
		return err
	}

	writer := csvsafe.NewWriter(w)
	defer writer.Flush()

	// Section 1: Header & Ranked Hypotheses
	writer.Write([]string{"ANALYSIS OF COMPETING HYPOTHESES (ACH) - RICHARDS HEUER METHOD"})
	writer.Write([]string{"Case ID", caseID, "Exported At", time.Now().UTC().Format(time.RFC3339)})
	if res != nil && res.MostLikelyTitle != "" {
		writer.Write([]string{"Most Likely Hypothesis", fmt.Sprintf("#%d %s", 1, res.MostLikelyTitle)})
	}
	writer.Write([]string{})

	writer.Write([]string{"LIKELIHOOD RANKINGS", "HYPOTHESIS ID", "TITLE", "INCONSISTENCY COUNT", "WEIGHTED INCONSISTENCY"})
	hypotheses := m.Hypotheses
	if res != nil && len(res.Hypotheses) > 0 {
		hypotheses = res.Hypotheses
	}
	for _, h := range hypotheses {
		writer.Write([]string{
			fmt.Sprintf("#%d", h.LikelihoodRank),
			h.ID,
			h.Title,
			fmt.Sprintf("%d", h.InconsistencyCount),
			fmt.Sprintf("%.2f", h.WeightedInconsistency),
		})
	}
	writer.Write([]string{})

	// Section 2: ACH Matrix Grid
	matrixHeader := []string{"Evidence ID", "Evidence Label", "Credibility", "Relevance", "Diagnosticity"}
	for _, h := range hypotheses {
		matrixHeader = append(matrixHeader, fmt.Sprintf("%s: %s", h.ID, h.Title))
	}
	writer.Write(matrixHeader)

	evidenceList := m.Evidence
	if res != nil && len(res.Evidence) > 0 {
		evidenceList = res.Evidence
	}
	for _, ev := range evidenceList {
		row := []string{
			ev.ID,
			ev.Label,
			fmt.Sprintf("%.2f", ev.Credibility),
			fmt.Sprintf("%.2f", ev.Relevance),
			fmt.Sprintf("%.2f", ev.Diagnosticity),
		}
		for _, h := range hypotheses {
			ratingKey := fmt.Sprintf("%s:%s", ev.ID, h.ID)
			val := m.Ratings[ratingKey]
			ratingStr := "0 (Neutral)"
			switch val {
			case ACHStronglyInconsistent:
				ratingStr = "-- (Strongly Inconsistent)"
			case ACHInconsistent:
				ratingStr = "- (Inconsistent)"
			case ACHConsistent:
				ratingStr = "+ (Consistent)"
			case ACHStronglyConsistent:
				ratingStr = "++ (Strongly Consistent)"
			}
			row = append(row, ratingStr)
		}
		writer.Write(row)
	}

	return writer.Error()
}

