package entities

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// ResolutionRecommendation signifies the proposed action based on Fellegi-Sunter scoring.
type ResolutionRecommendation string

const (
	RecommendationAutoMerge    ResolutionRecommendation = "auto_merge"    // Confidence >= 0.95
	RecommendationManualReview ResolutionRecommendation = "manual_review" // Confidence 0.65 - 0.94
	RecommendationUnlikely     ResolutionRecommendation = "unlikely"      // Confidence < 0.65
)

// MatchFactor describes a single feature evaluated during entity resolution.
type MatchFactor struct {
	Feature      string  `json:"feature"`
	Weight       float64 `json:"weight"`
	MatchedValue string  `json:"matched_value,omitempty"`
	Status       string  `json:"status"` // "matched", "partial", "conflicted", "missing"
}

// ResolutionCandidate represents a potential duplicate or identity match for an entity.
type ResolutionCandidate struct {
	TargetEntityID string                   `json:"target_entity_id"`
	CandidateID    string                   `json:"candidate_id"`
	CandidateLabel string                   `json:"candidate_label"`
	CandidateType  string                   `json:"candidate_type"`
	Confidence     float64                  `json:"confidence"` // 0.0 to 1.0
	Score          float64                  `json:"score"`      // Raw log-odds score
	Recommendation ResolutionRecommendation `json:"recommendation"`
	Factors        []MatchFactor            `json:"factors"`
}

// ResolutionScanResult contains clusters of duplicates found during a corpus scan.
type ResolutionScanResult struct {
	ScannedAt       time.Time             `json:"scanned_at"`
	TotalCandidates int                   `json:"total_candidates"`
	Candidates      []ResolutionCandidate `json:"candidates"`
}

// NormalizeUzbekIdentifier extracts and normalizes national identification markers.
func NormalizePINFL(raw string) string {
	digits := regexp.MustCompile(`\D`).ReplaceAllString(raw, "")
	if len(digits) == 14 {
		return digits
	}
	return ""
}

func NormalizeINN(raw string) string {
	digits := regexp.MustCompile(`\D`).ReplaceAllString(raw, "")
	if len(digits) == 9 {
		return digits
	}
	return ""
}

func NormalizePassport(raw string) string {
	clean := strings.ToUpper(strings.TrimSpace(raw))
	clean = regexp.MustCompile(`\s+`).ReplaceAllString(clean, "")
	// Uzbek passport: 2 Latin letters followed by 7 digits
	re := regexp.MustCompile(`^[A-Z]{2}\d{7}$`)
	if re.MatchString(clean) {
		return clean
	}
	// Also accept if non-strictly formatted
	reLoose := regexp.MustCompile(`([A-Z]{2})\D*(\d{7})`)
	if matches := reLoose.FindStringSubmatch(clean); len(matches) == 3 {
		return matches[1] + matches[2]
	}
	return ""
}

func NormalizePlate(raw string) string {
	clean := strings.ToUpper(strings.TrimSpace(raw))
	clean = regexp.MustCompile(`[\s\-_]+`).ReplaceAllString(clean, "")
	// Uzbek plates: 01A777AA or 01777AAA
	if len(clean) >= 6 && len(clean) <= 10 {
		return clean
	}
	return ""
}

func NormalizePhone(raw string) string {
	digits := regexp.MustCompile(`\D`).ReplaceAllString(raw, "")
	if strings.HasPrefix(digits, "998") && len(digits) == 12 {
		return "+" + digits
	}
	if len(digits) == 9 {
		return "+998" + digits
	}
	if len(digits) >= 10 && len(digits) <= 15 {
		return "+" + digits
	}
	return ""
}

// JaroWinklerSimilarity calculates similarity between two strings (0.0 to 1.0).
func JaroWinklerSimilarity(s1, s2 string) float64 {
	s1 = strings.ToLower(strings.TrimSpace(s1))
	s2 = strings.ToLower(strings.TrimSpace(s2))
	if s1 == s2 {
		return 1.0
	}
	r1, r2 := []rune(s1), []rune(s2)
	len1, len2 := len(r1), len(r2)
	if len1 == 0 || len2 == 0 {
		return 0.0
	}

	matchDistance := int(math.Floor(float64(intMax(len1, len2))/2.0)) - 1
	if matchDistance < 0 {
		matchDistance = 0
	}

	s1Matches := make([]bool, len1)
	s2Matches := make([]bool, len2)
	matches := 0
	transpositions := 0

	for i := 0; i < len1; i++ {
		start := intMax(0, i-matchDistance)
		end := intMin(i+matchDistance+1, len2)

		for j := start; j < end; j++ {
			if s2Matches[j] || r1[i] != r2[j] {
				continue
			}
			s1Matches[i] = true
			s2Matches[j] = true
			matches++
			break
		}
	}

	if matches == 0 {
		return 0.0
	}

	k := 0
	for i := 0; i < len1; i++ {
		if !s1Matches[i] {
			continue
		}
		for !s2Matches[k] {
			k++
		}
		if r1[i] != r2[k] {
			transpositions++
		}
		k++
	}

	m := float64(matches)
	jaro := (m/float64(len1) + m/float64(len2) + (m-float64(transpositions)/2.0)/m) / 3.0

	// Winkler prefix adjustment (up to 4 characters, scaling factor 0.1)
	prefix := 0
	maxPrefix := intMin(4, intMin(len1, len2))
	for i := 0; i < maxPrefix; i++ {
		if r1[i] == r2[i] {
			prefix++
		} else {
			break
		}
	}

	return jaro + float64(prefix)*0.1*(1.0-jaro)
}

func intMax(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func intMin(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// NormalizeUzbekName normalizes name variants between Cyrillic and Latin.
func NormalizeUzbekName(s string) string {
	s = strings.TrimSpace(s)
	s = apostrophes.Replace(s)
	// Convert any cyrillic characters to latin
	s = uzCyrToLatin(s)
	s = strings.ToLower(s)
	// Clean special whitespace/punctuation
	s = strings.Join(strings.Fields(s), " ")
	return s
}

// CompareEntityPair evaluates the Fellegi-Sunter match score between two entities.
func CompareEntityPair(e1, e2 *Entity) ResolutionCandidate {
	cand := ResolutionCandidate{
		TargetEntityID: e1.ID,
		CandidateID:    e2.ID,
		CandidateLabel: getEntityLabel(e2),
		CandidateType:  e2.Type,
		Factors:        []MatchFactor{},
	}

	if e1.Type != e2.Type {
		cand.Confidence = 0.0
		cand.Score = -100.0
		cand.Recommendation = RecommendationUnlikely
		cand.Factors = append(cand.Factors, MatchFactor{
			Feature: "entity_type",
			Weight:  -100.0,
			Status:  "conflicted",
		})
		return cand
	}

	score := 0.0

	// 1. PINFL / JSHSHIR (Strongest deterministic identifier for Person)
	pinfl1 := extractPropertyIdentifier(e1.Properties, "pinfl", "jshshir", "pin")
	pinfl2 := extractPropertyIdentifier(e2.Properties, "pinfl", "jshshir", "pin")
	if pinfl1 != "" && pinfl2 != "" {
		if pinfl1 == pinfl2 {
			w := 15.0
			score += w
			cand.Factors = append(cand.Factors, MatchFactor{
				Feature:      "pinfl",
				Weight:       w,
				MatchedValue: pinfl1,
				Status:       "matched",
			})
		} else {
			w := -15.0
			score += w
			cand.Factors = append(cand.Factors, MatchFactor{
				Feature: "pinfl",
				Weight:  w,
				Status:  "conflicted",
			})
		}
	}

	// 2. INN / STIR (Strongest deterministic identifier for Organization)
	inn1 := extractPropertyIdentifier(e1.Properties, "inn", "stir")
	inn2 := extractPropertyIdentifier(e2.Properties, "inn", "stir")
	if inn1 != "" && inn2 != "" {
		if inn1 == inn2 {
			w := 15.0
			score += w
			cand.Factors = append(cand.Factors, MatchFactor{
				Feature:      "inn",
				Weight:       w,
				MatchedValue: inn1,
				Status:       "matched",
			})
		} else {
			w := -15.0
			score += w
			cand.Factors = append(cand.Factors, MatchFactor{
				Feature: "inn",
				Weight:  w,
				Status:  "conflicted",
			})
		}
	}

	// 3. Passport Number
	pass1 := NormalizePassport(extractPropertyIdentifier(e1.Properties, "passport", "pasport", "id_card", "doc_number"))
	pass2 := NormalizePassport(extractPropertyIdentifier(e2.Properties, "passport", "pasport", "id_card", "doc_number"))
	if pass1 != "" && pass2 != "" {
		if pass1 == pass2 {
			w := 12.0
			score += w
			cand.Factors = append(cand.Factors, MatchFactor{
				Feature:      "passport",
				Weight:       w,
				MatchedValue: pass1,
				Status:       "matched",
			})
		} else {
			w := -12.0
			score += w
			cand.Factors = append(cand.Factors, MatchFactor{
				Feature: "passport",
				Weight:  w,
				Status:  "conflicted",
			})
		}
	}

	// 4. Vehicle Plate
	plate1 := NormalizePlate(extractPropertyIdentifier(e1.Properties, "plate", "license_plate", "avtoraqam", "number"))
	plate2 := NormalizePlate(extractPropertyIdentifier(e2.Properties, "plate", "license_plate", "avtoraqam", "number"))
	if plate1 != "" && plate2 != "" {
		if plate1 == plate2 {
			w := 12.0
			score += w
			cand.Factors = append(cand.Factors, MatchFactor{
				Feature:      "plate",
				Weight:       w,
				MatchedValue: plate1,
				Status:       "matched",
			})
		} else {
			w := -10.0
			score += w
			cand.Factors = append(cand.Factors, MatchFactor{
				Feature: "plate",
				Weight:  w,
				Status:  "conflicted",
			})
		}
	}

	// 5. Phone Number
	phone1 := NormalizePhone(extractPropertyIdentifier(e1.Properties, "phone", "telefon", "mobile"))
	phone2 := NormalizePhone(extractPropertyIdentifier(e2.Properties, "phone", "telefon", "mobile"))
	if phone1 != "" && phone2 != "" {
		if phone1 == phone2 {
			w := 6.0
			score += w
			cand.Factors = append(cand.Factors, MatchFactor{
				Feature:      "phone",
				Weight:       w,
				MatchedValue: phone1,
				Status:       "matched",
			})
		} else {
			w := -2.0
			score += w
			cand.Factors = append(cand.Factors, MatchFactor{
				Feature: "phone",
				Weight:  w,
				Status:  "conflicted",
			})
		}
	}

	// 6. Name / Label string similarity
	name1 := NormalizeUzbekName(getEntityLabel(e1))
	name2 := NormalizeUzbekName(getEntityLabel(e2))
	if name1 != "" && name2 != "" {
		sim := JaroWinklerSimilarity(name1, name2)
		if sim >= 0.95 {
			w := 5.0
			score += w
			cand.Factors = append(cand.Factors, MatchFactor{
				Feature:      "name_similarity",
				Weight:       w,
				MatchedValue: fmt.Sprintf("%.2f (%s <=> %s)", sim, name1, name2),
				Status:       "matched",
			})
		} else if sim >= 0.85 {
			w := 3.0
			score += w
			cand.Factors = append(cand.Factors, MatchFactor{
				Feature:      "name_similarity",
				Weight:       w,
				MatchedValue: fmt.Sprintf("%.2f (%s <=> %s)", sim, name1, name2),
				Status:       "partial",
			})
		} else if sim < 0.50 {
			w := -3.0
			score += w
			cand.Factors = append(cand.Factors, MatchFactor{
				Feature:      "name_similarity",
				Weight:       w,
				MatchedValue: fmt.Sprintf("%.2f (%s <=> %s)", sim, name1, name2),
				Status:       "conflicted",
			})
		}
	}

	// Calculate sigmoid confidence probability from log-odds score
	// Sigmoid: 1 / (1 + e^(-score / 3.0))
	confidence := 1.0 / (1.0 + math.Exp(-score/3.0))
	// Bound between 0.0 and 1.0
	if confidence > 0.999 {
		confidence = 0.999
	}
	if confidence < 0.001 {
		confidence = 0.001
	}

	cand.Score = score
	cand.Confidence = math.Round(confidence*1000) / 1000

	if cand.Confidence >= 0.94 {
		cand.Recommendation = RecommendationAutoMerge
	} else if cand.Confidence >= 0.65 {
		cand.Recommendation = RecommendationManualReview
	} else {
		cand.Recommendation = RecommendationUnlikely
	}

	return cand
}

func getEntityLabel(e *Entity) string {
	if e == nil || e.Properties == nil {
		return ""
	}
	if l, ok := e.Properties["label"].(string); ok && strings.TrimSpace(l) != "" {
		return strings.TrimSpace(l)
	}
	if n, ok := e.Properties["name"].(string); ok && strings.TrimSpace(n) != "" {
		return strings.TrimSpace(n)
	}
	if t, ok := e.Properties["title"].(string); ok && strings.TrimSpace(t) != "" {
		return strings.TrimSpace(t)
	}
	return ""
}

func extractPropertyIdentifier(props map[string]interface{}, keys ...string) string {
	if props == nil {
		return ""
	}
	for _, k := range keys {
		for propKey, val := range props {
			if strings.EqualFold(propKey, k) {
				if s, ok := val.(string); ok {
					s = strings.TrimSpace(s)
					if s != "" {
						return s
					}
				}
			}
		}
	}
	return ""
}

// FindResolutionCandidates searches for other entities matching the target with confidence >= minConfidence.
func (s *Service) FindResolutionCandidates(ctx context.Context, targetEntityID string, minConfidence float64) ([]ResolutionCandidate, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	target, err := s.GetEntity(ctx, targetEntityID)
	if err != nil {
		return nil, err
	}

	// Search other entities of the same type (limit 300 for responsiveness)
	cur, err := s.entities().Find(ctx, bson.M{
		"_id":  bson.M{"$ne": targetEntityID},
		"type": target.Type,
	}, options.Find().SetLimit(300))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	var candidates []ResolutionCandidate
	for cur.Next(ctx) {
		var other Entity
		if err := cur.Decode(&other); err != nil {
			continue
		}
		res := CompareEntityPair(target, &other)
		if res.Confidence >= minConfidence {
			candidates = append(candidates, res)
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Confidence > candidates[j].Confidence
	})

	if len(candidates) > 50 {
		candidates = candidates[:50]
	}

	return candidates, nil
}
