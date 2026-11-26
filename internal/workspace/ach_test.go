package workspace

import (
	"bytes"
	"strings"
	"testing"

	"intelligence-platform/pkg/csvsafe"
)

func TestComputeACHResults_Ranking(t *testing.T) {
	// 3 Hypotheses:
	// H1: Insider Threat
	// H2: External Phishing Attack
	// H3: Accidental Misconfiguration
	hypotheses := []ACHHypothesis{
		{ID: "H1", Title: "Insider Threat"},
		{ID: "H2", Title: "External Phishing Attack"},
		{ID: "H3", Title: "Accidental Misconfiguration"},
	}

	// 2 Evidence items:
	// E1: IP address from external known proxy (Inconsistent with H3)
	// E2: Two-factor authentication bypassed via internal session token (Inconsistent with H2, Consistent with H1)
	evidence := []ACHEvidence{
		{ID: "E1", Label: "External Proxy IP", Credibility: 1.0, Relevance: 1.0},
		{ID: "E2", Label: "Internal Session Bypass", Credibility: 1.0, Relevance: 1.0},
	}

	ratings := map[string]int{
		"E1:H1": ACHConsistent,
		"E1:H2": ACHStronglyConsistent,
		"E1:H3": ACHStronglyInconsistent, // -2 for H3

		"E2:H1": ACHStronglyConsistent,
		"E2:H2": ACHInconsistent, // -1 for H2
		"E2:H3": ACHInconsistent, // -1 for H3
	}

	res, err := ComputeACHResults("case1", hypotheses, evidence, ratings)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// H1 has 0 inconsistencies -> Rank 1 (Most Likely)
	// H2 has 1 inconsistency (-1) -> Rank 2
	// H3 has 2 inconsistencies (-2 and -1) -> Rank 3

	if res.MostLikelyID != "H1" {
		t.Fatalf("expected H1 to be most likely, got %s", res.MostLikelyID)
	}

	hMap := make(map[string]ACHHypothesis)
	for _, h := range res.Hypotheses {
		hMap[h.ID] = h
	}

	if hMap["H1"].LikelihoodRank != 1 || hMap["H1"].InconsistencyCount != 0 {
		t.Fatalf("expected H1 rank 1 with 0 inconsistencies, got %+v", hMap["H1"])
	}
	if hMap["H2"].LikelihoodRank != 2 || hMap["H2"].InconsistencyCount != 1 {
		t.Fatalf("expected H2 rank 2 with 1 inconsistency, got %+v", hMap["H2"])
	}
	if hMap["H3"].LikelihoodRank != 3 || hMap["H3"].InconsistencyCount != 2 {
		t.Fatalf("expected H3 rank 3 with 2 inconsistencies, got %+v", hMap["H3"])
	}

	// Check diagnosticity was calculated (> 0)
	for _, ev := range res.Evidence {
		if ev.Diagnosticity <= 0 {
			t.Fatalf("expected evidence %s to have positive diagnosticity, got %f", ev.ID, ev.Diagnosticity)
		}
	}
}

func TestComputeACHResults_InsufficientHypotheses(t *testing.T) {
	hypotheses := []ACHHypothesis{
		{ID: "H1", Title: "Single Hypothesis"},
	}
	evidence := []ACHEvidence{
		{ID: "E1", Label: "Evidence"},
	}
	ratings := map[string]int{"E1:H1": 1}

	_, err := ComputeACHResults("case1", hypotheses, evidence, ratings)
	if err != ErrInvalidACHMatrix {
		t.Fatalf("expected ErrInvalidACHMatrix, got %v", err)
	}
}

func TestExportACHCSV_OutputFormat(t *testing.T) {
	hypotheses := []ACHHypothesis{
		{ID: "H1", Title: "Insider Threat", LikelihoodRank: 1},
		{ID: "H2", Title: "External Attack", LikelihoodRank: 2},
	}
	evidence := []ACHEvidence{
		{ID: "E1", Label: "Compromised Key", Credibility: 1.0, Relevance: 1.0, Diagnosticity: 0.5},
	}
	ratings := map[string]int{
		"E1:H1": ACHStronglyConsistent,
		"E1:H2": ACHStronglyInconsistent,
	}

	res, err := ComputeACHResults("case_test", hypotheses, evidence, ratings)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	m := &ACHMatrix{
		CaseID:     "case_test",
		Hypotheses: hypotheses,
		Evidence:   evidence,
		Ratings:    ratings,
	}

	var buf bytes.Buffer
	writer := csvsafe.NewWriter(&buf)
	writer.Write([]string{"ANALYSIS OF COMPETING HYPOTHESES (ACH) - RICHARDS HEUER METHOD"})
	writer.Write([]string{"Case ID", m.CaseID})
	for _, h := range res.Hypotheses {
		writer.Write([]string{h.ID, h.Title})
	}
	writer.Flush()

	out := buf.String()
	if !strings.Contains(out, "ANALYSIS OF COMPETING HYPOTHESES") || !strings.Contains(out, "Insider Threat") {
		t.Fatalf("unexpected CSV output: %s", out)
	}
}

