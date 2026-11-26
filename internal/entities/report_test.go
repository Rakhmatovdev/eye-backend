package entities

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestBuildEntityReportMarkdown_IncludesAllSections(t *testing.T) {
	e := &Entity{
		ID:             "ent-009",
		Type:           "person",
		Classification: "secret",
		Properties:     map[string]interface{}{"name": "Timur Umarov", "risk_score": 93},
	}
	neighbors := []*Entity{
		{ID: "ent-019", Type: "organization", Properties: map[string]interface{}{"name": "CryptoAsia Exchange"}},
	}
	edges := []*Relationship{
		{EntityIDFrom: "ent-009", EntityIDTo: "ent-019", Type: "uses"},
	}
	dets := []reportDetection{
		{ID: "det-016", SensorName: "UAV Shadow-3 (loiter)", Kind: "thermal", Confidence: 0.74, Area: "Dushanbe approach", Timestamp: time.Now()},
	}
	evs := []reportEvent{
		{ID: "ev-006", Title: "Hawala Transfer Flagged", Description: "informal value transfer", Type: "financial", Timestamp: time.Now()},
	}
	als := []reportAlert{
		{ID: "al-1", RuleName: "Watchlist detection", Severity: "high", Title: "Watchlisted entity detected", Acknowledged: false, CreatedAt: time.Now()},
	}

	md := BuildEntityReportMarkdown(e, neighbors, edges, dets, evs, als)

	for _, want := range []string{
		"# Entity Dossier: Timur Umarov",
		"ent-009",
		"SECRET",
		"risk_score",
		"CryptoAsia Exchange",
		"UAV Shadow-3 (loiter)",
		"Hawala Transfer Flagged",
		"Watchlisted entity detected",
		"## Attributes",
		"## Graph Connections (1-hop)",
		"## Sensor Sightings",
		"## Related Timeline Events",
		"## Related Alerts",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("expected markdown to contain %q, got:\n%s", want, md)
		}
	}
}

func TestBuildEntityReportMarkdown_EmptySectionsDontPanic(t *testing.T) {
	e := &Entity{ID: "ent-x", Type: "person", Classification: "public", Properties: map[string]interface{}{}}

	md := BuildEntityReportMarkdown(e, nil, nil, nil, nil, nil)

	for _, want := range []string{
		"No properties recorded",
		"No known relationships",
		"No sensor sightings recorded",
		"No timeline events recorded",
		"No related alerts",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("expected empty-state markdown to contain %q, got:\n%s", want, md)
		}
	}
}

func reportFixture() (*Entity, []*Entity, []*Relationship, []reportDetection, []reportEvent, []reportAlert) {
	e := &Entity{
		ID:             "ent-009",
		Type:           "person",
		Classification: "secret",
		Properties:     map[string]interface{}{"name": "Timur Umarov", "risk_score": 93},
	}
	neighbors := []*Entity{
		{ID: "ent-019", Type: "organization", Properties: map[string]interface{}{"name": "CryptoAsia Exchange"}},
	}
	edges := []*Relationship{
		{EntityIDFrom: "ent-009", EntityIDTo: "ent-019", Type: "uses"},
	}
	dets := []reportDetection{
		{ID: "det-016", SensorName: "UAV Shadow-3 (loiter)", Kind: "thermal", Confidence: 0.74, Area: "Dushanbe approach", Timestamp: time.Now()},
	}
	evs := []reportEvent{
		{ID: "ev-006", Title: "Hawala Transfer Flagged", Description: "informal value transfer", Type: "financial", Timestamp: time.Now()},
	}
	als := []reportAlert{
		{ID: "al-1", RuleName: "Watchlist detection", Severity: "high", Title: "Watchlisted entity detected", Acknowledged: false, CreatedAt: time.Now()},
	}
	return e, neighbors, edges, dets, evs, als
}

func TestBuildEntityReportPDF_ProducesValidPDF(t *testing.T) {
	e, neighbors, edges, dets, evs, als := reportFixture()

	data, err := BuildEntityReportPDF(e, neighbors, edges, dets, evs, als)
	if err != nil {
		t.Fatalf("BuildEntityReportPDF returned error: %v", err)
	}
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		t.Fatalf("expected output to start with the PDF magic header, got: %q", data[:min(20, len(data))])
	}
	if len(data) < 200 {
		t.Fatalf("expected a non-trivial PDF, got only %d bytes", len(data))
	}
}

func TestBuildEntityReportPDF_EmptySectionsDontPanic(t *testing.T) {
	e := &Entity{ID: "ent-x", Type: "person", Classification: "public", Properties: map[string]interface{}{}}

	if _, err := BuildEntityReportPDF(e, nil, nil, nil, nil, nil); err != nil {
		t.Fatalf("BuildEntityReportPDF returned error on empty sections: %v", err)
	}
}

func TestBuildEntityReportCSV_IncludesAllSections(t *testing.T) {
	e, neighbors, edges, dets, evs, als := reportFixture()

	var buf bytes.Buffer
	if err := BuildEntityReportCSV(&buf, e, neighbors, edges, dets, evs, als); err != nil {
		t.Fatalf("BuildEntityReportCSV returned error: %v", err)
	}
	csv := buf.String()

	for _, want := range []string{
		"ENTITY DOSSIER",
		"ent-009",
		"ATTRIBUTES",
		"risk_score",
		"GRAPH CONNECTIONS",
		"CryptoAsia Exchange",
		"SENSOR SIGHTINGS",
		"UAV Shadow-3 (loiter)",
		"TIMELINE EVENTS",
		"Hawala Transfer Flagged",
		"ALERTS",
		"Watchlisted entity detected",
	} {
		if !strings.Contains(csv, want) {
			t.Fatalf("expected CSV to contain %q, got:\n%s", want, csv)
		}
	}
}

func TestBuildEntityReportCSV_EmptySectionsDontPanic(t *testing.T) {
	e := &Entity{ID: "ent-x", Type: "person", Classification: "public", Properties: map[string]interface{}{}}

	var buf bytes.Buffer
	if err := BuildEntityReportCSV(&buf, e, nil, nil, nil, nil, nil); err != nil {
		t.Fatalf("BuildEntityReportCSV returned error on empty sections: %v", err)
	}
	if !strings.Contains(buf.String(), "ENTITY DOSSIER") {
		t.Fatalf("expected CSV header section, got:\n%s", buf.String())
	}
}
