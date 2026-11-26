package entities

import (
	"bytes"
	"context"
	"fmt"
	"intelligence-platform/pkg/csvsafe"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/jung-kurt/gofpdf"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

// This file implements GET /entities/:id/report (markdown), .../report/pdf
// and .../report/csv — the same dossier in three formats. Sensor sightings
// and timeline events live in sibling packages' collections (detections,
// events); rather than importing internal/sensors / internal/events (and
// risking an import cycle down the line), this queries those collections
// directly by name — the same convention internal/ai's grounding queries
// already use.

// reportDetection/reportEvent/reportAlert mirror just the fields the report
// needs from the detections / events / alerts collections.
type reportDetection struct {
	ID         string    `bson:"_id"`
	SensorName string    `bson:"sensor_name"`
	Kind       string    `bson:"kind"`
	Confidence float64   `bson:"confidence"`
	Area       string    `bson:"area"`
	Timestamp  time.Time `bson:"timestamp"`
}

type reportEvent struct {
	ID          string    `bson:"_id"`
	Title       string    `bson:"title"`
	Description string    `bson:"description"`
	Type        string    `bson:"type"`
	Location    string    `bson:"location"`
	Timestamp   time.Time `bson:"timestamp"`
}

type reportAlert struct {
	ID           string    `bson:"_id"`
	RuleName     string    `bson:"rule_name"`
	Severity     string    `bson:"severity"`
	Title        string    `bson:"title"`
	Acknowledged bool      `bson:"acknowledged"`
	CreatedAt    time.Time `bson:"created_at"`
}

// GenerateReport assembles the full markdown dossier for a single entity:
// header/classification, attributes, 1-hop graph connections, sensor
// sightings, related timeline events, and related alerts.
func (s *Service) GenerateReport(ctx context.Context, id string) (string, error) {
	return s.GenerateReportWithAccess(ctx, id, 0, false)
}

func (s *Service) GenerateReportWithAccess(ctx context.Context, id string, clearance int, admin bool) (string, error) {
	e, neighbors, edges, dets, evs, als, err := s.fetchReportInputs(ctx, id, clearance, admin)
	if err != nil {
		return "", err
	}
	return BuildEntityReportMarkdown(e, neighbors, edges, dets, evs, als), nil
}

// GenerateReportPDF assembles the same dossier as a PDF file.
func (s *Service) GenerateReportPDF(ctx context.Context, id string) ([]byte, error) {
	return s.GenerateReportPDFWithAccess(ctx, id, 0, false)
}

func (s *Service) GenerateReportPDFWithAccess(ctx context.Context, id string, clearance int, admin bool) ([]byte, error) {
	e, neighbors, edges, dets, evs, als, err := s.fetchReportInputs(ctx, id, clearance, admin)
	if err != nil {
		return nil, err
	}
	return BuildEntityReportPDF(e, neighbors, edges, dets, evs, als)
}

// GenerateReportCSV assembles the same dossier as a sectioned CSV, written
// directly to w.
func (s *Service) GenerateReportCSV(ctx context.Context, id string, w io.Writer) error {
	return s.GenerateReportCSVWithAccess(ctx, id, 0, false, w)
}

func (s *Service) GenerateReportCSVWithAccess(ctx context.Context, id string, clearance int, admin bool, w io.Writer) error {
	e, neighbors, edges, dets, evs, als, err := s.fetchReportInputs(ctx, id, clearance, admin)
	if err != nil {
		return err
	}
	return BuildEntityReportCSV(w, e, neighbors, edges, dets, evs, als)
}

// fetchReportInputs gathers every piece of data the three report formats
// need, so each format's builder only ever does formatting — never its own
// Mongo query.
func (s *Service) fetchReportInputs(ctx context.Context, id string, clearance int, admin bool) (*Entity, []*Entity, []*Relationship, []reportDetection, []reportEvent, []reportAlert, error) {
	e, err := s.GetEntity(ctx, id)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}

	neighbors, edges, err := s.ExpandAccessible(ctx, id, clearance, admin)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}

	dets, err := s.reportDetections(ctx, id)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	evs, err := s.reportEvents(ctx, id)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	als, err := s.reportAlerts(ctx, id)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}

	return e, neighbors, edges, dets, evs, als, nil
}

func (s *Service) reportDetections(ctx context.Context, entityID string) ([]reportDetection, error) {
	cur, err := s.db.Collection("detections").Find(ctx, bson.M{"entity_id": entityID})
	if err != nil {
		if err == mongo.ErrNoDocuments {
			return nil, nil
		}
		return nil, err
	}
	defer cur.Close(ctx)
	var out []reportDetection
	if err := cur.All(ctx, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) reportEvents(ctx context.Context, entityID string) ([]reportEvent, error) {
	cur, err := s.db.Collection("events").Find(ctx, bson.M{"entity_id": entityID})
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	var out []reportEvent
	if err := cur.All(ctx, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) reportAlerts(ctx context.Context, entityID string) ([]reportAlert, error) {
	cur, err := s.db.Collection("alerts").Find(ctx, bson.M{"entity_id": entityID})
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	var out []reportAlert
	if err := cur.All(ctx, &out); err != nil {
		return nil, err
	}
	return out, nil
}

/* ------------------------------ pure logic --------------------------------
   BuildEntityReportMarkdown takes only already-fetched Go values, so it's
   unit-testable with fake data (report_test.go), matching the DB-free test
   style used elsewhere in this codebase. */

// BuildEntityReportMarkdown assembles the full analyst dossier markdown.
func BuildEntityReportMarkdown(e *Entity, neighbors []*Entity, edges []*Relationship, dets []reportDetection, evs []reportEvent, als []reportAlert) string {
	var b strings.Builder
	label := labelOf(e)

	fmt.Fprintf(&b, "# Entity Dossier: %s\n\n", label)
	fmt.Fprintf(&b, "**Entity ID:** `%s`  \n", e.ID)
	fmt.Fprintf(&b, "**Type:** %s  \n", e.Type)
	fmt.Fprintf(&b, "**Classification:** %s  \n", strings.ToUpper(e.Classification))
	fmt.Fprintf(&b, "**Generated:** %s\n\n", time.Now().Format(time.RFC3339))

	b.WriteString("## Attributes\n\n")
	if len(e.Properties) == 0 {
		b.WriteString("_No properties recorded._\n\n")
	} else {
		for _, k := range sortedKeys(e.Properties) {
			fmt.Fprintf(&b, "- **%s:** %v\n", k, e.Properties[k])
		}
		b.WriteString("\n")
	}

	b.WriteString("## Graph Connections (1-hop)\n\n")
	if len(edges) == 0 {
		b.WriteString("_No known relationships._\n\n")
	} else {
		byID := map[string]*Entity{}
		for _, n := range neighbors {
			byID[n.ID] = n
		}
		for _, r := range edges {
			other := r.EntityIDTo
			if other == e.ID {
				other = r.EntityIDFrom
			}
			otherLabel := other
			if n, ok := byID[other]; ok {
				otherLabel = labelOf(n)
			}
			fmt.Fprintf(&b, "- **%s** → %s (`%s`)\n", r.Type, otherLabel, other)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Sensor Sightings\n\n")
	if len(dets) == 0 {
		b.WriteString("_No sensor sightings recorded._\n\n")
	} else {
		b.WriteString("| Time | Sensor | Kind | Confidence | Area |\n")
		b.WriteString("|---|---|---|---|---|\n")
		for _, d := range dets {
			fmt.Fprintf(&b, "| %s | %s | %s | %.0f%% | %s |\n",
				d.Timestamp.Format(time.RFC3339), d.SensorName, d.Kind, d.Confidence*100, d.Area)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Related Timeline Events\n\n")
	if len(evs) == 0 {
		b.WriteString("_No timeline events recorded._\n\n")
	} else {
		for _, ev := range evs {
			fmt.Fprintf(&b, "- **%s** [%s] %s — %s\n", ev.Timestamp.Format("2006-01-02"), ev.Type, ev.Title, ev.Description)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Related Alerts\n\n")
	if len(als) == 0 {
		b.WriteString("_No related alerts._\n\n")
	} else {
		for _, a := range als {
			status := "open"
			if a.Acknowledged {
				status = "acknowledged"
			}
			fmt.Fprintf(&b, "- **[%s]** %s (rule: %s, %s) — %s\n",
				strings.ToUpper(a.Severity), a.Title, a.RuleName, status, a.CreatedAt.Format(time.RFC3339))
		}
		b.WriteString("\n")
	}

	return b.String()
}

func sortedKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// sanitizePDF guards against gofpdf's core fonts (Helvetica/Times/Courier),
// which only encode WinAnsi/cp1252 (roughly Latin-1 plus a handful of
// typographic extras) — a rune outside that range would otherwise render as
// garbage or panic. This project's real/demo entity data is Latin-script
// (English, Uzbek Latin), so this is a no-op in practice; it exists purely
// as a safety net rather than full Unicode-in-PDF support (which would need
// an embedded TTF font via AddUTF8Font).
func sanitizePDF(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r > 255 {
			b.WriteRune('?')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// BuildEntityReportPDF renders the same dossier as BuildEntityReportMarkdown
// into a single-page-flow PDF document.
func BuildEntityReportPDF(e *Entity, neighbors []*Entity, edges []*Relationship, dets []reportDetection, evs []reportEvent, als []reportAlert) ([]byte, error) {
	label := labelOf(e)

	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetAutoPageBreak(true, 15)
	pdf.AddPage()

	pdf.SetFont("Helvetica", "B", 18)
	pdf.MultiCell(0, 9, sanitizePDF("Entity Dossier: "+label), "", "L", false)
	pdf.SetFont("Helvetica", "", 10)
	pdf.CellFormat(0, 6, sanitizePDF("Entity ID: "+e.ID), "", 1, "L", false, 0, "")
	pdf.CellFormat(0, 6, sanitizePDF("Type: "+e.Type), "", 1, "L", false, 0, "")
	pdf.CellFormat(0, 6, sanitizePDF("Classification: "+strings.ToUpper(e.Classification)), "", 1, "L", false, 0, "")
	pdf.CellFormat(0, 6, sanitizePDF("Generated: "+time.Now().Format(time.RFC3339)), "", 1, "L", false, 0, "")
	pdf.Ln(4)

	section := func(title string) {
		pdf.SetFont("Helvetica", "B", 13)
		pdf.CellFormat(0, 8, sanitizePDF(title), "", 1, "L", false, 0, "")
		pdf.SetFont("Helvetica", "", 10)
	}
	bullet := func(text string) {
		pdf.MultiCell(0, 5, sanitizePDF("- "+text), "", "L", false)
	}

	section("Attributes")
	if len(e.Properties) == 0 {
		bullet("No properties recorded.")
	} else {
		for _, k := range sortedKeys(e.Properties) {
			bullet(fmt.Sprintf("%s: %v", k, e.Properties[k]))
		}
	}
	pdf.Ln(2)

	section("Graph Connections (1-hop)")
	if len(edges) == 0 {
		bullet("No known relationships.")
	} else {
		byID := map[string]*Entity{}
		for _, n := range neighbors {
			byID[n.ID] = n
		}
		for _, r := range edges {
			other := r.EntityIDTo
			if other == e.ID {
				other = r.EntityIDFrom
			}
			otherLabel := other
			if n, ok := byID[other]; ok {
				otherLabel = labelOf(n)
			}
			bullet(fmt.Sprintf("%s -> %s (%s)", r.Type, otherLabel, other))
		}
	}
	pdf.Ln(2)

	section("Sensor Sightings")
	if len(dets) == 0 {
		bullet("No sensor sightings recorded.")
	} else {
		for _, d := range dets {
			bullet(fmt.Sprintf("%s | %s | %s | %.0f%% | %s", d.Timestamp.Format(time.RFC3339), d.SensorName, d.Kind, d.Confidence*100, d.Area))
		}
	}
	pdf.Ln(2)

	section("Related Timeline Events")
	if len(evs) == 0 {
		bullet("No timeline events recorded.")
	} else {
		for _, ev := range evs {
			bullet(fmt.Sprintf("%s [%s] %s - %s", ev.Timestamp.Format("2006-01-02"), ev.Type, ev.Title, ev.Description))
		}
	}
	pdf.Ln(2)

	section("Related Alerts")
	if len(als) == 0 {
		bullet("No related alerts.")
	} else {
		for _, a := range als {
			status := "open"
			if a.Acknowledged {
				status = "acknowledged"
			}
			bullet(fmt.Sprintf("[%s] %s (rule: %s, %s) - %s", strings.ToUpper(a.Severity), a.Title, a.RuleName, status, a.CreatedAt.Format(time.RFC3339)))
		}
	}

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BuildEntityReportCSV renders the same dossier as a sectioned CSV: each
// section starts with a header row naming its columns, sections are
// separated by a blank row. Rows have varying field counts across sections
// (csv.Writer, unlike csv.Reader, never validates field-count consistency),
// so this isn't a single flat table — it's meant for an analyst to open in a
// spreadsheet and scroll through, not to be machine-parsed as one uniform
// table.
func BuildEntityReportCSV(w io.Writer, e *Entity, neighbors []*Entity, edges []*Relationship, dets []reportDetection, evs []reportEvent, als []reportAlert) error {
	cw := csvsafe.NewWriter(w)
	defer cw.Flush()

	write := func(fields ...string) error { return cw.Write(fields) }

	if err := write("ENTITY DOSSIER"); err != nil {
		return err
	}
	if err := write("Entity ID", e.ID); err != nil {
		return err
	}
	if err := write("Type", e.Type); err != nil {
		return err
	}
	if err := write("Classification", strings.ToUpper(e.Classification)); err != nil {
		return err
	}
	if err := write("Generated", time.Now().Format(time.RFC3339)); err != nil {
		return err
	}
	if err := write(); err != nil {
		return err
	}

	if err := write("ATTRIBUTES"); err != nil {
		return err
	}
	if err := write("Key", "Value"); err != nil {
		return err
	}
	for _, k := range sortedKeys(e.Properties) {
		if err := write(k, fmt.Sprintf("%v", e.Properties[k])); err != nil {
			return err
		}
	}
	if err := write(); err != nil {
		return err
	}

	if err := write("GRAPH CONNECTIONS"); err != nil {
		return err
	}
	if err := write("Relationship", "Related Entity", "Related Entity ID"); err != nil {
		return err
	}
	byID := map[string]*Entity{}
	for _, n := range neighbors {
		byID[n.ID] = n
	}
	for _, r := range edges {
		other := r.EntityIDTo
		if other == e.ID {
			other = r.EntityIDFrom
		}
		otherLabel := other
		if n, ok := byID[other]; ok {
			otherLabel = labelOf(n)
		}
		if err := write(r.Type, otherLabel, other); err != nil {
			return err
		}
	}
	if err := write(); err != nil {
		return err
	}

	if err := write("SENSOR SIGHTINGS"); err != nil {
		return err
	}
	if err := write("Time", "Sensor", "Kind", "Confidence", "Area"); err != nil {
		return err
	}
	for _, d := range dets {
		if err := write(d.Timestamp.Format(time.RFC3339), d.SensorName, d.Kind, fmt.Sprintf("%.0f%%", d.Confidence*100), d.Area); err != nil {
			return err
		}
	}
	if err := write(); err != nil {
		return err
	}

	if err := write("TIMELINE EVENTS"); err != nil {
		return err
	}
	if err := write("Date", "Type", "Title", "Description"); err != nil {
		return err
	}
	for _, ev := range evs {
		if err := write(ev.Timestamp.Format("2006-01-02"), ev.Type, ev.Title, ev.Description); err != nil {
			return err
		}
	}
	if err := write(); err != nil {
		return err
	}

	if err := write("ALERTS"); err != nil {
		return err
	}
	if err := write("Severity", "Title", "Rule", "Status", "Created At"); err != nil {
		return err
	}
	for _, a := range als {
		status := "open"
		if a.Acknowledged {
			status = "acknowledged"
		}
		if err := write(strings.ToUpper(a.Severity), a.Title, a.RuleName, status, a.CreatedAt.Format(time.RFC3339)); err != nil {
			return err
		}
	}

	cw.Flush()
	return cw.Error()
}
