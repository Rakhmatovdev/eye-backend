package cases

import (
	"bytes"
	"context"
	"fmt"
	"intelligence-platform/pkg/csvsafe"
	"io"
	"strings"
	"time"

	"intelligence-platform/internal/entities"

	"github.com/jung-kurt/gofpdf"
	"go.mongodb.org/mongo-driver/bson"
)

// This file implements GET /cases/:id/report (markdown), .../report/pdf and
// .../report/csv — the same case dossier in three formats: case meta, linked
// entities each with a mini summary, and a merged timeline. Related
// alerts/events live in sibling packages' collections; this queries them
// directly by name (same convention internal/ai's grounding queries and
// internal/entities' report.go use) rather than importing those packages, to
// keep this self-contained.

// reportEntitySummary is a linked entity plus a one-line mini-summary.
type reportEntitySummary struct {
	ID             string
	Label          string
	Type           string
	Classification string
	Summary        string
}

// reportTimelineItem is one row of the merged case timeline.
type reportTimelineItem struct {
	EntityID    string
	EntityLabel string
	Timestamp   time.Time
	Title       string
	Description string
	Type        string
}

// reportCaseAlert is one alert related to any entity linked to the case.
type reportCaseAlert struct {
	EntityLabel  string
	RuleName     string
	Severity     string
	Title        string
	Acknowledged bool
	CreatedAt    time.Time
}

// GenerateReport assembles the full markdown dossier for a case: case meta,
// linked entities each with a mini-summary, and a merged timeline of events
// + related alerts across every linked entity.
func (s *Service) GenerateReport(ctx context.Context, id string) (string, error) {
	return s.GenerateReportWithAccess(ctx, id, 0, false)
}

func (s *Service) GenerateReportWithAccess(ctx context.Context, id string, clearance int, admin bool) (string, error) {
	c, summaries, timeline, alerts, err := s.fetchReportInputs(ctx, id, clearance, admin)
	if err != nil {
		return "", err
	}
	return BuildCaseReportMarkdown(c, summaries, timeline, alerts), nil
}

// GenerateReportPDF assembles the same dossier as a PDF file.
func (s *Service) GenerateReportPDF(ctx context.Context, id string) ([]byte, error) {
	return s.GenerateReportPDFWithAccess(ctx, id, 0, false)
}

func (s *Service) GenerateReportPDFWithAccess(ctx context.Context, id string, clearance int, admin bool) ([]byte, error) {
	c, summaries, timeline, alerts, err := s.fetchReportInputs(ctx, id, clearance, admin)
	if err != nil {
		return nil, err
	}
	return BuildCaseReportPDF(c, summaries, timeline, alerts)
}

// GenerateReportCSV assembles the same dossier as a sectioned CSV, written
// directly to w.
func (s *Service) GenerateReportCSV(ctx context.Context, id string, w io.Writer) error {
	return s.GenerateReportCSVWithAccess(ctx, id, 0, false, w)
}

func (s *Service) GenerateReportCSVWithAccess(ctx context.Context, id string, clearance int, admin bool, w io.Writer) error {
	c, summaries, timeline, alerts, err := s.fetchReportInputs(ctx, id, clearance, admin)
	if err != nil {
		return err
	}
	return BuildCaseReportCSV(w, c, summaries, timeline, alerts)
}

// fetchReportInputs gathers every piece of data the three report formats
// need, so each format's builder only ever does formatting — never its own
// Mongo query.
func (s *Service) fetchReportInputs(ctx context.Context, id string, clearance int, admin bool) (*Case, []reportEntitySummary, []reportTimelineItem, []reportCaseAlert, error) {
	c, err := s.Get(ctx, id)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	ents, err := s.GetEntitiesAccessible(ctx, id, clearance, admin)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	summaries := make([]reportEntitySummary, 0, len(ents))
	entityIDs := make([]string, 0, len(ents))
	labelByID := map[string]string{}
	for _, e := range ents {
		label := labelOf(e)
		labelByID[e.ID] = label
		entityIDs = append(entityIDs, e.ID)
		summaries = append(summaries, reportEntitySummary{
			ID:             e.ID,
			Label:          label,
			Type:           e.Type,
			Classification: e.Classification,
			Summary:        miniSummaryOf(e),
		})
	}

	timeline, err := s.reportTimeline(ctx, entityIDs, labelByID)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	alerts, err := s.reportAlerts(ctx, entityIDs, labelByID)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	return c, summaries, timeline, alerts, nil
}

func (s *Service) reportTimeline(ctx context.Context, entityIDs []string, labelByID map[string]string) ([]reportTimelineItem, error) {
	if len(entityIDs) == 0 {
		return nil, nil
	}
	cur, err := s.db.Collection("events").Find(ctx, bson.M{"entity_id": bson.M{"$in": entityIDs}})
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	var rows []struct {
		EntityID    string    `bson:"entity_id"`
		Title       string    `bson:"title"`
		Description string    `bson:"description"`
		Type        string    `bson:"type"`
		Timestamp   time.Time `bson:"timestamp"`
	}
	if err := cur.All(ctx, &rows); err != nil {
		return nil, err
	}

	out := make([]reportTimelineItem, 0, len(rows))
	for _, r := range rows {
		out = append(out, reportTimelineItem{
			EntityID:    r.EntityID,
			EntityLabel: labelByID[r.EntityID],
			Timestamp:   r.Timestamp,
			Title:       r.Title,
			Description: r.Description,
			Type:        r.Type,
		})
	}
	return out, nil
}

func (s *Service) reportAlerts(ctx context.Context, entityIDs []string, labelByID map[string]string) ([]reportCaseAlert, error) {
	if len(entityIDs) == 0 {
		return nil, nil
	}
	cur, err := s.db.Collection("alerts").Find(ctx, bson.M{"entity_id": bson.M{"$in": entityIDs}})
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	var rows []struct {
		EntityID     string    `bson:"entity_id"`
		RuleName     string    `bson:"rule_name"`
		Severity     string    `bson:"severity"`
		Title        string    `bson:"title"`
		Acknowledged bool      `bson:"acknowledged"`
		CreatedAt    time.Time `bson:"created_at"`
	}
	if err := cur.All(ctx, &rows); err != nil {
		return nil, err
	}

	out := make([]reportCaseAlert, 0, len(rows))
	for _, r := range rows {
		out = append(out, reportCaseAlert{
			EntityLabel:  labelByID[r.EntityID],
			RuleName:     r.RuleName,
			Severity:     r.Severity,
			Title:        r.Title,
			Acknowledged: r.Acknowledged,
			CreatedAt:    r.CreatedAt,
		})
	}
	return out, nil
}

/* ------------------------------ pure logic --------------------------------
   BuildCaseReportMarkdown / labelOf / miniSummaryOf take only already-fetched
   Go values, so they're unit-testable with fake data (report_test.go). */

// BuildCaseReportMarkdown assembles the full case dossier markdown.
func BuildCaseReportMarkdown(c *Case, ents []reportEntitySummary, timeline []reportTimelineItem, alerts []reportCaseAlert) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Case Dossier: %s\n\n", c.Title)
	fmt.Fprintf(&b, "**Case ID:** `%s`  \n", c.ID)
	fmt.Fprintf(&b, "**Status:** %s  \n", c.Status)
	fmt.Fprintf(&b, "**Priority:** %s  \n", c.Priority)
	fmt.Fprintf(&b, "**Classification:** %s  \n", strings.ToUpper(c.Classification))
	fmt.Fprintf(&b, "**Owner:** %s  \n", c.OwnerID)
	fmt.Fprintf(&b, "**Opened:** %s  \n", c.CreatedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "**Generated:** %s\n\n", time.Now().Format(time.RFC3339))

	if c.Description != "" {
		fmt.Fprintf(&b, "## Summary\n\n%s\n\n", c.Description)
	}

	b.WriteString("## Linked Entities\n\n")
	if len(ents) == 0 {
		b.WriteString("_No entities linked to this case._\n\n")
	} else {
		for _, e := range ents {
			fmt.Fprintf(&b, "### %s (`%s`)\n\n", e.Label, e.ID)
			fmt.Fprintf(&b, "- **Type:** %s\n", e.Type)
			fmt.Fprintf(&b, "- **Classification:** %s\n", strings.ToUpper(e.Classification))
			fmt.Fprintf(&b, "- **Summary:** %s\n\n", e.Summary)
		}
	}

	b.WriteString("## Timeline\n\n")
	if len(timeline) == 0 {
		b.WriteString("_No timeline events recorded for linked entities._\n\n")
	} else {
		for _, ev := range sortedTimeline(timeline) {
			fmt.Fprintf(&b, "- **%s** [%s] %s (%s) — %s\n",
				ev.Timestamp.Format("2006-01-02"), ev.Type, ev.Title, ev.EntityLabel, ev.Description)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Related Alerts\n\n")
	if len(alerts) == 0 {
		b.WriteString("_No related alerts._\n\n")
	} else {
		for _, a := range alerts {
			status := "open"
			if a.Acknowledged {
				status = "acknowledged"
			}
			fmt.Fprintf(&b, "- **[%s]** %s (%s, rule: %s, %s) — %s\n",
				strings.ToUpper(a.Severity), a.Title, a.EntityLabel, a.RuleName, status, a.CreatedAt.Format(time.RFC3339))
		}
		b.WriteString("\n")
	}

	return b.String()
}

// sanitizePDF guards against gofpdf's core fonts (Helvetica/Times/Courier),
// which only encode WinAnsi/cp1252 (roughly Latin-1 plus a handful of
// typographic extras) — a rune outside that range would otherwise render as
// garbage or panic. This project's real/demo case data is Latin-script
// (English, Uzbek Latin), so this is a no-op in practice; it exists purely
// as a safety net rather than full Unicode-in-PDF support (which would need
// an embedded TTF font via AddUTF8Font). Mirrors internal/entities' own
// sanitizePDF (kept local/unexported — same reasoning as labelOf below).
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

// BuildCaseReportPDF renders the same dossier as BuildCaseReportMarkdown into
// a single-page-flow PDF document.
func BuildCaseReportPDF(c *Case, ents []reportEntitySummary, timeline []reportTimelineItem, alerts []reportCaseAlert) ([]byte, error) {
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetAutoPageBreak(true, 15)
	pdf.AddPage()

	pdf.SetFont("Helvetica", "B", 18)
	pdf.MultiCell(0, 9, sanitizePDF("Case Dossier: "+c.Title), "", "L", false)
	pdf.SetFont("Helvetica", "", 10)
	pdf.CellFormat(0, 6, sanitizePDF("Case ID: "+c.ID), "", 1, "L", false, 0, "")
	pdf.CellFormat(0, 6, sanitizePDF("Status: "+c.Status), "", 1, "L", false, 0, "")
	pdf.CellFormat(0, 6, sanitizePDF("Priority: "+c.Priority), "", 1, "L", false, 0, "")
	pdf.CellFormat(0, 6, sanitizePDF("Classification: "+strings.ToUpper(c.Classification)), "", 1, "L", false, 0, "")
	pdf.CellFormat(0, 6, sanitizePDF("Owner: "+c.OwnerID), "", 1, "L", false, 0, "")
	pdf.CellFormat(0, 6, sanitizePDF("Opened: "+c.CreatedAt.Format(time.RFC3339)), "", 1, "L", false, 0, "")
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

	if c.Description != "" {
		section("Summary")
		pdf.MultiCell(0, 5, sanitizePDF(c.Description), "", "L", false)
		pdf.Ln(2)
	}

	section("Linked Entities")
	if len(ents) == 0 {
		bullet("No entities linked to this case.")
	} else {
		for _, e := range ents {
			pdf.SetFont("Helvetica", "B", 11)
			pdf.CellFormat(0, 6, sanitizePDF(fmt.Sprintf("%s (%s)", e.Label, e.ID)), "", 1, "L", false, 0, "")
			pdf.SetFont("Helvetica", "", 10)
			bullet(fmt.Sprintf("Type: %s", e.Type))
			bullet(fmt.Sprintf("Classification: %s", strings.ToUpper(e.Classification)))
			bullet(fmt.Sprintf("Summary: %s", e.Summary))
			pdf.Ln(1)
		}
	}
	pdf.Ln(2)

	section("Timeline")
	if len(timeline) == 0 {
		bullet("No timeline events recorded for linked entities.")
	} else {
		for _, ev := range sortedTimeline(timeline) {
			bullet(fmt.Sprintf("%s [%s] %s (%s) - %s", ev.Timestamp.Format("2006-01-02"), ev.Type, ev.Title, ev.EntityLabel, ev.Description))
		}
	}
	pdf.Ln(2)

	section("Related Alerts")
	if len(alerts) == 0 {
		bullet("No related alerts.")
	} else {
		for _, a := range alerts {
			status := "open"
			if a.Acknowledged {
				status = "acknowledged"
			}
			bullet(fmt.Sprintf("[%s] %s (%s, rule: %s, %s) - %s", strings.ToUpper(a.Severity), a.Title, a.EntityLabel, a.RuleName, status, a.CreatedAt.Format(time.RFC3339)))
		}
	}

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BuildCaseReportCSV renders the same dossier as a sectioned CSV: each
// section starts with a header row naming its columns, sections are
// separated by a blank row. Rows have varying field counts across sections
// (csv.Writer, unlike csv.Reader, never validates field-count consistency),
// so this isn't a single flat table — it's meant for an analyst to open in a
// spreadsheet and scroll through, not to be machine-parsed as one uniform
// table.
func BuildCaseReportCSV(w io.Writer, c *Case, ents []reportEntitySummary, timeline []reportTimelineItem, alerts []reportCaseAlert) error {
	cw := csvsafe.NewWriter(w)
	defer cw.Flush()

	write := func(fields ...string) error { return cw.Write(fields) }

	if err := write("CASE DOSSIER"); err != nil {
		return err
	}
	if err := write("Case ID", c.ID); err != nil {
		return err
	}
	if err := write("Title", c.Title); err != nil {
		return err
	}
	if err := write("Status", c.Status); err != nil {
		return err
	}
	if err := write("Priority", c.Priority); err != nil {
		return err
	}
	if err := write("Classification", strings.ToUpper(c.Classification)); err != nil {
		return err
	}
	if err := write("Owner", c.OwnerID); err != nil {
		return err
	}
	if err := write("Opened", c.CreatedAt.Format(time.RFC3339)); err != nil {
		return err
	}
	if err := write("Generated", time.Now().Format(time.RFC3339)); err != nil {
		return err
	}
	if err := write(); err != nil {
		return err
	}

	if err := write("LINKED ENTITIES"); err != nil {
		return err
	}
	if err := write("Entity ID", "Label", "Type", "Classification", "Summary"); err != nil {
		return err
	}
	for _, e := range ents {
		if err := write(e.ID, e.Label, e.Type, strings.ToUpper(e.Classification), e.Summary); err != nil {
			return err
		}
	}
	if err := write(); err != nil {
		return err
	}

	if err := write("TIMELINE"); err != nil {
		return err
	}
	if err := write("Date", "Type", "Title", "Entity", "Description"); err != nil {
		return err
	}
	for _, ev := range sortedTimeline(timeline) {
		if err := write(ev.Timestamp.Format("2006-01-02"), ev.Type, ev.Title, ev.EntityLabel, ev.Description); err != nil {
			return err
		}
	}
	if err := write(); err != nil {
		return err
	}

	if err := write("ALERTS"); err != nil {
		return err
	}
	if err := write("Severity", "Title", "Entity", "Rule", "Status", "Created At"); err != nil {
		return err
	}
	for _, a := range alerts {
		status := "open"
		if a.Acknowledged {
			status = "acknowledged"
		}
		if err := write(strings.ToUpper(a.Severity), a.Title, a.EntityLabel, a.RuleName, status, a.CreatedAt.Format(time.RFC3339)); err != nil {
			return err
		}
	}

	cw.Flush()
	return cw.Error()
}

func sortedTimeline(items []reportTimelineItem) []reportTimelineItem {
	out := make([]reportTimelineItem, len(items))
	copy(out, items)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1].Timestamp.After(out[j].Timestamp); j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// labelOf picks a human-readable label from an entity's free-form
// properties: "label" wins, then "name", then falls back to the entity ID.
// Mirrors internal/entities' own labelOf helper (kept local/unexported to
// avoid exporting an implementation detail across the package boundary).
func labelOf(e *entities.Entity) string {
	if e == nil {
		return ""
	}
	if v, ok := e.Properties["label"].(string); ok && v != "" {
		return v
	}
	if v, ok := e.Properties["name"].(string); ok && v != "" {
		return v
	}
	return e.ID
}

// miniSummaryOf builds a one-line summary for a linked entity from its
// free-form properties (risk score, tags, nationality — whichever are
// present).
func miniSummaryOf(e *entities.Entity) string {
	var parts []string
	if v, ok := e.Properties["risk_score"]; ok {
		parts = append(parts, fmt.Sprintf("risk score %v", v))
	}
	if v, ok := e.Properties["nationality"].(string); ok && v != "" {
		parts = append(parts, v)
	}
	if v, ok := e.Properties["tags"].(string); ok && v != "" {
		parts = append(parts, "tags: "+v)
	}
	if len(parts) == 0 {
		return fmt.Sprintf("%s entity, classification %s", e.Type, e.Classification)
	}
	return strings.Join(parts, "; ")
}
