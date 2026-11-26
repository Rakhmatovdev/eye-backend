package entities

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"intelligence-platform/internal/classification"
	apperrors "intelligence-platform/pkg/errors"
)

const importFileLimit = 5 << 20
const importRowLimit = 10000
const importColumnLimit = 200

type ImportMapping struct {
	Columns               []string `json:"columns"`
	DefaultType           string   `json:"default_type"`
	DefaultClassification string   `json:"default_classification"`
}
type ImportColumn struct {
	Index  int    `json:"index"`
	Name   string `json:"name"`
	Target string `json:"target"`
}
type ImportInspection struct {
	Columns    []ImportColumn `json:"columns"`
	SampleRows [][]string     `json:"sample_rows"`
	TotalRows  int            `json:"total_rows"`
	Sheets     []string       `json:"sheets"`
	Sheet      string         `json:"sheet"`
	Errors     []string       `json:"errors"`
}
type importTableRow struct {
	Index int
	Cells []string
}
type importTable struct {
	Headers []string
	Rows    []importTableRow
	Sheets  []string
	Sheet   string
	Errors  []string
}

// Numeric analytics imports reuse the bounded CSV/XLSX parser without entity writes.
func ReadAnalyticsTable(filename string, data []byte, sheet string) ([]string, [][]string, error) {
	if len(data) > importFileLimit {
		return nil, nil, fmt.Errorf("file exceeds 5 MiB")
	}
	t, err := parseImportTable(filename, data, sheet)
	if err != nil {
		return nil, nil, err
	}
	if len(t.Errors) > 0 {
		return nil, nil, fmt.Errorf("invalid rows: %s", strings.Join(t.Errors, "; "))
	}
	if len(t.Rows) > 1000 {
		return nil, nil, fmt.Errorf("at most 1000 analytics rows are supported")
	}
	rows := make([][]string, 0, len(t.Rows))
	for _, row := range t.Rows {
		rows = append(rows, row.Cells)
	}
	return t.Headers, rows, nil
}

func readImportFile(header *multipart.FileHeader) ([]byte, error) {
	if header.Size > importFileLimit {
		return nil, fmt.Errorf("file exceeds 5 MiB")
	}
	f, err := header.Open()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, importFileLimit+1))
	if err != nil {
		return nil, err
	}
	if len(b) > importFileLimit {
		return nil, fmt.Errorf("file exceeds 5 MiB")
	}
	return b, nil
}
func parseImportTable(filename string, b []byte, sheet string) (*importTable, error) {
	if strings.HasSuffix(strings.ToLower(filename), ".xlsx") {
		return readImportWorkbook(b, sheet)
	}
	if !strings.HasSuffix(strings.ToLower(filename), ".csv") {
		return nil, fmt.Errorf("column mapping supports CSV and XLSX files")
	}
	if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return nil, fmt.Errorf("CSV must use UTF-8 text encoding")
	}
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})))
	r.FieldsPerRecord = -1
	headers, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("cannot read CSV header: %w", err)
	}
	if len(headers) > importColumnLimit {
		return nil, fmt.Errorf("at most 200 columns are supported")
	}
	t := &importTable{Headers: headers, Rows: []importTableRow{}, Sheets: []string{}, Errors: []string{}}
	for index := 0; ; index++ {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if index >= importRowLimit {
			return nil, fmt.Errorf("at most 10000 data rows are supported")
		}
		if err != nil {
			t.Errors = append(t.Errors, fmt.Sprintf("row %d: %s", index+2, err))
			continue
		}
		if len(row) != len(headers) {
			t.Errors = append(t.Errors, fmt.Sprintf("row %d: expected %d cells, got %d", index+2, len(headers), len(row)))
			continue
		}
		t.Rows = append(t.Rows, importTableRow{Index: index, Cells: row})
	}
	return t, nil
}
func suggestImportTarget(header string) string {
	h := normalizeHeader(strings.TrimPrefix(header, "\ufeff"))
	aliases := map[string]string{"full_name": "name", "fio": "name", "f.i.o.": "name", "ism": "name", "ism_familiya": "name", "фио": "name", "имя": "name", "entity_type": "type", "turi": "type", "тип": "type", "maxfiylik": "classification", "manba": "source_id", "source": "source_id", "telefon": "phone", "телефон": "phone", "e-mail": "email"}
	if target, ok := aliases[h]; ok {
		return target
	}
	if importTargetPattern.MatchString(h) {
		return h
	}
	return ""
}

var importTargetPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func mapImportTable(t *importTable, m *ImportMapping) ([]ImportEntityRow, []string, error) {
	if m == nil {
		m = &ImportMapping{Columns: make([]string, len(t.Headers))}
		for i, h := range t.Headers {
			m.Columns[i] = suggestImportTarget(h)
		}
	}
	if len(m.Columns) != len(t.Headers) {
		return nil, nil, fmt.Errorf("mapping must contain one target per column")
	}
	seen := map[string]bool{}
	for i, target := range m.Columns {
		target = strings.TrimSpace(target)
		m.Columns[i] = target
		if target == "" {
			continue
		}
		if !importTargetPattern.MatchString(target) || seen[target] {
			return nil, nil, fmt.Errorf("mapping targets must be unique lowercase field names")
		}
		seen[target] = true
	}
	if !seen["type"] && strings.TrimSpace(m.DefaultType) == "" {
		return nil, nil, fmt.Errorf("map type or choose a default entity type")
	}
	if !seen["classification"] && m.DefaultClassification == "" {
		return nil, nil, fmt.Errorf("map classification or choose a default classification")
	}
	if len(m.DefaultType) > 40 {
		return nil, nil, fmt.Errorf("default type is too long")
	}
	if m.DefaultClassification != "" {
		if _, ok := classification.RequiredLevel(m.DefaultClassification); !ok {
			return nil, nil, fmt.Errorf("invalid default classification")
		}
	}
	rows := []ImportEntityRow{}
	errs := append([]string{}, t.Errors...)
	for _, raw := range t.Rows {
		e := ImportEntityRow{Index: raw.Index, Type: strings.TrimSpace(m.DefaultType), Classification: m.DefaultClassification, Properties: map[string]interface{}{}}
		for i, target := range m.Columns {
			if target == "" {
				continue
			}
			value := strings.TrimSpace(raw.Cells[i])
			switch target {
			case "type":
				e.Type = value
			case "classification":
				e.Classification = value
			case "source_id":
				e.SourceID = value
			default:
				if value != "" {
					e.Properties[target] = value
				}
			}
		}
		if e.Type == "" || len(e.Type) > 40 {
			errs = append(errs, fmt.Sprintf("row %d: entity type is required (max 40 characters)", raw.Index+2))
			continue
		}
		if _, ok := classification.RequiredLevel(e.Classification); !ok {
			errs = append(errs, fmt.Sprintf("row %d: invalid classification %q", raw.Index+2, e.Classification))
			continue
		}
		rows = append(rows, e)
	}
	return rows, errs, nil
}
func (h *Handler) InspectImport(c *gin.Context) {
	header, err := c.FormFile("file")
	if err != nil {
		apperrors.FailMsg(c, 400, "file is required")
		return
	}
	b, err := readImportFile(header)
	if err != nil {
		apperrors.FailMsg(c, 400, err.Error())
		return
	}
	t, err := parseImportTable(header.Filename, b, c.PostForm("sheet"))
	if err != nil {
		apperrors.FailMsg(c, 400, err.Error())
		return
	}
	out := ImportInspection{Columns: []ImportColumn{}, SampleRows: [][]string{}, TotalRows: len(t.Rows), Sheets: t.Sheets, Sheet: t.Sheet, Errors: t.Errors}
	for i, h := range t.Headers {
		out.Columns = append(out.Columns, ImportColumn{Index: i, Name: h, Target: suggestImportTarget(h)})
	}
	for i, row := range t.Rows {
		if i >= 5 {
			break
		}
		out.SampleRows = append(out.SampleRows, row.Cells)
	}
	apperrors.OK(c, out)
}
func parseMapping(raw string) (*ImportMapping, error) {
	if raw == "" {
		return nil, nil
	}
	var m ImportMapping
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, fmt.Errorf("invalid mapping")
	}
	return &m, nil
}
