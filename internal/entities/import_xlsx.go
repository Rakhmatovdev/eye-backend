package entities

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
)

// Read bounded SpreadsheetML parts without extracting archives to disk or
// executing formulas. Shared and inline strings retain their original text.
type xlsxText struct {
	Text string `xml:"t"`
	Runs []struct {
		Text string `xml:"t"`
	} `xml:"r"`
}

func (t xlsxText) value() string {
	if len(t.Runs) == 0 {
		return t.Text
	}
	var b strings.Builder
	b.WriteString(t.Text)
	for _, r := range t.Runs {
		b.WriteString(r.Text)
	}
	return b.String()
}
func readImportWorkbook(data []byte, selected string) (*importTable, error) {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("invalid XLSX archive")
	}
	if len(z.File) > 2000 {
		return nil, fmt.Errorf("workbook has too many parts")
	}
	parts := map[string]*zip.File{}
	var expanded uint64
	for _, f := range z.File {
		if f.UncompressedSize64 > 32<<20 {
			return nil, fmt.Errorf("workbook part exceeds expanded limit")
		}
		expanded += f.UncompressedSize64
		if expanded > 32<<20 {
			return nil, fmt.Errorf("workbook exceeds the 32 MiB expanded limit")
		}
		if _, exists := parts[f.Name]; exists {
			return nil, fmt.Errorf("duplicate workbook part")
		}
		parts[f.Name] = f
	}
	readXML := func(name string, dest interface{}) error {
		f := parts[name]
		if f == nil {
			return fmt.Errorf("missing workbook part %s", name)
		}
		if f.UncompressedSize64 > 16<<20 {
			return fmt.Errorf("workbook XML part is too large")
		}
		r, err := f.Open()
		if err != nil {
			return err
		}
		defer r.Close()
		return xml.NewDecoder(io.LimitReader(r, 16<<20)).Decode(dest)
	}
	var workbook struct {
		Sheets []struct {
			Name string `xml:"name,attr"`
			ID   string `xml:"id,attr"`
		} `xml:"sheets>sheet"`
	}
	if err = readXML("xl/workbook.xml", &workbook); err != nil {
		return nil, err
	}
	if len(workbook.Sheets) == 0 || len(workbook.Sheets) > 100 {
		return nil, fmt.Errorf("workbook must contain 1–100 sheets")
	}
	var rels struct {
		Items []struct {
			ID     string `xml:"Id,attr"`
			Target string `xml:"Target,attr"`
			Mode   string `xml:"TargetMode,attr"`
		} `xml:"Relationship"`
	}
	if err = readXML("xl/_rels/workbook.xml.rels", &rels); err != nil {
		return nil, err
	}
	if selected == "" {
		selected = workbook.Sheets[0].Name
	}
	sheetID := ""
	t := &importTable{Rows: []importTableRow{}, Sheets: []string{}, Sheet: selected, Errors: []string{}}
	for _, s := range workbook.Sheets {
		t.Sheets = append(t.Sheets, s.Name)
		if s.Name == selected {
			sheetID = s.ID
		}
	}
	if sheetID == "" {
		return nil, fmt.Errorf("selected sheet does not exist")
	}
	sheetPath := ""
	for _, r := range rels.Items {
		if r.ID != sheetID {
			continue
		}
		if r.Mode == "External" {
			return nil, fmt.Errorf("external worksheets are unsupported")
		}
		if strings.HasPrefix(r.Target, "/") {
			sheetPath = path.Clean(strings.TrimPrefix(r.Target, "/"))
		} else {
			sheetPath = path.Join("xl", r.Target)
		}
	}
	if !strings.HasPrefix(sheetPath, "xl/") {
		return nil, fmt.Errorf("invalid worksheet path")
	}
	var shared struct {
		Items []xlsxText `xml:"si"`
	}
	if parts["xl/sharedStrings.xml"] != nil {
		if err = readXML("xl/sharedStrings.xml", &shared); err != nil {
			return nil, err
		}
	}
	var sheet struct {
		Rows []struct {
			Number int `xml:"r,attr"`
			Cells  []struct {
				Ref     string   `xml:"r,attr"`
				Type    string   `xml:"t,attr"`
				Value   string   `xml:"v"`
				Formula *string  `xml:"f"`
				Inline  xlsxText `xml:"is"`
			} `xml:"c"`
		} `xml:"sheetData>row"`
	}
	if err = readXML(sheetPath, &sheet); err != nil {
		return nil, fmt.Errorf("cannot read worksheet: %w", err)
	}
	if len(sheet.Rows) > importRowLimit+1 {
		return nil, fmt.Errorf("at most 10000 data rows are supported")
	}
	for i, row := range sheet.Rows {
		rowNumber := i + 1
		if row.Number > 0 {
			rowNumber = row.Number
		}
		cells := []string{}
		bad := ""
		seen := map[int]bool{}
		for ordinal, c := range row.Cells {
			col := ordinal
			if c.Ref != "" {
				col, err = xlsxColumn(c.Ref)
				if err != nil {
					return nil, err
				}
			}
			if col >= importColumnLimit || seen[col] {
				return nil, fmt.Errorf("worksheet has too many or repeated columns")
			}
			seen[col] = true
			for len(cells) <= col {
				cells = append(cells, "")
			}
			if c.Formula != nil {
				bad = "formula cells must be replaced with values before importing"
				continue
			}
			value := c.Value
			switch c.Type {
			case "s":
				index, e := strconv.Atoi(c.Value)
				if e != nil || index < 0 || index >= len(shared.Items) {
					return nil, fmt.Errorf("invalid shared string index")
				}
				value = shared.Items[index].value()
			case "inlineStr":
				value = c.Inline.value()
			case "b":
				if value == "1" {
					value = "true"
				} else if value == "0" {
					value = "false"
				} else {
					bad = "invalid boolean cell"
				}
			case "e":
				bad = "worksheet contains an error cell"
			}
			if len(value) > 32768 {
				return nil, fmt.Errorf("cell value is too long")
			}
			cells[col] = value
		}
		if i == 0 {
			if bad != "" {
				return nil, fmt.Errorf("invalid header: %s", bad)
			}
			if len(cells) == 0 {
				return nil, fmt.Errorf("worksheet header is empty")
			}
			t.Headers = cells
			continue
		}
		if bad != "" {
			t.Errors = append(t.Errors, fmt.Sprintf("row %d: %s", rowNumber, bad))
			continue
		}
		if len(cells) > len(t.Headers) {
			t.Errors = append(t.Errors, fmt.Sprintf("row %d: cells extend beyond the header", rowNumber))
			continue
		}
		for len(cells) < len(t.Headers) {
			cells = append(cells, "")
		}
		empty := true
		for _, v := range cells {
			if strings.TrimSpace(v) != "" {
				empty = false
				break
			}
		}
		if empty {
			continue
		}
		t.Rows = append(t.Rows, importTableRow{Index: rowNumber - 2, Cells: cells})
	}
	if len(t.Headers) == 0 {
		return nil, fmt.Errorf("worksheet is empty")
	}
	return t, nil
}
func xlsxColumn(ref string) (int, error) {
	n := 0
	letters := 0
	for _, r := range ref {
		if r < 'A' || r > 'Z' {
			break
		}
		n = n*26 + int(r-'A'+1)
		letters++
		if n > importColumnLimit {
			return 0, fmt.Errorf("at most 200 columns are supported")
		}
	}
	row, err := strconv.Atoi(ref[letters:])
	if letters == 0 || err != nil || row < 1 || row > 1048576 {
		return 0, fmt.Errorf("invalid cell reference")
	}
	return n - 1, nil
}
