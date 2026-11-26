package entities

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func TestMappedCSVPreviewValidation(t *testing.T) {
	table, err := parseImportTable("people.csv", []byte("\ufeffФИО,Телефон,Other\nАлишер,+998901234567,ignore\nbroken,row\nMalika,123,ignore\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	m := &ImportMapping{Columns: []string{"name", "phone", ""}, DefaultType: "person", DefaultClassification: "internal"}
	rows, errs, err := mapImportTable(table, m)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || len(errs) != 1 || rows[1].Index != 2 || rows[0].Properties["name"] != "Алишер" || rows[0].Properties["phone"] != "+998901234567" || len(rows[0].Properties) != 2 {
		t.Fatalf("unexpected result: %#v %#v", rows, errs)
	}
	m.Columns = []string{"name", "name", ""}
	if _, _, err := mapImportTable(table, m); err == nil {
		t.Fatal("duplicate mapping accepted")
	}
	m.Columns = []string{"name", "phone", ""}
	m.DefaultClassification = "unknown"
	if _, _, err := mapImportTable(table, m); err == nil {
		t.Fatal("unknown classification accepted")
	}
	m.DefaultClassification = "public"
	m.DefaultType = ""
	if _, _, err := mapImportTable(table, m); err == nil {
		t.Fatal("missing type accepted")
	}
	table, err = parseImportTable("data.csv", []byte("type,classification,name\nperson,secret,A\nperson,unknown,B\n,public,C\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	rows, errs, err = mapImportTable(table, nil)
	if err != nil || len(rows) != 1 || len(errs) != 2 {
		t.Fatalf("invalid mapped rows survived: %v %v %v", rows, errs, err)
	}
}
func testWorkbook(t *testing.T, worksheet string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	parts := map[string]string{
		"xl/workbook.xml":            `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="People" r:id="rId1"/><sheet name="Other" r:id="rId2"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="/xl/worksheets/sheet2.xml"/></Relationships>`,
		"xl/sharedStrings.xml":       `<sst><si><t>ФИО</t></si><si><r><t>Ali</t></r><r><t>sher</t></r></si></sst>`,
		"xl/worksheets/sheet1.xml":   worksheet,
		"xl/worksheets/sheet2.xml":   `<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>name</t></is></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>Other person</t></is></c></row></sheetData></worksheet>`,
	}
	for name, body := range parts {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
func TestWorkbookStringsSparseRowsAndFormulas(t *testing.T) {
	b := testWorkbook(t, `<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="inlineStr"><is><t>phone</t></is></c></row><row r="2"><c r="A2" t="s"><v>1</v></c><c r="B2" t="inlineStr"><is><t>+99801</t></is></c></row><row r="4"><c r="A4" t="inlineStr"><is><t>Malika</t></is></c></row><row r="5"><c r="A5"><f>1+1</f><v>2</v></c></row></sheetData></worksheet>`)
	table, err := readImportWorkbook(b, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(table.Rows) != 2 || table.Rows[0].Cells[0] != "Alisher" || table.Rows[1].Cells[1] != "" || table.Rows[1].Index != 2 || len(table.Errors) != 1 || !strings.Contains(table.Errors[0], "row 5") {
		t.Fatalf("unexpected workbook: %#v", table)
	}
	rows, _, err := mapImportTable(table, &ImportMapping{Columns: []string{"name", "phone"}, DefaultType: "person", DefaultClassification: "public"})
	if err != nil || len(rows) != 2 || rows[0].Properties["phone"] != "+99801" {
		t.Fatalf("mapping failed: %v %v", rows, err)
	}
	other, err := readImportWorkbook(b, "Other")
	if err != nil || other.Rows[0].Cells[0] != "Other person" {
		t.Fatal(other, err)
	}
	if _, err := readImportWorkbook(b, "Absent"); err == nil {
		t.Fatal("unknown sheet accepted")
	}
	if _, err := readImportWorkbook([]byte("bad archive"), ""); err == nil {
		t.Fatal("bad archive accepted")
	}
	for _, ref := range []string{"A", "1", "A0", "A1x", "ZZ1"} {
		if _, err := xlsxColumn(ref); err == nil {
			t.Fatalf("bad reference accepted: %s", ref)
		}
	}
}
func TestImportBounds(t *testing.T) {
	if _, err := parseImportTable("huge.csv", []byte("name\n"+strings.Repeat("A\n", importRowLimit+1)), ""); err == nil {
		t.Fatal("row limit ignored")
	}
	if _, err := parseImportTable("data.xls", []byte("bad"), ""); err == nil {
		t.Fatal("legacy XLS accepted")
	}
}

func TestNumericAnalyticsWorkbookUsesSameBoundedParser(t *testing.T) {
	data := testWorkbook(t, `<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>value</t></is></c><c r="B1" t="inlineStr"><is><t>observed_at</t></is></c></row><row r="2"><c r="A2"><v>95</v></c><c r="B2" t="inlineStr"><is><t>2026-10-12T10:00:00Z</t></is></c></row></sheetData></worksheet>`)
	headers, rows, err := ReadAnalyticsTable("metrics.xlsx", data, "")
	if err != nil || len(headers) != 2 || headers[0] != "value" || len(rows) != 1 || rows[0][0] != "95" {
		t.Fatal(headers, rows, err)
	}
}
