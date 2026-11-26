package attachments

import "testing"

func TestTextualTypesAndSnippets(t *testing.T) {
	for _, row := range []struct{ contentType, filename string }{{"text/plain", "a.bin"}, {"application/json", "a.json"}, {"application/octet-stream", "a.csv"}} {
		if !textual(row.contentType, row.filename) {
			t.Fatalf("expected textual: %+v", row)
		}
	}
	if textual("image/png", "scan.png") {
		t.Fatal("image must use OCR")
	}
	snippet := textSnippet("oldingi matn va MUHIM kalitdan keyingi matn", "muhim")
	if snippet == "" {
		t.Fatal("empty search snippet")
	}
}
