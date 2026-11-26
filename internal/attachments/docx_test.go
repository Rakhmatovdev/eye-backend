package attachments

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func docxFixture(t *testing.T, name, body string) []byte {
	t.Helper()
	var data bytes.Buffer
	z := zip.NewWriter(&data)
	w, e := z.Create(name)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = w.Write([]byte(body)); e != nil {
		t.Fatal(e)
	}
	if e = z.Close(); e != nil {
		t.Fatal(e)
	}
	return data.Bytes()
}
func TestDOCXPreservesParagraphsAndUnicodeWithoutExternalContent(t *testing.T) {
	raw := docxFixture(t, "word/document.xml", `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Talab: kamida 10 ta shaxs</w:t></w:r></w:p><w:p><w:r><w:t>Выполнение задач ≥ 90%</w:t></w:r></w:p></w:body></w:document>`)
	text, e := extractDOCX(raw)
	if e != nil || text != "Talab: kamida 10 ta shaxs\nВыполнение задач ≥ 90%" {
		t.Fatal(text, e)
	}
	if _, e = extractDOCX(docxFixture(t, "../external.xml", "fake")); e == nil {
		t.Fatal("document without body accepted")
	}
	if _, e = extractDOCX(docxFixture(t, "word/document.xml", strings.Repeat("x", maxExtractedText+1))); e == nil {
		t.Fatal("oversize decompressed body accepted")
	}
}
