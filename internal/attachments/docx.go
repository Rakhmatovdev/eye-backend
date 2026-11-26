package attachments

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

// Read only the document body; no filesystem extraction, macros or external relationships.
func extractDOCX(data []byte) (string, error) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", fmt.Errorf("invalid DOCX: %w", err)
	}
	for _, file := range archive.File {
		if file.Name != "word/document.xml" {
			continue
		}
		if file.UncompressedSize64 > maxExtractedText {
			return "", fmt.Errorf("DOCX document XML exceeds extraction limit")
		}
		source, err := file.Open()
		if err != nil {
			return "", err
		}
		defer source.Close()
		raw, err := io.ReadAll(io.LimitReader(source, maxExtractedText+1))
		if err != nil {
			return "", err
		}
		if len(raw) > maxExtractedText {
			return "", fmt.Errorf("DOCX extraction limit exceeded")
		}
		decoder := xml.NewDecoder(bytes.NewReader(raw))
		var out strings.Builder
		depth := 0
		inside := false
		for {
			token, err := decoder.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				return "", fmt.Errorf("invalid document XML: %w", err)
			}
			switch t := token.(type) {
			case xml.StartElement:
				if t.Name.Local == "t" {
					inside = true
					depth++
				}
				if t.Name.Local == "tab" {
					out.WriteByte('\t')
				}
				if t.Name.Local == "br" || t.Name.Local == "cr" {
					out.WriteByte('\n')
				}
			case xml.CharData:
				if inside {
					out.Write(t)
				}
			case xml.EndElement:
				if t.Name.Local == "t" {
					depth--
					inside = depth > 0
				}
				if t.Name.Local == "p" {
					out.WriteByte('\n')
				}
				if t.Name.Local == "tc" {
					out.WriteByte('\t')
				}
			}
		}
		return strings.TrimSpace(out.String()), nil
	}
	return "", fmt.Errorf("DOCX document body is missing")
}
