// Package csvsafe writes text-only CSV cells for spreadsheet exports.
package csvsafe

import (
	"encoding/csv"
	"io"
	"strings"
	"unicode"
)

type Writer struct{ *csv.Writer }

func NewWriter(w io.Writer) *Writer { return &Writer{csv.NewWriter(w)} }

// Write prevents untrusted cell values from being interpreted as formulas.
// The original record is preserved for callers that reuse it elsewhere.
func (w *Writer) Write(record []string) error {
	safe := make([]string, len(record))
	for i, value := range record {
		safe[i] = value
		trimmed := strings.TrimLeftFunc(value, unicode.IsSpace)
		if strings.HasPrefix(value, "\t") || strings.HasPrefix(value, "\r") || strings.HasPrefix(value, "\n") ||
			(len(trimmed) > 0 && strings.ContainsRune("=+-@", rune(trimmed[0]))) {
			safe[i] = "'" + value
		}
	}
	return w.Writer.Write(safe)
}
