package workspace

import (
	"bytes"
	_ "embed"
	"fmt"
	"github.com/jung-kurt/gofpdf"
	"regexp"
	"strings"
	"unicode"
)

// DejaVu supports the Latin and Cyrillic alphabets used by this workspace.
//
//go:embed fonts/DejaVuSansCondensed.ttf
var reportFont []byte

func pdfText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) {
			return -1
		}
		if r > 0xFFFF {
			return '\uFFFD'
		}
		return r
	}, s)
}

type PDFOptions struct {
	Personal, Locations, Sources, Files, Authors, Hashes bool
	Watermark                                            string
}

var emailPattern = regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`)
var pinflPattern = regexp.MustCompile(`\b\d{14}\b`)
var passportPattern = regexp.MustCompile(`\b[A-Z]{2}\s?\d{7}\b`)
var cardPattern = regexp.MustCompile(`\b(?:8600|9860|4\d{3}|5[1-5]\d{2})[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b`)
var phonePattern = regexp.MustCompile(`(?:\+?\d[\d ()\-]{7,}\d)`)
var addressPattern = regexp.MustCompile(`(?im)\b(?:address|manzil|адрес)\s*[:\-]\s*[^\n]+`)

func redactPersonal(s string) string {
	s = emailPattern.ReplaceAllString(s, "[EMAIL REDACTED]")
	s = cardPattern.ReplaceAllString(s, "[CARD REDACTED]")
	s = pinflPattern.ReplaceAllString(s, "[PINFL REDACTED]")
	s = passportPattern.ReplaceAllString(s, "[PASSPORT REDACTED]")
	return phonePattern.ReplaceAllString(s, "[PHONE REDACTED]")
}

func BuildPDF(r Report) ([]byte, error) { return BuildPDFWithOptions(r, PDFOptions{}) }
func BuildPDFWithOptions(r Report, opts PDFOptions) ([]byte, error) {
	p := gofpdf.New("P", "mm", "A4", "")
	p.SetMargins(20, 22, 20)
	p.SetAutoPageBreak(true, 22)
	p.AddUTF8FontFromBytes("DejaVu", "", reportFont)
	p.SetTitle(pdfText(r.Title), true)
	p.SetAuthor("Ko‘z", true)
	p.AliasNbPages("")
	stamp := strings.TrimSpace(opts.Watermark)
	if stamp == "" {
		stamp = fmt.Sprintf("%s // KO‘Z SOVEREIGN", strings.ToUpper(r.Classification))
	}
	p.SetHeaderFunc(func() {
		p.SetFont("DejaVu", "", 9)
		p.SetTextColor(110, 104, 94)
		p.CellFormat(110, 8, fmt.Sprintf("KO‘Z  /  CASE REPORT  /  V%d", r.Version), "", 0, "L", false, 0, "")
		p.SetTextColor(160, 48, 48)
		p.CellFormat(60, 8, pdfText(stamp), "", 1, "R", false, 0, "")
		p.Ln(3)
	})
	p.SetFooterFunc(func() {
		p.SetY(-16)
		p.SetFont("DejaVu", "", 8)
		p.SetTextColor(110, 104, 94)
		p.CellFormat(170, 6, fmt.Sprintf("%s  |  %s  |  %s  |  %d/{nb}", strings.ToUpper(r.Classification), r.Status, pdfText(stamp), p.PageNo()), "", 0, "C", false, 0, "")
	})
	p.AddPage()
	text := func(size float64, line string) {
		if opts.Personal {
			line = redactPersonal(line)
		}
		if opts.Locations {
			line = addressPattern.ReplaceAllString(line, "[ADDRESS REDACTED]")
		}
		p.SetFont("DejaVu", "", size)
		p.SetTextColor(35, 39, 45)
		p.MultiCell(170, size*0.48, pdfText(line), "", "L", false)
		p.Ln(3)
	}
	text(21, r.Title)
	author := r.CreatedBy
	if opts.Authors {
		author = "[REDACTED]"
	}
	text(9, fmt.Sprintf("Version %d · %s UTC\nAuthor: %s\nStatus: %s", r.Version, r.CreatedAt.UTC().Format("2006-01-02 15:04"), author, r.Status))
	if r.ReviewedAt != nil {
		reviewer := r.ReviewedBy
		if opts.Authors {
			reviewer = "[REDACTED]"
		}
		text(9, fmt.Sprintf("Review: %s · %s UTC\n%s", reviewer, r.ReviewedAt.UTC().Format("2006-01-02 15:04"), r.ReviewComment))
	}
	text(13, "Summary / Xulosa / Резюме")
	text(11, r.Summary)
	text(13, fmt.Sprintf("Evidence / Dalillar / Доказательства (%d)", len(r.Evidence)))
	for i, e := range r.Evidence {
		if p.GetY() > 245 {
			p.AddPage()
		}
		text(12, fmt.Sprintf("%02d  %s", i+1, e.Title))
		source := e.Source
		if opts.Sources {
			source = "[REDACTED]"
		}
		text(9, fmt.Sprintf("Source: %s\nReliability: %s · Assessment: %s\nRecorded: %s UTC", source, e.Reliability, e.Assessment, e.CreatedAt.UTC().Format("2006-01-02 15:04")))
		text(11, e.Conclusion)
		if !opts.Files {
			for _, f := range e.Files {
				hash := f.SHA256
				if opts.Hashes {
					hash = "[REDACTED]"
				}
				text(8, fmt.Sprintf("File: %s\nSHA-256: %s", f.Filename, hash))
			}
		}
	}
	if !opts.Hashes {
		text(8, "Content SHA-256: "+r.SHA256)
	}
	if opts.Personal || opts.Locations || opts.Sources || opts.Files || opts.Authors || opts.Hashes {
		text(9, "REDACTED COPY / YASHIRILGAN NUSXA")
	}
	var out bytes.Buffer
	if err := p.Output(&out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
