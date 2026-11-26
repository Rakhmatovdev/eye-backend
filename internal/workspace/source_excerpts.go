package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go.mongodb.org/mongo-driver/mongo"
	"intelligence-platform/internal/ai"
	"strings"
	"time"
)

type sourcePage struct {
	Page int
	Text string
}

// Only form-feed separated extraction provides page numbers. Plain text has no page.
func sourcePages(text string) []sourcePage {
	parts := strings.Split(text, "\f")
	out := []sourcePage{}
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		page := 0
		if len(parts) > 1 {
			page = i + 1
		}
		out = append(out, sourcePage{page, p})
	}
	return out
}
func sourceExcerpt(text, question string) string {
	r := []rune(text)
	if len(r) <= 1800 {
		return text
	}
	start := 0
	lower := strings.ToLower(text)
	for _, term := range strings.Fields(strings.ToLower(question)) {
		if len([]rune(term)) < 4 {
			continue
		}
		at := strings.Index(lower, term)
		if at >= 0 {
			start = len([]rune(lower[:at])) - 250
			if start < 0 {
				start = 0
			}
			break
		}
	}
	end := start + 1800
	if end > len(r) {
		end = len(r)
	}
	return string(r[start:end])
}
func (s *Service) fileCitations(ctx context.Context, caseID string, evidence []Evidence, question string, limit int) ([]ai.Evidence, error) {
	out := []ai.Evidence{}
	seen := map[string]bool{}
	if s.files == nil {
		return out, nil
	}
	for _, ev := range evidence {
		for _, file := range ev.Files {
			if len(out) >= limit {
				return out, nil
			}
			if seen[file.ID] {
				continue
			}
			seen[file.ID] = true
			text, err := s.files.GetText(ctx, "case", caseID, file.ID)
			if errors.Is(err, mongo.ErrNoDocuments) {
				continue
			}
			if err != nil {
				return nil, err
			}
			for i, p := range sourcePages(text.Text) {
				if i >= 3 || len(out) >= limit {
					break
				}
				excerpt := sourceExcerpt(p.Text, question)
				sum := sha256.Sum256([]byte(excerpt))
				out = append(out, ai.Evidence{ExtractedText: true, ID: fmt.Sprintf("case-file:%s:%s:%d", ev.ID, file.ID, p.Page), EntityID: "case:" + caseID, AttachmentID: file.ID, Filename: file.Filename, Page: p.Page, Classification: ev.Classification, Excerpt: excerpt, SnapshotSHA256: hex.EncodeToString(sum[:]), FileSHA256: file.SHA256, RetrievedAt: time.Now().UTC()})
			}
		}
	}
	return out, nil
}
