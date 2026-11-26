package attachments

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

const maxExtractedText = 2 << 20

var ErrTextExtractionUnavailable = errors.New("text extraction is not configured for this file type")

type TextExtractionConfig struct {
	TesseractPath string
	PDFToTextPath string
	Languages     string
}

func textual(contentType, filename string) bool {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	ext := strings.ToLower(filepath.Ext(filename))
	return strings.HasPrefix(ct, "text/") || ct == "application/json" || ct == "application/xml" ||
		ext == ".txt" || ext == ".csv" || ext == ".json" || ext == ".xml" || ext == ".md"
}

func (s *Service) ExtractText(ctx context.Context, subjectType, subjectID, idHex string) (*TextResult, error) {
	att, stream, err := s.OpenDownload(ctx, subjectType, subjectID, idHex)
	if err != nil {
		return nil, err
	}
	defer stream.Close()

	var text, extractor string
	if strings.EqualFold(filepath.Ext(att.Filename), ".docx") {
		data, readErr := io.ReadAll(io.LimitReader(stream, (8<<20)+1))
		if readErr != nil {
			return nil, readErr
		}
		if len(data) > 8<<20 {
			return nil, fmt.Errorf("DOCX exceeds 8 MiB")
		}
		text, err = extractDOCX(data)
		if err != nil {
			return nil, err
		}
		extractor = "native-docx"
	} else if textual(att.ContentType, att.Filename) {
		data, readErr := io.ReadAll(io.LimitReader(stream, maxExtractedText+1))
		if readErr != nil {
			return nil, readErr
		}
		if len(data) > maxExtractedText {
			return nil, fmt.Errorf("extracted text exceeds %d bytes", maxExtractedText)
		}
		text, extractor = string(bytes.ToValidUTF8(data, []byte("�"))), "native-text"
	} else {
		tmpDir, tmpErr := os.MkdirTemp("", "koz-ocr-")
		if tmpErr != nil {
			return nil, tmpErr
		}
		defer os.RemoveAll(tmpDir)
		input := filepath.Join(tmpDir, "input"+filepath.Ext(att.Filename))
		file, createErr := os.Create(input)
		if createErr != nil {
			return nil, createErr
		}
		_, copyErr := io.Copy(file, stream)
		closeErr := file.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}

		runCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		var cmd *exec.Cmd
		ct := strings.ToLower(att.ContentType)
		if strings.Contains(ct, "pdf") || strings.EqualFold(filepath.Ext(att.Filename), ".pdf") {
			if strings.TrimSpace(s.text.PDFToTextPath) == "" {
				return nil, ErrTextExtractionUnavailable
			}
			cmd = exec.CommandContext(runCtx, s.text.PDFToTextPath, input, "-")
			extractor = "pdftotext"
		} else if strings.HasPrefix(ct, "image/") {
			if strings.TrimSpace(s.text.TesseractPath) == "" {
				return nil, ErrTextExtractionUnavailable
			}
			langs := strings.TrimSpace(s.text.Languages)
			if langs == "" {
				langs = "uzb+rus+eng"
			}
			cmd = exec.CommandContext(runCtx, s.text.TesseractPath, input, "stdout", "-l", langs)
			extractor = "tesseract"
		} else {
			return nil, ErrTextExtractionUnavailable
		}
		output, runErr := cmd.Output()
		if runErr != nil {
			return nil, fmt.Errorf("%s failed: %w", extractor, runErr)
		}
		if len(output) > maxExtractedText {
			return nil, fmt.Errorf("extracted text exceeds %d bytes", maxExtractedText)
		}
		text = string(bytes.ToValidUTF8(output, []byte("�")))
	}

	text = strings.TrimSpace(text)
	result := &TextResult{AttachmentID: idHex, SubjectType: subjectType, SubjectID: subjectID, Filename: att.Filename, Text: text, Extractor: extractor, ExtractedAt: time.Now().UTC()}
	_, err = s.db.Collection("attachment_texts").ReplaceOne(ctx, bson.M{"attachment_id": idHex}, result, options.Replace().SetUpsert(true))
	return result, err
}

func (s *Service) GetText(ctx context.Context, subjectType, subjectID, idHex string) (*TextResult, error) {
	if _, err := s.Get(ctx, subjectType, subjectID, idHex); err != nil {
		return nil, err
	}
	var result TextResult
	err := s.db.Collection("attachment_texts").FindOne(ctx, bson.M{"attachment_id": idHex, "subject_type": subjectType, "subject_id": subjectID}).Decode(&result)
	return &result, err
}

func (s *Service) SearchText(ctx context.Context, subjectType, subjectID, query string) ([]TextSearchHit, error) {
	query = strings.TrimSpace(query)
	if query == "" || len([]rune(query)) > 200 {
		return nil, ErrTextExtractionUnavailable
	}
	rx := regexp.QuoteMeta(query)
	cur, err := s.db.Collection("attachment_texts").Find(ctx, bson.M{"subject_type": subjectType, "subject_id": subjectID, "text": bson.M{"$regex": rx, "$options": "i"}}, options.Find().SetLimit(50))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	hits := []TextSearchHit{}
	for cur.Next(ctx) {
		var row TextResult
		if err := cur.Decode(&row); err != nil {
			return nil, err
		}
		hits = append(hits, TextSearchHit{AttachmentID: row.AttachmentID, Filename: row.Filename, Snippet: textSnippet(row.Text, query)})
	}
	return hits, cur.Err()
}

func textSnippet(text, query string) string {
	lower := strings.ToLower(text)
	idx := strings.Index(lower, strings.ToLower(query))
	if idx < 0 {
		idx = 0
	}
	start := idx - 100
	if start < 0 {
		start = 0
	}
	end := idx + len(query) + 180
	if end > len(text) {
		end = len(text)
	}
	return strings.TrimSpace(text[start:end])
}

var _ = mongo.ErrNoDocuments
