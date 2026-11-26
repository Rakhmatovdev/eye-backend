package workspace

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/attachments"
	apperrors "intelligence-platform/pkg/errors"
	"io"
	"time"
)

const archiveLimit = 64 << 20

type ArchiveEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}
type archiveBuffer struct{ bytes.Buffer }

func (b *archiveBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > archiveLimit {
		return 0, fmt.Errorf("%w: archive exceeds 64 MiB", ErrInvalid)
	}
	return b.Buffer.Write(p)
}
func (s *Service) Archive(ctx context.Context, id string, a Actor) ([]byte, error) {
	c, e := s.access(ctx, id, a, false)
	if e != nil {
		return nil, e
	}
	var out archiveBuffer
	writer := zip.NewWriter(&out)
	entries := []ArchiveEntry{}
	expanded := int64(0)
	add := func(name string, r io.Reader) (ArchiveEntry, error) {
		f, e := writer.Create(name)
		if e != nil {
			return ArchiveEntry{}, e
		}
		hash := sha256.New()
		n, e := io.Copy(io.MultiWriter(f, hash), io.LimitReader(r, int64(archiveLimit)-expanded+1))
		expanded += n
		if expanded > archiveLimit {
			return ArchiveEntry{}, fmt.Errorf("%w: archive content exceeds 64 MiB", ErrInvalid)
		}
		if e != nil {
			return ArchiveEntry{}, e
		}
		entry := ArchiveEntry{name, hex.EncodeToString(hash.Sum(nil)), n}
		entries = append(entries, entry)
		return entry, nil
	}
	addJSON := func(name string, v any) error {
		b, e := json.MarshalIndent(v, "", "  ")
		if e != nil {
			return e
		}
		_, e = add(name, bytes.NewReader(b))
		return e
	}
	if e = addJSON("case.json", c); e != nil {
		return nil, e
	}
	cur, e := s.db.Collection("case_evidence").Find(ctx, scoped(id, a), options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}}).SetLimit(501))
	if e != nil {
		return nil, e
	}
	ev := []Evidence{}
	e = cur.All(ctx, &ev)
	cur.Close(ctx)
	if e != nil {
		return nil, e
	}
	if len(ev) > 500 {
		return nil, fmt.Errorf("%w: archive supports at most 500 evidence records", ErrInvalid)
	}
	for _, v := range ev {
		if v.SnapshotSHA256 != "" && v.SnapshotSHA256 != evidenceChecksum(v) {
			return nil, fmt.Errorf("%w: evidence content checksum changed", ErrConflict)
		}
	}
	if e = addJSON("evidence.json", ev); e != nil {
		return nil, e
	}
	reports, e := s.db.Collection("case_report_versions").Find(ctx, scoped(id, a), options.Find().SetSort(bson.D{{Key: "version", Value: -1}}).SetLimit(101))
	if e != nil {
		return nil, e
	}
	versions := []Report{}
	e = reports.All(ctx, &versions)
	reports.Close(ctx)
	if e != nil {
		return nil, e
	}
	if len(versions) > 100 {
		return nil, fmt.Errorf("%w: archive supports at most 100 report versions", ErrInvalid)
	}
	for _, r := range versions {
		actual, err := reportChecksum(r)
		if err != nil {
			return nil, err
		}
		if r.SHA256 != "" && r.SHA256 != actual {
			return nil, fmt.Errorf("%w: report content checksum changed", ErrConflict)
		}
		for _, v := range r.Evidence {
			if v.SnapshotSHA256 != "" && v.SnapshotSHA256 != evidenceChecksum(v) {
				return nil, fmt.Errorf("%w: report evidence checksum changed", ErrConflict)
			}
		}
	}
	if e = addJSON("reports.json", versions); e != nil {
		return nil, e
	}
	if len(versions) > 0 {
		pdf, e := BuildPDF(versions[0])
		if e != nil {
			return nil, e
		}
		if _, e = add("latest-report.pdf", bytes.NewReader(pdf)); e != nil {
			return nil, e
		}
	}
	files := map[string][]string{}
	for _, r := range versions {
		for _, v := range r.Evidence {
			for _, ref := range v.Files {
				files[ref.ID] = append(files[ref.ID], ref.SHA256)
			}
		}
	}
	for _, v := range ev {
		for _, ref := range v.Files {
			files[ref.ID] = append(files[ref.ID], ref.SHA256)
		}
	}
	if len(files) > 100 {
		return nil, fmt.Errorf("%w: archive supports at most 100 evidence files", ErrInvalid)
	}
	for fid := range files {
		meta, stream, e := s.files.OpenDownload(ctx, attachments.SubjectCase, id, fid)
		if e != nil {
			return nil, e
		}
		entry, e := add("evidence-files/"+fid+"/original", stream)
		stream.Close()
		if e != nil {
			return nil, e
		}
		if meta.SHA256 != "" && entry.SHA256 != meta.SHA256 {
			return nil, fmt.Errorf("%w: evidence file checksum changed", ErrConflict)
		}
		for _, expected := range files[fid] {
			if expected != "" && expected != entry.SHA256 {
				return nil, fmt.Errorf("%w: evidence snapshot file checksum changed", ErrConflict)
			}
		}
		if e = addJSON("evidence-files/"+fid+"/metadata.json", meta); e != nil {
			return nil, e
		}
	}
	// manifest hashes cover every payload entry. A manifest cannot hash itself.
	manifest := struct {
		CaseID    string         `json:"case_id"`
		CreatedBy string         `json:"created_by"`
		CreatedAt time.Time      `json:"created_at"`
		Scope     string         `json:"scope"`
		Entries   []ArchiveEntry `json:"entries"`
	}{id, a.ID, time.Now().UTC(), "Accessible evidence, its original files and accessible report versions; SHA-256 is integrity metadata, not a digital signature.", entries}
	if e = addJSON("manifest.json", manifest); e != nil {
		return nil, e
	}
	if e = writer.Close(); e != nil {
		return nil, e
	}
	return out.Bytes(), nil
}
func (h *Handler) Archive(c *gin.Context) {
	v, e := h.svc.Archive(c.Request.Context(), c.Param("id"), actor(c))
	if errors.Is(e, ErrConflict) {
		apperrors.FailMsg(c, 409, "Archive integrity check failed. Verify the source records and original files before exporting.")
		return
	}
	if e != nil {
		result(c, nil, e)
		return
	}
	c.Header("Content-Disposition", `attachment; filename="case-archive.zip"`)
	c.Header("Cache-Control", "no-store")
	c.Data(200, "application/zip", v)
}
