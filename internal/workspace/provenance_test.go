package workspace

import (
	"strings"
	"testing"
	"time"
)

func TestEvidenceChecksumContentAndMongoPrecision(t *testing.T) {
	e := Evidence{ID: "e", Title: "Dalil", Source: "Archive", CreatedBy: "owner", CreatedAt: time.Date(2026, 10, 9, 0, 0, 0, 123456789, time.UTC), Files: []FileReference{{ID: "f", Filename: "source.txt", SHA256: strings.Repeat("a", 64)}}}
	digest := evidenceChecksum(e)
	e.SnapshotSHA256 = digest
	e.CreatedAt = e.CreatedAt.Truncate(time.Millisecond)
	if evidenceChecksum(e) != digest {
		t.Fatal("checksum changed after Mongo millisecond round trip")
	}
	e.Source = "Changed"
	if evidenceChecksum(e) == digest {
		t.Fatal("source edit was not detected")
	}
	e.Source = "Archive"
	e.Files[0].SHA256 = strings.Repeat("b", 64)
	if evidenceChecksum(e) == digest {
		t.Fatal("file reference edit was not detected")
	}
}
