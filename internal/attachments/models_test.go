package attachments

import (
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/bson/primitive"
)

func TestGridFSFileToAttachment(t *testing.T) {
	id := primitive.NewObjectID()
	uploaded := time.Now().Truncate(time.Second)
	f := gridFSFile{
		ID:         id,
		Length:     1234,
		UploadDate: uploaded,
		Filename:   "report.pdf",
		Metadata: gridFSMetadata{
			SubjectType: SubjectEntity,
			SubjectID:   "ent-1",
			ContentType: "application/pdf",
			UploadedBy:  "user-1",
		},
	}

	att := f.toAttachment()

	if att.ID != id.Hex() {
		t.Fatalf("expected ID %s, got %s", id.Hex(), att.ID)
	}
	if att.Filename != "report.pdf" {
		t.Fatalf("unexpected filename: %s", att.Filename)
	}
	if att.ContentType != "application/pdf" {
		t.Fatalf("unexpected content type: %s", att.ContentType)
	}
	if att.Size != 1234 {
		t.Fatalf("unexpected size: %d", att.Size)
	}
	if att.UploadedBy != "user-1" {
		t.Fatalf("unexpected uploaded_by: %s", att.UploadedBy)
	}
	if !att.CreatedAt.Equal(uploaded) {
		t.Fatalf("expected CreatedAt %v, got %v", uploaded, att.CreatedAt)
	}
}

func TestObjectIDHex_NonObjectID(t *testing.T) {
	// A file uploaded with a caller-chosen (non-ObjectID) ID — this package
	// never does that itself (always OpenUploadStream, never
	// OpenUploadStreamWithID), but the helper should degrade to an empty
	// string rather than panic if it ever encountered one.
	if got := objectIDHex("not-an-object-id"); got != "" {
		t.Fatalf("expected empty string for a non-ObjectID id, got %q", got)
	}
}
