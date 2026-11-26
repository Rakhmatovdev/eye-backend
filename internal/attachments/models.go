package attachments

import "time"

// BucketName is the single shared GridFS bucket ("attachments.files" /
// "attachments.chunks") both entities and cases store files in —
// distinguished by SubjectType/SubjectID in each file's metadata rather than
// by separate buckets.
const BucketName = "attachments"

// Subject types an attachment can belong to.
const (
	SubjectEntity = "entity"
	SubjectCase   = "case"
)

type Verification struct {
	AttachmentID   string `json:"attachment_id"`
	Status         string `json:"status"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	ActualSHA256   string `json:"actual_sha256,omitempty"`
}

// Attachment is the API-facing view of one uploaded file — decoded from a
// GridFS "<bucket>.files" document (see gridFSFile below), not a separate
// Mongo collection.
type Attachment struct {
	ID             string     `json:"id"`
	Filename       string     `json:"filename"`
	ContentType    string     `json:"content_type"`
	Size           int64      `json:"size"`
	UploadedBy     string     `json:"uploaded_by"`
	SHA256         string     `json:"sha256"`
	EvidenceSource string     `json:"evidence_source,omitempty"`
	CollectedAt    *time.Time `json:"collected_at,omitempty"`
	Notes          string     `json:"notes,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// TextResult is the searchable text derived from an attachment. The original
// file remains the source of truth; this record is a replaceable search index.
type TextResult struct {
	AttachmentID string    `json:"attachment_id" bson:"attachment_id"`
	SubjectType  string    `json:"subject_type" bson:"subject_type"`
	SubjectID    string    `json:"subject_id" bson:"subject_id"`
	Filename     string    `json:"filename" bson:"filename"`
	Text         string    `json:"text" bson:"text"`
	Extractor    string    `json:"extractor" bson:"extractor"`
	ExtractedAt  time.Time `json:"extracted_at" bson:"extracted_at"`
}

type TextSearchHit struct {
	AttachmentID string `json:"attachment_id"`
	Filename     string `json:"filename"`
	Snippet      string `json:"snippet"`
}

// gridFSMetadata is the subdocument GridFS stores under each file's
// "metadata" field — the only place this package can attach its own data
// (subject linkage, content type, uploader) to a GridFS file.
type gridFSMetadata struct {
	SubjectType    string     `bson:"subject_type"`
	SubjectID      string     `bson:"subject_id"`
	ContentType    string     `bson:"content_type"`
	UploadedBy     string     `bson:"uploaded_by"`
	SHA256         string     `bson:"sha256"`
	EvidenceSource string     `bson:"evidence_source,omitempty"`
	CollectedAt    *time.Time `bson:"collected_at,omitempty"`
	Notes          string     `bson:"notes,omitempty"`
}

// gridFSFile mirrors a GridFS "<bucket>.files" document's shape closely
// enough to decode List's query results (see bucket.Find in service.go).
type gridFSFile struct {
	ID         interface{}    `bson:"_id"`
	Length     int64          `bson:"length"`
	UploadDate time.Time      `bson:"uploadDate"`
	Filename   string         `bson:"filename"`
	Metadata   gridFSMetadata `bson:"metadata"`
}

// objectIDHex renders a GridFS file ID (always a primitive.ObjectID for
// files this package creates, since it never uses OpenUploadStreamWithID)
// as its hex string for the API and for parsing back out of URLs.
func objectIDHex(id interface{}) string {
	type hexer interface{ Hex() string }
	if h, ok := id.(hexer); ok {
		return h.Hex()
	}
	return ""
}

func (f gridFSFile) toAttachment() *Attachment {
	return &Attachment{
		ID:             objectIDHex(f.ID),
		Filename:       f.Filename,
		ContentType:    f.Metadata.ContentType,
		Size:           f.Length,
		UploadedBy:     f.Metadata.UploadedBy,
		SHA256:         f.Metadata.SHA256,
		EvidenceSource: f.Metadata.EvidenceSource,
		CollectedAt:    f.Metadata.CollectedAt,
		Notes:          f.Metadata.Notes,
		CreatedAt:      f.UploadDate,
	}
}
