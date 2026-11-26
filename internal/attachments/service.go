package attachments

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/gridfs"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
)

type Service struct {
	db     *mongo.Database
	bucket *gridfs.Bucket
	log    *zap.Logger
	text   TextExtractionConfig
}

// NewService opens the shared "attachments" GridFS bucket (creating its
// files/chunks collections and indexes on first use, per the driver's own
// gridfs.NewBucket behavior) — a one-time setup cost per process, not per
// request.
func NewService(db *mongo.Database, log *zap.Logger) (*Service, error) {
	bucket, err := gridfs.NewBucket(db, options.GridFSBucket().SetName(BucketName))
	if err != nil {
		return nil, err
	}
	return &Service{db: db, bucket: bucket, log: log}, nil
}

// ConfigureTextExtraction enables optional local OCR/PDF tools. Executables
// are invoked directly with fixed arguments; no shell is involved.
func (s *Service) ConfigureTextExtraction(cfg TextExtractionConfig) { s.text = cfg }

func (s *Service) EnsureTextIndexes(ctx context.Context) error {
	_, err := s.db.Collection("attachment_texts").Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "attachment_id", Value: 1}}, Options: options.Index().SetUnique(true)},
		{Keys: bson.D{{Key: "subject_type", Value: 1}, {Key: "subject_id", Value: 1}, {Key: "extracted_at", Value: -1}}},
	})
	return err
}

// Upload streams r into GridFS under filename, tagging the resulting file
// with subjectType/subjectID (what it's attached to) and contentType/
// uploadedBy in its metadata. The stream is closed (flushing all chunks)
// before this returns, so a non-nil *Attachment is always fully durable.
func (s *Service) Upload(ctx context.Context, subjectType, subjectID, filename, contentType, uploadedBy, evidenceSource, notes string, collectedAt *time.Time, r io.Reader) (*Attachment, error) {
	if err := s.subjectExists(ctx, subjectType, subjectID); err != nil {
		return nil, err
	}
	meta := gridFSMetadata{
		SubjectType:    subjectType,
		SubjectID:      subjectID,
		ContentType:    contentType,
		UploadedBy:     uploadedBy,
		EvidenceSource: evidenceSource,
		CollectedAt:    collectedAt,
		Notes:          notes,
	}
	stream, err := s.bucket.OpenUploadStream(filename, options.GridFSUpload().SetMetadata(meta))
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(stream, hash), r); err != nil {
		stream.Abort() //nolint:errcheck // best-effort cleanup of the partial upload; the copy error is what's reported
		return nil, err
	}
	if err := stream.Close(); err != nil {
		return nil, err
	}
	meta.SHA256 = hex.EncodeToString(hash.Sum(nil))
	if _, err := s.db.Collection(BucketName+".files").UpdateOne(ctx, bson.M{"_id": stream.FileID}, bson.M{"$set": bson.M{"metadata.sha256": meta.SHA256}}); err != nil {
		_ = s.bucket.DeleteContext(ctx, stream.FileID.(primitive.ObjectID))
		return nil, err
	}

	id, _ := stream.FileID.(primitive.ObjectID)
	return s.findOne(ctx, id)
}

func (s *Service) subjectExists(ctx context.Context, subjectType, subjectID string) error {
	collection := ""
	switch subjectType {
	case SubjectEntity:
		collection = "entities"
	case SubjectCase:
		collection = "cases"
	default:
		return mongo.ErrNoDocuments
	}
	return s.db.Collection(collection).FindOne(ctx, bson.M{"_id": subjectID}).Err()
}

// Verify streams a stored attachment through SHA-256 and compares it to the
// digest written at upload time. Legacy attachments without digests are
// explicitly unverified.
func (s *Service) Verify(ctx context.Context, subjectType, subjectID, idHex string) (*Verification, error) {
	att, err := s.Get(ctx, subjectType, subjectID, idHex)
	if err != nil {
		return nil, err
	}
	result := &Verification{AttachmentID: att.ID, ExpectedSHA256: att.SHA256}
	if att.SHA256 == "" {
		result.Status = "unverified"
		return result, nil
	}
	id, _ := primitive.ObjectIDFromHex(idHex)
	stream, err := s.bucket.OpenDownloadStream(id)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, stream); err != nil {
		return nil, err
	}
	result.ActualSHA256 = hex.EncodeToString(hash.Sum(nil))
	result.Status = "valid"
	if result.ExpectedSHA256 != result.ActualSHA256 {
		result.Status = "mismatch"
	}
	return result, nil
}

// List returns every attachment tagged with (subjectType, subjectID),
// newest first.
func (s *Service) List(ctx context.Context, subjectType, subjectID string) ([]*Attachment, error) {
	filter := bson.M{"metadata.subject_type": subjectType, "metadata.subject_id": subjectID}
	opts := options.GridFSFind().SetSort(bson.D{{Key: "uploadDate", Value: -1}})
	cur, err := s.bucket.FindContext(ctx, filter, opts)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	var files []gridFSFile
	if err := cur.All(ctx, &files); err != nil {
		return nil, err
	}
	out := make([]*Attachment, 0, len(files))
	for _, f := range files {
		out = append(out, f.toAttachment())
	}
	return out, nil
}

// Get looks up one attachment by ID, scoped to the given subject — a
// mismatched subjectType/subjectID (e.g. an entity's attachment ID guessed
// against a case's route) is treated the same as not found, same as any
// other cross-subject ID lookup in this codebase.
func (s *Service) Get(ctx context.Context, subjectType, subjectID, idHex string) (*Attachment, error) {
	id, err := primitive.ObjectIDFromHex(idHex)
	if err != nil {
		return nil, mongo.ErrNoDocuments
	}
	filter := bson.M{"_id": id, "metadata.subject_type": subjectType, "metadata.subject_id": subjectID}
	cur, err := s.bucket.FindContext(ctx, filter)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	if !cur.Next(ctx) {
		if err := cur.Err(); err != nil {
			return nil, err
		}
		return nil, mongo.ErrNoDocuments
	}
	var f gridFSFile
	if err := cur.Decode(&f); err != nil {
		return nil, err
	}
	return f.toAttachment(), nil
}

// OpenDownload validates the attachment belongs to (subjectType, subjectID)
// via Get, then opens a GridFS read stream for it — the handler copies this
// straight to the HTTP response rather than buffering the whole file in
// memory (unlike the PDF/CSV report handlers, which buffer small generated
// documents on purpose; an attachment can be arbitrarily large).
func (s *Service) OpenDownload(ctx context.Context, subjectType, subjectID, idHex string) (*Attachment, *gridfs.DownloadStream, error) {
	att, err := s.Get(ctx, subjectType, subjectID, idHex)
	if err != nil {
		return nil, nil, err
	}
	id, _ := primitive.ObjectIDFromHex(idHex)
	stream, err := s.bucket.OpenDownloadStream(id)
	if err != nil {
		return nil, nil, err
	}
	return att, stream, nil
}

// Delete removes one attachment, scoped to (subjectType, subjectID) via Get
// first so a request can't delete another subject's file by guessing its ID.
func (s *Service) Delete(ctx context.Context, subjectType, subjectID, idHex string) error {
	if _, err := s.Get(ctx, subjectType, subjectID, idHex); err != nil {
		return err
	}
	id, err := primitive.ObjectIDFromHex(idHex)
	if err != nil {
		return mongo.ErrNoDocuments
	}
	if err := s.bucket.DeleteContext(ctx, id); err != nil {
		return err
	}
	_, _ = s.db.Collection("attachment_texts").DeleteOne(ctx, bson.M{"attachment_id": idHex})
	return nil
}

// DeleteAllForSubject removes every attachment tagged with (subjectType,
// subjectID) — called when the subject itself (entity/case) is deleted, so
// no orphaned GridFS files survive it.
func (s *Service) DeleteAllForSubject(ctx context.Context, subjectType, subjectID string) error {
	if err := deleteAllForSubject(ctx, s.bucket, subjectType, subjectID); err != nil {
		return err
	}
	_, err := s.db.Collection("attachment_texts").DeleteMany(ctx, bson.M{"subject_type": subjectType, "subject_id": subjectID})
	return err
}

// DeleteAllForSubject is the standalone, db-level equivalent of
// (*Service).DeleteAllForSubject — for callers (entities.Service.DeleteEntity,
// cases.Service.Delete) that don't otherwise need an attachments.Service and
// would rather not construct/hold one just for this one cascade-delete call.
// Opening a *gridfs.Bucket does no I/O by itself (see gridfs.NewBucket), so
// there's no real cost to doing it fresh on each call.
func DeleteAllForSubject(ctx context.Context, db *mongo.Database, subjectType, subjectID string) error {
	bucket, err := gridfs.NewBucket(db, options.GridFSBucket().SetName(BucketName))
	if err != nil {
		return err
	}
	if err := deleteAllForSubject(ctx, bucket, subjectType, subjectID); err != nil {
		return err
	}
	_, err = db.Collection("attachment_texts").DeleteMany(ctx, bson.M{"subject_type": subjectType, "subject_id": subjectID})
	return err
}

// deleteAllForSubject does the actual work for both entry points above.
// GridFS has no filter-based bulk delete, so this finds matching file IDs
// first and deletes each one; a missing/already-gone file is not an error
// (idempotent, matching the no-op-on-already-clean semantics of the other
// cascade-delete calls in this codebase — see entities.Service.DeleteEntity,
// cases.Service.Delete).
func deleteAllForSubject(ctx context.Context, bucket *gridfs.Bucket, subjectType, subjectID string) error {
	filter := bson.M{"metadata.subject_type": subjectType, "metadata.subject_id": subjectID}
	cur, err := bucket.FindContext(ctx, filter)
	if err != nil {
		return err
	}
	var files []gridFSFile
	if err := cur.All(ctx, &files); err != nil {
		return err
	}

	for _, f := range files {
		id, ok := f.ID.(primitive.ObjectID)
		if !ok {
			continue
		}
		if err := bucket.DeleteContext(ctx, id); err != nil && !errors.Is(err, gridfs.ErrFileNotFound) {
			return err
		}
	}
	return nil
}

func (s *Service) findOne(ctx context.Context, id primitive.ObjectID) (*Attachment, error) {
	cur, err := s.bucket.FindContext(ctx, bson.M{"_id": id})
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	if !cur.Next(ctx) {
		return nil, mongo.ErrNoDocuments
	}
	var f gridFSFile
	if err := cur.Decode(&f); err != nil {
		return nil, err
	}
	return f.toAttachment(), nil
}
