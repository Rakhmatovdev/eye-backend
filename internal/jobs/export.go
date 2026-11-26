package jobs

import (
	"context"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/gridfs"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/entities"
	"intelligence-platform/pkg/csvsafe"
)

type exportWriter struct {
	ctx    context.Context
	stream *gridfs.UploadStream
	bytes  int64
}

func (w *exportWriter) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	if w.bytes+int64(len(p)) > 64<<20 {
		return 0, errors.New("export exceeds the 64 MiB artifact limit")
	}
	_ = w.stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
	n, err := w.stream.Write(p)
	w.bytes += int64(n)
	return n, err
}
func (s *Service) runExport(ctx context.Context, j *Job) error {
	b, err := gridfs.NewBucket(s.db, options.GridFSBucket().SetName("job_artifacts"))
	if err != nil {
		return err
	}
	_ = b.SetWriteDeadline(time.Now().Add(10 * time.Second))
	upload, err := b.OpenUploadStreamWithID(j.ID, "entities-"+j.ID+".csv", options.GridFSUpload().SetMetadata(bson.M{"job_id": j.ID, "owner": j.Owner}))
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			_ = upload.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_ = upload.Abort()
		}
	}()
	w := csvsafe.NewWriter(&exportWriter{ctx: ctx, stream: upload})
	if err = w.Write([]string{"ID", "Type", "Label", "Classification", "Source ID", "Created At", "Updated At"}); err != nil {
		return err
	}
	count, truncated, err := s.entity.StreamAdminExport(ctx, j.Export.Search, j.Export.Type, j.Export.Classification, exportLimit, func(e *entities.Entity) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		label, _ := e.Properties["label"].(string)
		if label == "" {
			label, _ = e.Properties["name"].(string)
		}
		if err := w.Write([]string{e.ID, e.Type, label, e.Classification, e.SourceID, e.CreatedAt.Format(time.RFC3339), e.UpdatedAt.Format(time.RFC3339)}); err != nil {
			return err
		}
		j.Progress++
		if j.Progress%100 == 0 {
			return s.progress(ctx, j, j.Progress, 0)
		}
		return nil
	})
	j.Total, j.Truncated = count, truncated
	if err != nil {
		return err
	}
	w.Flush()
	if err = w.Error(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	_ = upload.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err = upload.Close(); err != nil {
		return err
	}
	closed = true
	j.ArtifactID = j.ID
	return nil
}
