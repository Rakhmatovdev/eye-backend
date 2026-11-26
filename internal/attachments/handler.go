package attachments

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	apperrors "intelligence-platform/pkg/errors"
	mw "intelligence-platform/pkg/middleware"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/mongo"
)

const (
	MaxFileBytes       = 20 << 20
	MaxUploadBodyBytes = MaxFileBytes + (64 << 10)
	uploadSizeMessage  = "attachment must be at most 20 MiB"
)

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

// Upload returns a handler for POST /<entities|cases>/:id/attachments.
// subjectType is baked in at route-registration time (see cmd/api/main.go)
// rather than sniffed from the URL, so entities and cases share this one
// implementation with no path-parsing involved.
func (h *Handler) Upload(subjectType string) gin.HandlerFunc {
	return func(c *gin.Context) {
		subjectID := c.Param("id")

		if err := c.Request.ParseMultipartForm(4 << 20); err != nil {
			var sizeErr *http.MaxBytesError
			if errors.As(err, &sizeErr) {
				apperrors.FailMsg(c, http.StatusRequestEntityTooLarge, uploadSizeMessage)
			} else {
				apperrors.FailMsg(c, http.StatusBadRequest, `file is required (multipart field "file")`)
			}
			return
		}
		defer c.Request.MultipartForm.RemoveAll()
		fileHeader, err := c.FormFile("file")
		if err != nil {
			apperrors.FailMsg(c, http.StatusBadRequest, `file is required (multipart field "file")`)
			return
		}
		if fileHeader.Size > MaxFileBytes {
			apperrors.FailMsg(c, http.StatusRequestEntityTooLarge, uploadSizeMessage)
			return
		}
		f, err := fileHeader.Open()
		if err != nil {
			apperrors.Internal(c, err)
			return
		}
		defer f.Close()

		contentType := fileHeader.Header.Get("Content-Type")
		if contentType == "" {
			contentType = "application/octet-stream"
		}

		source := strings.TrimSpace(c.PostForm("evidence_source"))
		notes := strings.TrimSpace(c.PostForm("notes"))
		if len([]rune(source)) > 200 || len([]rune(notes)) > 1000 {
			apperrors.FailMsg(c, http.StatusBadRequest, "evidence source must be at most 200 characters and notes at most 1000")
			return
		}
		var collectedAt *time.Time
		if raw := strings.TrimSpace(c.PostForm("collected_at")); raw != "" {
			parsed, parseErr := time.Parse("2006-01-02", raw)
			if parseErr != nil {
				apperrors.FailMsg(c, http.StatusBadRequest, "collected_at must use YYYY-MM-DD")
				return
			}
			collectedAt = &parsed
		}
		att, err := h.svc.Upload(c.Request.Context(), subjectType, subjectID, fileHeader.Filename, contentType, mw.GetUserID(c), source, notes, collectedAt, f)
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				apperrors.Fail(c, apperrors.ErrNotFound)
				return
			}
			apperrors.Internal(c, err)
			return
		}
		apperrors.Created(c, att)
	}
}

func (h *Handler) Verify(subjectType string) gin.HandlerFunc {
	return func(c *gin.Context) {
		result, err := h.svc.Verify(c.Request.Context(), subjectType, c.Param("id"), c.Param("attachmentId"))
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				apperrors.Fail(c, apperrors.ErrNotFound)
			} else {
				apperrors.Internal(c, err)
			}
			return
		}
		apperrors.OK(c, result)
	}
}

func (h *Handler) ExtractText(subjectType string) gin.HandlerFunc {
	return func(c *gin.Context) {
		result, err := h.svc.ExtractText(c.Request.Context(), subjectType, c.Param("id"), c.Param("attachmentId"))
		if err != nil {
			switch {
			case errors.Is(err, mongo.ErrNoDocuments):
				apperrors.Fail(c, apperrors.ErrNotFound)
			case errors.Is(err, ErrTextExtractionUnavailable):
				apperrors.FailMsg(c, http.StatusUnprocessableEntity, err.Error())
			default:
				apperrors.Internal(c, err)
			}
			return
		}
		apperrors.OK(c, result)
	}
}

func (h *Handler) Text(subjectType string) gin.HandlerFunc {
	return func(c *gin.Context) {
		result, err := h.svc.GetText(c.Request.Context(), subjectType, c.Param("id"), c.Param("attachmentId"))
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				apperrors.Fail(c, apperrors.ErrNotFound)
			} else {
				apperrors.Internal(c, err)
			}
			return
		}
		apperrors.OK(c, result)
	}
}

func (h *Handler) SearchText(subjectType string) gin.HandlerFunc {
	return func(c *gin.Context) {
		result, err := h.svc.SearchText(c.Request.Context(), subjectType, c.Param("id"), c.Query("q"))
		if err != nil {
			if errors.Is(err, ErrTextExtractionUnavailable) {
				apperrors.FailMsg(c, http.StatusBadRequest, "search query is required")
			} else {
				apperrors.Internal(c, err)
			}
			return
		}
		apperrors.OK(c, result)
	}
}

// List returns a handler for GET /<entities|cases>/:id/attachments.
func (h *Handler) List(subjectType string) gin.HandlerFunc {
	return func(c *gin.Context) {
		list, err := h.svc.List(c.Request.Context(), subjectType, c.Param("id"))
		if err != nil {
			apperrors.Internal(c, err)
			return
		}
		apperrors.OK(c, list)
	}
}

// Download returns a handler for GET /<entities|cases>/:id/attachments/:attachmentId.
// Streams the file straight to the response (io.Copy), never buffering the
// whole thing in memory — unlike the small generated PDF/CSV reports
// elsewhere in this codebase, an attachment can be arbitrarily large.
func (h *Handler) Download(subjectType string) gin.HandlerFunc {
	return func(c *gin.Context) {
		att, stream, err := h.svc.OpenDownload(c.Request.Context(), subjectType, c.Param("id"), c.Param("attachmentId"))
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				apperrors.Fail(c, apperrors.ErrNotFound)
				return
			}
			apperrors.Internal(c, err)
			return
		}
		defer stream.Close()

		c.Header("Content-Disposition", downloadDisposition(att.Filename))
		c.Header("Content-Type", "application/octet-stream")
		c.Header("Content-Length", strconv.FormatInt(att.Size, 10))
		c.Status(http.StatusOK)
		if _, err := io.Copy(c.Writer, stream); err != nil {
			// Headers (and likely some body bytes) are already sent at this
			// point, so there's no clean JSON-error response left to send —
			// same tradeoff the codebase already accepts for any streamed
			// response. Just stop; the client sees a truncated download.
			return
		}
	}
}

func downloadDisposition(filename string) string {
	filename = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, filename)
	if strings.TrimSpace(filename) == "" {
		filename = "attachment"
	}
	return mime.FormatMediaType("attachment", map[string]string{"filename": filename})
}

// Delete returns a handler for DELETE /<entities|cases>/:id/attachments/:attachmentId.
func (h *Handler) Delete(subjectType string) gin.HandlerFunc {
	return func(c *gin.Context) {
		err := h.svc.Delete(c.Request.Context(), subjectType, c.Param("id"), c.Param("attachmentId"))
		if err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				apperrors.Fail(c, apperrors.ErrNotFound)
				return
			}
			apperrors.Internal(c, err)
			return
		}
		apperrors.OK(c, gin.H{"message": "attachment deleted"})
	}
}
