package attachments

import (
	"bytes"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	mw "intelligence-platform/pkg/middleware"

	"github.com/gin-gonic/gin"
)

func TestUploadSizeLimit(t *testing.T) {
	const route = "/cases/:id/attachments"
	router := gin.New()
	router.Use(mw.BodySizeLimit(1<<20, map[string]int64{route: MaxUploadBodyBytes}))
	router.POST(route, NewHandler(nil).Upload(SubjectCase))

	for _, tc := range []struct {
		name    string
		size    int
		status  int
		message string
	}{
		{"file at limit reaches metadata validation", MaxFileBytes, http.StatusBadRequest, "collected_at must use YYYY-MM-DD"},
		{"file over limit", MaxFileBytes + 1, http.StatusRequestEntityTooLarge, uploadSizeMessage},
		{"body over limit without content length", MaxUploadBodyBytes, http.StatusRequestEntityTooLarge, uploadSizeMessage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body bytes.Buffer
			form := multipart.NewWriter(&body)
			part, err := form.CreateFormFile("file", "test.txt")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := part.Write(make([]byte, tc.size)); err != nil {
				t.Fatal(err)
			}
			if err := form.WriteField("collected_at", "invalid date"); err != nil {
				t.Fatal(err)
			}
			if err := form.Close(); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/cases/test/attachments", &body)
			req.Header.Set("Content-Type", form.FormDataContentType())
			req.ContentLength = -1
			resp := httptest.NewRecorder()
			router.ServeHTTP(resp, req)
			if resp.Code != tc.status || !strings.Contains(resp.Body.String(), tc.message) {
				t.Fatalf("got %d %s, want %d containing %q", resp.Code, resp.Body, tc.status, tc.message)
			}
		})
	}
}

func TestDownloadDisposition(t *testing.T) {
	for input, want := range map[string]string{
		"report.pdf":      "report.pdf",
		`hisobot "1".pdf`: `hisobot "1".pdf`,
		"O‘zbekiston.pdf": "O‘zbekiston.pdf",
		"report\r\n.pdf":  "report.pdf",
		"\t":              "attachment",
	} {
		header := downloadDisposition(input)
		kind, params, err := mime.ParseMediaType(header)
		if err != nil || kind != "attachment" || params["filename"] != want {
			t.Errorf("downloadDisposition(%q) = %q, want attachment with filename %q", input, header, want)
		}
	}
}
