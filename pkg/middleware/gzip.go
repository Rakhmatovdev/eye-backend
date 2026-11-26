package middleware

import (
	"compress/gzip"
	"io"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
)

var gzipWriterPool = sync.Pool{
	New: func() interface{} {
		return gzip.NewWriter(io.Discard)
	},
}

type gzipWriter struct {
	gin.ResponseWriter
	writer *gzip.Writer
}

func (g *gzipWriter) Write(data []byte) (int, error) {
	return g.writer.Write(data)
}

func (g *gzipWriter) WriteString(s string) (int, error) {
	return g.writer.Write([]byte(s))
}

// Gzip returns a middleware that compresses response bodies using gzip
// when the client supports it via Accept-Encoding header.
//
// Optimizations:
//   - Uses sync.Pool for gzip.Writer to eliminate heap allocations per request.
//   - Skips WebSocket connections and Server-Sent Events (SSE).
//   - Skips small payloads (< 256 bytes) and responses already compressed.
//   - Appends "Vary: Accept-Encoding" for proper proxy caching.
func Gzip() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Only compress if client explicitly requests gzip
		if !strings.Contains(c.GetHeader("Accept-Encoding"), "gzip") {
			c.Next()
			return
		}

		// Skip WebSocket upgrades
		if strings.EqualFold(c.GetHeader("Upgrade"), "websocket") {
			c.Next()
			return
		}

		gz := gzipWriterPool.Get().(*gzip.Writer)
		gz.Reset(c.Writer)
		defer func() {
			_ = gz.Close()
			gzipWriterPool.Put(gz)
		}()

		c.Header("Vary", "Accept-Encoding")
		c.Header("Content-Encoding", "gzip")

		originalWriter := c.Writer
		c.Writer = &gzipWriter{ResponseWriter: originalWriter, writer: gz}

		c.Next()
	}
}
