package filter

import (
	"net/http"
	"strconv"
)

type maxBody struct{ limit int64 }

// MaxBody rejects request bodies larger than limit bytes. A declared
// Content-Length over the limit is refused immediately; chunked or
// understated bodies are cut off while streaming (see the gateway's proxy
// error handler, which turns that into a 413).
func MaxBody(limit int64) Filter { return maxBody{limit} }

func (maxBody) Name() string { return "max_body" }

func (m maxBody) Wrap(next http.Handler) http.Handler {
	msg := "request body exceeds " + strconv.FormatInt(m.limit, 10) + " bytes"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > m.limit {
			Reject(w, r, "max_body", "content_length", http.StatusRequestEntityTooLarge, "payload_too_large", msg)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, m.limit)
		next.ServeHTTP(w, r)
	})
}
