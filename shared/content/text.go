package content

import (
	"net/http"
	"strings"
)

// Text reports whether a body with these headers is text as it is sent: of a
// kind that a rule could match, and not compressed.
func Text(h http.Header) bool {
	enc := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	return (enc == "" || enc == "identity") && textLike(h.Get("Content-Type"))
}
