// Package cors implements Cross-Origin Resource Sharing for a route.
//
// It sits first in the filter chain so that:
//   - preflight requests (which browsers send without credentials) are
//     answered here and never need auth or reach the upstream, and
//   - 401/429 responses from later filters still carry CORS headers, so the
//     browser can show the real error instead of an opaque "CORS failure".
//
// CORS is enforced by browsers, not by the server. A request from a disallowed
// origin is therefore passed through without CORS headers (the browser then
// withholds the response from the page); only preflights are refused here.
package cors

import (
	"net/http"
	"strconv"
	"strings"

	"apigw/dataplane/internal/config"
	"apigw/dataplane/internal/filter"
)

type corsFilter struct {
	anyOrigin bool
	exact     map[string]struct{}
	wild      []wildOrigin

	methods       map[string]struct{}
	methodsHeader string
	anyHeader     bool
	headers       map[string]struct{} // lower-cased
	exposed       string

	credentials bool
	maxAge      string
	// When every origin is allowed and no credentials are involved the answer
	// does not depend on the Origin header, so responses need no "Vary: Origin".
	originIndependent bool
}

type wildOrigin struct{ prefix, suffix string } // "https://", ".example.com"

func New(c config.CORS) filter.Filter {
	f := &corsFilter{
		exact:       make(map[string]struct{}),
		methods:     make(map[string]struct{}, len(c.AllowedMethods)),
		headers:     make(map[string]struct{}, len(c.AllowedHeaders)),
		exposed:     strings.Join(c.ExposedHeaders, ", "),
		credentials: c.AllowCredentials,
		maxAge:      strconv.Itoa(c.MaxAgeSeconds),
	}
	for _, o := range c.AllowedOrigins {
		switch {
		case o == "*":
			f.anyOrigin = true
		case strings.Contains(o, "*."):
			scheme, host, _ := strings.Cut(o, "://")
			f.wild = append(f.wild, wildOrigin{prefix: scheme + "://", suffix: strings.TrimPrefix(host, "*")})
		default:
			f.exact[o] = struct{}{}
		}
	}
	for _, m := range c.AllowedMethods {
		f.methods[m] = struct{}{}
	}
	f.methodsHeader = strings.Join(c.AllowedMethods, ", ")
	for _, h := range c.AllowedHeaders {
		if h == "*" {
			f.anyHeader = true
			continue
		}
		f.headers[strings.ToLower(h)] = struct{}{}
	}
	f.originIndependent = f.anyOrigin && !f.credentials
	return f
}

func (f *corsFilter) Name() string { return "cors" }

func (f *corsFilter) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" { // not a cross-origin browser request
			next.ServeHTTP(w, r)
			return
		}

		h := w.Header()
		if !f.originIndependent {
			h.Add("Vary", "Origin")
		}
		ok := f.originAllowed(origin)

		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			f.preflight(w, r, origin, ok)
			return
		}

		if ok {
			f.allowOrigin(h, origin)
			if f.exposed != "" {
				h.Set("Access-Control-Expose-Headers", f.exposed)
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (f *corsFilter) preflight(w http.ResponseWriter, r *http.Request, origin string, originOK bool) {
	h := w.Header()
	h.Add("Vary", "Access-Control-Request-Method")
	h.Add("Vary", "Access-Control-Request-Headers")

	if !originOK {
		deny(w, r, "origin_denied")
		return
	}
	if _, ok := f.methods[r.Header.Get("Access-Control-Request-Method")]; !ok {
		deny(w, r, "method_denied")
		return
	}

	var echo string
	if req := r.Header.Get("Access-Control-Request-Headers"); req != "" {
		names := make([]string, 0, 4)
		for _, name := range strings.Split(req, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if !filter.IsToken(name) {
				deny(w, r, "header_denied")
				return
			}
			if !f.anyHeader {
				if _, ok := f.headers[strings.ToLower(name)]; !ok {
					deny(w, r, "header_denied")
					return
				}
			}
			names = append(names, name)
		}
		echo = strings.Join(names, ", ")
	}

	f.allowOrigin(h, origin)
	h.Set("Access-Control-Allow-Methods", f.methodsHeader)
	if echo != "" {
		h.Set("Access-Control-Allow-Headers", echo)
	}
	h.Set("Access-Control-Max-Age", f.maxAge)
	w.WriteHeader(http.StatusNoContent)
}

func deny(w http.ResponseWriter, r *http.Request, reason string) {
	filter.Reject(w, r, "cors", reason, http.StatusForbidden, "cors_denied", "this CORS preflight request is not allowed")
}

func (f *corsFilter) allowOrigin(h http.Header, origin string) {
	if f.originIndependent {
		h.Set("Access-Control-Allow-Origin", "*")
		return
	}
	h.Set("Access-Control-Allow-Origin", origin)
	if f.credentials {
		h.Set("Access-Control-Allow-Credentials", "true")
	}
}

func (f *corsFilter) originAllowed(origin string) bool {
	if f.anyOrigin {
		return true
	}
	if _, ok := f.exact[origin]; ok {
		return true
	}
	for _, w := range f.wild {
		if w.matches(origin) {
			return true
		}
	}
	return false
}

// matches reports whether origin is prefix + <one or more DNS labels> + suffix,
// e.g. https://a.example.com and https://a.b.example.com for
// "https://*.example.com". The labels are checked character by character so a
// crafted Origin cannot smuggle in other URL syntax.
func (w wildOrigin) matches(origin string) bool {
	if len(origin) <= len(w.prefix)+len(w.suffix) ||
		!strings.HasPrefix(origin, w.prefix) || !strings.HasSuffix(origin, w.suffix) {
		return false
	}
	labels := origin[len(w.prefix) : len(origin)-len(w.suffix)]
	if labels[0] == '.' || labels[len(labels)-1] == '.' || strings.Contains(labels, "..") {
		return false
	}
	for i := 0; i < len(labels); i++ {
		c := labels[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
