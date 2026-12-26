// Package filter is the per-route middleware framework of the data plane.
//
// A Filter wraps the next http.Handler. Gateway Compile builds one chain per
// route, once, so a request pays only for the filters its route configured.
// Filters never reach into gateway internals: what they need to tell the
// access log goes into Info, carried in the request context.
package filter

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
)

const (
	RequestIDHeader = "X-Request-Id"

	// ConsumerHeader tells upstreams who the authenticated caller is. The
	// gateway deletes any client-supplied value on every request, so an
	// upstream can trust it whenever it is present.
	ConsumerHeader = "X-Consumer-Name"
)

type Filter interface {
	Name() string
	Wrap(next http.Handler) http.Handler
}

// Chain wraps final so that fs[0] runs first.
func Chain(fs []Filter, final http.Handler) http.Handler {
	h := final
	for i := len(fs) - 1; i >= 0; i-- {
		h = fs[i].Wrap(h)
	}
	return h
}

// Info is per-request data that filters publish for the access log.
type Info struct {
	Consumer string // authenticated caller, if any
	Rejected string // "<filter>:<reason>" when a filter stopped the request
}

type infoKey struct{}

func WithInfo(ctx context.Context, i *Info) context.Context {
	return context.WithValue(ctx, infoKey{}, i)
}

// InfoFrom never returns nil; outside the gateway (unit tests) it hands back a
// throwaway value.
func InfoFrom(ctx context.Context) *Info {
	if i, ok := ctx.Value(infoKey{}).(*Info); ok {
		return i
	}
	return &Info{}
}

// Reject stops the request with a JSON error. filterName and reason are
// recorded for the access log only; the client sees the generic code and
// message, so responses never tell an attacker why a credential failed.
func Reject(w http.ResponseWriter, r *http.Request, filterName, reason string, status int, code, msg string) {
	InfoFrom(r.Context()).Rejected = filterName + ":" + reason
	WriteError(w, status, code, msg)
}

// WriteError sends a gateway-originated error (as opposed to an upstream one),
// tagged with the request ID so a user can quote it in a bug report.
func WriteError(w http.ResponseWriter, status int, code, msg string) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	body := map[string]string{
		"error":      code,
		"message":    msg,
		"request_id": h.Get(RequestIDHeader),
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// ClientIP is the direct TCP peer. Because the gateway drops client-supplied
// X-Forwarded-* headers, this is the only address it can vouch for.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
