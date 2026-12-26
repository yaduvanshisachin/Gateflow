// Package gateway is the data plane's request path: match a route, run the
// route's filter chain (cors, auth, rate limit, body limit), pick an upstream
// target, proxy the request, and write one access-log line.
package gateway

import (
	"context"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"apigw/dataplane/internal/balancer"
	"apigw/dataplane/internal/config"
	"apigw/dataplane/internal/filter"
)

// drainDelay is how long a replaced Runtime keeps its idle upstream
// connections before they are closed.
const drainDelay = 30 * time.Second

type Gateway struct {
	rt  atomic.Pointer[Runtime]
	log *slog.Logger
}

func New(log *slog.Logger) *Gateway {
	return &Gateway{log: log}
}

// Apply compiles cfg and, only if that succeeds, atomically swaps it in.
// On error the previous config keeps serving.
func (g *Gateway) Apply(cfg *config.Config) error {
	rt, err := Compile(cfg, g.log)
	if err != nil {
		return err
	}
	if old := g.rt.Swap(rt); old != nil {
		time.AfterFunc(drainDelay, old.Close)
	}
	return nil
}

type Status struct {
	ConfigVersion uint64    `json:"config_version"`
	LoadedAt      time.Time `json:"loaded_at"`
	Services      int       `json:"services"`
	Routes        int       `json:"routes"`
}

// Status reports the active config; ok is false until one has been applied.
func (g *Gateway) Status() (Status, bool) {
	rt := g.rt.Load()
	if rt == nil {
		return Status{}, false
	}
	return Status{
		ConfigVersion: rt.version,
		LoadedAt:      rt.loadedAt,
		Services:      len(rt.services),
		Routes:        rt.routes,
	}, true
}

// reqState is per-request scratch space shared between ServeHTTP, the proxy's
// Rewrite/ErrorHandler hooks and the access log. It travels in the context.
// (What filters publish goes in filter.Info, which lives in the same context.)
type reqState struct {
	route        *routeRT
	target       *balancer.Target
	upstreamPath string
	err          string
}

type stateKey struct{}

func stateFrom(ctx context.Context) *reqState {
	if st, ok := ctx.Value(stateKey{}).(*reqState); ok {
		return st
	}
	return &reqState{}
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &statusRecorder{ResponseWriter: w}
	st := &reqState{}
	info := &filter.Info{}

	id := requestID(r)
	r.Header.Set(requestIDHeader, id) // forwarded to the upstream
	rec.Header().Set(requestIDHeader, id)
	// Identity headers are the gateway's to set. Dropping any client-supplied
	// copy means an upstream can trust X-Consumer-Name whenever it is present.
	r.Header.Del(filter.ConsumerHeader)

	ctx := context.WithValue(r.Context(), stateKey{}, st)
	r = r.WithContext(filter.WithInfo(ctx, info))

	defer func() { g.logAccess(r, rec, st, id, start) }()

	// One atomic load; everything below uses this immutable snapshot, so a
	// reload mid-request cannot change behaviour half way through.
	rt := g.rt.Load()
	if rt == nil {
		writeError(rec, http.StatusServiceUnavailable, "not_ready", "no configuration loaded")
		return
	}

	p := cleanPath(r.URL.Path)
	res, ok := rt.router.Match(r.Host, r.Method, p)
	if !ok && isPreflight(r) {
		// A browser preflights with OPTIONS, but a route usually lists only the
		// real method (say GET). Route the preflight as the request it asks
		// permission for, and only if that route has CORS configured: without
		// it nobody would answer the preflight and it would reach the upstream.
		alt, altOK := rt.router.Match(r.Host, r.Header.Get("Access-Control-Request-Method"), p)
		if altOK && alt.Value.hasCORS {
			res, ok = alt, true
		}
	}
	if !ok {
		writeError(rec, http.StatusNotFound, "route_not_found", "no route matches this request")
		return
	}
	route := res.Value

	upstreamPath := p
	if route.stripPrefix && res.Type == "prefix" {
		upstreamPath = stripPrefix(p, res.Path)
	}
	st.route = route
	st.upstreamPath = upstreamPath

	// cors -> auth -> rate limit -> body limit -> upstream (see compile).
	route.handler.ServeHTTP(rec, r)
}

func (g *Gateway) logAccess(r *http.Request, rec *statusRecorder, st *reqState, id string, start time.Time) {
	status := rec.status
	if status == 0 {
		status = http.StatusOK
	}

	// The query string is deliberately not logged: it often carries tokens.
	attrs := []slog.Attr{
		slog.String("request_id", id),
		slog.String("method", r.Method),
		slog.String("host", r.Host),
		slog.String("path", r.URL.Path),
		slog.Int("status", status),
		slog.Int64("bytes", rec.bytes),
		slog.Float64("duration_ms", float64(time.Since(start).Microseconds())/1000),
		slog.String("client_ip", filter.ClientIP(r)),
		slog.String("user_agent", r.UserAgent()),
	}
	if st.route != nil {
		attrs = append(attrs,
			slog.String("route", st.route.name),
			slog.String("service", st.route.svc.name))
	}
	if st.target != nil {
		attrs = append(attrs, slog.String("upstream", st.target.URL.Host))
	}
	if info := filter.InfoFrom(r.Context()); info != nil {
		if info.Consumer != "" {
			attrs = append(attrs, slog.String("consumer", info.Consumer))
		}
		// Why a filter stopped the request, e.g. "auth_jwt:expired". The client
		// is deliberately told less than this.
		if info.Rejected != "" {
			attrs = append(attrs, slog.String("rejected", info.Rejected))
		}
	}
	if st.err != "" {
		attrs = append(attrs, slog.String("error", st.err))
	}

	level := slog.LevelInfo
	if status >= 500 {
		level = slog.LevelWarn
	}
	g.log.LogAttrs(r.Context(), level, "access", attrs...)
}
