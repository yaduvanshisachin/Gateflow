package ratelimit

import (
	"math"
	"net/http"
	"net/netip"
	"strconv"

	"apigw/dataplane/internal/config"
	"apigw/dataplane/internal/filter"
)

type rateFilter struct {
	lim        *Limiter
	byConsumer bool
	limitHdr   string
}

// New builds the rate-limit filter for one route; each route gets its own
// limiter, so limits on different routes never interact.
func New(c config.RateLimit) filter.Filter {
	return &rateFilter{
		lim:        NewLimiter(c.RequestsPerSecond, c.Burst),
		byConsumer: c.Key == config.RateKeyConsumer,
		limitHdr:   strconv.Itoa(c.Burst),
	}
}

func (f *rateFilter) Name() string { return "rate_limit" }

func (f *rateFilter) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The two key spaces are prefixed so a consumer named like an IP
		// address can never share a bucket with that address.
		key := "ip:" + ipKey(filter.ClientIP(r))
		if f.byConsumer {
			if c := filter.InfoFrom(r.Context()).Consumer; c != "" {
				key = "c:" + c
			}
		}

		d := f.lim.Allow(key)
		h := w.Header()
		h.Set("X-RateLimit-Limit", f.limitHdr)
		h.Set("X-RateLimit-Remaining", strconv.Itoa(d.Remaining))
		if !d.Allowed {
			secs := int(math.Ceil(d.RetryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			h.Set("Retry-After", strconv.Itoa(secs))
			filter.Reject(w, r, f.Name(), "exceeded", http.StatusTooManyRequests, "rate_limited", "too many requests; retry later")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ipKey groups IPv6 clients by /64. An ISP hands a customer at least a /64, so
// limiting per full address would give an attacker 2^64 fresh buckets.
// IPv4-mapped IPv6 addresses are treated as the IPv4 address they carry.
func ipKey(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	a = a.Unmap().WithZone("")
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}
