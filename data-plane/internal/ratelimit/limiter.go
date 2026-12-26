// Package ratelimit is an in-memory token-bucket rate limiter.
//
// Each key owns a bucket holding up to `burst` tokens, refilled continuously at
// `rate` tokens per second; a request spends one token. So a client may burst
// up to `burst` requests, then is held to `rate` per second on average.
//
// Scope: per gateway node. With N nodes the effective global limit is up to
// N x rate; a Redis-backed limiter for true global limits is planned (Phase 5).
// State is also per compiled config, so a config reload starts fresh buckets.
package ratelimit

import (
	"hash/maphash"
	"math"
	"sync"
	"time"
)

const (
	numShards       = 64
	maxKeysPerShard = 16384 // ~1M keys per limiter: bounds memory under key-flooding
	defaultSweep    = time.Minute
)

type Limiter struct {
	rate  float64
	burst float64

	seed   maphash.Seed // random per limiter, so shard choice can't be targeted
	shards [numShards]shard

	now         func() time.Time
	sweepEvery  time.Duration
	maxPerShard int
}

type shard struct {
	mu        sync.Mutex
	m         map[string]*bucket
	lastSweep time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

type Decision struct {
	Allowed    bool
	Remaining  int           // whole tokens left after this request
	RetryAfter time.Duration // when !Allowed: time until one token is available
}

func NewLimiter(requestsPerSecond float64, burst int) *Limiter {
	l := &Limiter{
		rate:        requestsPerSecond,
		burst:       float64(burst),
		seed:        maphash.MakeSeed(),
		now:         time.Now,
		sweepEvery:  defaultSweep,
		maxPerShard: maxKeysPerShard,
	}
	for i := range l.shards {
		l.shards[i].m = make(map[string]*bucket)
	}
	return l
}

func (l *Limiter) Allow(key string) Decision {
	s := &l.shards[maphash.String(l.seed, key)%numShards]
	now := l.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	if now.Sub(s.lastSweep) >= l.sweepEvery {
		l.sweep(s, now)
		s.lastSweep = now
	}

	b := s.m[key]
	if b == nil {
		if len(s.m) >= l.maxPerShard {
			l.sweep(s, now)
			if len(s.m) >= l.maxPerShard {
				// Still full of active keys: drop an arbitrary one (Go's map
				// iteration order is random) rather than grow without bound.
				for k := range s.m {
					delete(s.m, k)
					break
				}
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		s.m[key] = b
	} else {
		if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
			b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rate)
		}
		b.last = now
	}

	if b.tokens >= 1 {
		b.tokens--
		return Decision{Allowed: true, Remaining: int(b.tokens)}
	}
	wait := time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
	return Decision{RetryAfter: wait}
}

// sweep deletes buckets that have refilled completely. That deletion is
// lossless: a full bucket behaves exactly like a key that was never seen. No
// background goroutine is needed, so nothing leaks when a config is replaced.
func (l *Limiter) sweep(s *shard, now time.Time) {
	for k, b := range s.m {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(s.m, k)
		}
	}
}

// Len is the number of tracked keys (for tests and metrics).
func (l *Limiter) Len() int {
	n := 0
	for i := range l.shards {
		s := &l.shards[i]
		s.mu.Lock()
		n += len(s.m)
		s.mu.Unlock()
	}
	return n
}
