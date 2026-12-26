package auth

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	jwksMaxBody      = 1 << 20
	jwksFetchTimeout = 5 * time.Second
	// At most one fetch attempt per interval, successful or not. This is what
	// stops a flood of tokens with random kids from turning the gateway into a
	// DDoS tool aimed at the identity provider, and what backs off a failing IdP.
	jwksMinRefresh = 10 * time.Second
)

// jwksSource fetches and caches an issuer's signing keys.
//
//   - Fresh cache hit: lock-free (one atomic load).
//   - Known kid but stale cache: serve the cached key now, refresh in the
//     background (stale-while-revalidate). An IdP outage never takes the
//     gateway down while cached keys remain.
//   - Unknown kid, or nothing cached yet: wait for a refresh. This is how key
//     rotation is picked up, and how the first requests after startup work.
//
// Keys are fetched lazily on first use, so the gateway starts and reloads even
// if the IdP is unreachable at that moment.
type jwksSource struct {
	name       string
	url        string
	ttl        time.Duration
	minRefresh time.Duration
	client     *http.Client
	log        *slog.Logger
	now        func() time.Time

	snap atomic.Pointer[keySet]

	mu          sync.Mutex // held for the whole of a fetch: single-flight
	lastAttempt time.Time  // guarded by mu
}

func newJWKSSource(name, url string, ttl time.Duration, log *slog.Logger) *jwksSource {
	return &jwksSource{
		name:       name,
		url:        url,
		ttl:        ttl,
		minRefresh: jwksMinRefresh,
		log:        log,
		now:        time.Now,
		client: &http.Client{
			Timeout: jwksFetchTimeout,
			// A JWKS URL that redirects is misconfigured, and following
			// redirects could downgrade us to plain http.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (s *jwksSource) lookup(kid string) (*rsa.PublicKey, error) {
	if ks := s.snap.Load(); ks != nil {
		if k := ks.find(kid); k != nil {
			if s.now().Sub(ks.fetched) >= s.ttl && s.mu.TryLock() {
				go func() {
					defer s.mu.Unlock()
					s.fetchLocked()
				}()
			}
			return k, nil
		}
	}

	// Unknown kid or empty cache: wait for a refresh. Concurrent callers queue
	// on the mutex; after the first finishes, the rest find lastAttempt fresh,
	// skip the fetch and read the new snapshot.
	s.mu.Lock()
	s.fetchLocked()
	s.mu.Unlock()

	ks := s.snap.Load()
	if ks == nil {
		return nil, &VerifyError{"jwks_unavailable"}
	}
	if k := ks.find(kid); k != nil {
		return k, nil
	}
	return nil, &VerifyError{"unknown_key"}
}

// fetchLocked requires s.mu. On failure the previous snapshot is kept.
func (s *jwksSource) fetchLocked() {
	now := s.now()
	if !s.lastAttempt.IsZero() && now.Sub(s.lastAttempt) < s.minRefresh {
		return
	}
	s.lastAttempt = now

	ks, err := s.download()
	if err != nil {
		s.log.Warn("jwks refresh failed", "provider", s.name, "url", s.url, "error", err,
			"serving_cached_keys", s.snap.Load() != nil)
		return
	}
	ks.fetched = now
	s.snap.Store(ks)
	s.log.Info("jwks refreshed", "provider", s.name, "keys", len(ks.byKID))
}

func (s *jwksSource) download() (*keySet, error) {
	ctx, cancel := context.WithTimeout(context.Background(), jwksFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, jwksMaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > jwksMaxBody {
		return nil, fmt.Errorf("response larger than %d bytes", jwksMaxBody)
	}
	return parseJWKS(body)
}

func parseJWKS(body []byte) (*keySet, error) {
	var doc struct {
		Keys []struct {
			KTY string `json:"kty"`
			KID string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("invalid JWKS JSON: %w", err)
	}

	ks := &keySet{byKID: make(map[string]*rsa.PublicKey, len(doc.Keys))}
	for _, k := range doc.Keys {
		// Only RSA signing keys usable with RS256; skip the rest (encryption
		// keys, EC keys, ...) instead of failing the whole document.
		if k.KTY != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
		eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		e := new(big.Int).SetBytes(eb)
		if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 || e.Int64()%2 == 0 {
			continue
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(e.Int64())}
		if checkRSAKey(pub) != nil {
			continue
		}
		ks.byKID[k.KID] = pub
	}
	// Never replace a working key set with an empty one.
	if len(ks.byKID) == 0 {
		return nil, fmt.Errorf("JWKS contains no usable RSA signing keys")
	}
	return ks, nil
}
