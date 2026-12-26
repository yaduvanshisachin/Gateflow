// Package auth implements the gateway's authentication filters: API keys and
// JWT bearer tokens.
//
// On success a filter records the caller in filter.Info (for the access log)
// and sets X-Consumer-Name for the upstream. By default the credential itself
// is removed before the request is forwarded.
package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"apigw/dataplane/internal/config"
	"apigw/dataplane/internal/filter"
)

const maxAPIKeyLen = 512

// APIKeyStore maps key hashes to consumer names. It is immutable, so lookups
// need no lock.
//
// Lookup is by hash, not by comparing the presented key to stored keys: an
// attacker who controls the presented key cannot steer a hash prefix, so there
// is no useful timing signal to exploit.
type APIKeyStore struct {
	byHash map[[sha256.Size]byte]string
}

func NewAPIKeyStore(consumers []config.Consumer) (*APIKeyStore, error) {
	s := &APIKeyStore{byHash: make(map[[sha256.Size]byte]string)}
	for _, c := range consumers {
		for i, k := range c.APIKeys {
			raw, err := hex.DecodeString(k.Hash)
			if err != nil || len(raw) != sha256.Size {
				return nil, fmt.Errorf("consumer %q: api_keys[%d]: hash is not a hex sha256", c.Name, i)
			}
			var h [sha256.Size]byte
			copy(h[:], raw)
			s.byHash[h] = c.Name
		}
	}
	return s, nil
}

func (s *APIKeyStore) lookup(key string) (string, bool) {
	name, ok := s.byHash[sha256.Sum256([]byte(key))]
	return name, ok
}

type apiKeyFilter struct {
	store   *APIKeyStore
	header  string
	forward bool
	allowed map[string]struct{}
}

func NewAPIKey(store *APIKeyStore, a config.Auth) filter.Filter {
	return &apiKeyFilter{
		store:   store,
		header:  a.KeyHeader,
		forward: a.ForwardCredentials,
		allowed: toSet(a.AllowedConsumers),
	}
}

func (f *apiKeyFilter) Name() string { return "auth_api_key" }

func (f *apiKeyFilter) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vals := r.Header.Values(f.header)
		if len(vals) == 0 {
			unauthorized(w, r, f.Name(), "missing_credentials", `ApiKey realm="gateway"`)
			return
		}
		// Two values for one credential header is either a client bug or an
		// attempt to smuggle one past a proxy that reads a different copy.
		if len(vals) > 1 {
			unauthorized(w, r, f.Name(), "multiple_credentials", `ApiKey realm="gateway"`)
			return
		}
		key := strings.TrimSpace(vals[0])
		if key == "" || len(key) > maxAPIKeyLen {
			unauthorized(w, r, f.Name(), "malformed", `ApiKey realm="gateway"`)
			return
		}
		consumer, ok := f.store.lookup(key)
		if !ok {
			unauthorized(w, r, f.Name(), "invalid_key", `ApiKey realm="gateway"`)
			return
		}
		if !allowedConsumer(f.allowed, consumer) {
			forbidden(w, r, f.Name())
			return
		}
		admit(r, consumer)
		if !f.forward {
			r.Header.Del(f.header)
		}
		next.ServeHTTP(w, r)
	})
}

// admit records the authenticated caller.
func admit(r *http.Request, consumer string) {
	filter.InfoFrom(r.Context()).Consumer = consumer
	r.Header.Set(filter.ConsumerHeader, consumer)
}

func unauthorized(w http.ResponseWriter, r *http.Request, name, reason, challenge string) {
	w.Header().Set("WWW-Authenticate", challenge)
	filter.Reject(w, r, name, reason, http.StatusUnauthorized, "unauthorized", "missing or invalid credentials")
}

func forbidden(w http.ResponseWriter, r *http.Request, name string) {
	filter.Reject(w, r, name, "consumer_not_allowed", http.StatusForbidden, "forbidden", "these credentials may not use this route")
}

func toSet(s []string) map[string]struct{} {
	if len(s) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(s))
	for _, v := range s {
		m[v] = struct{}{}
	}
	return m
}

func allowedConsumer(allowed map[string]struct{}, consumer string) bool {
	if allowed == nil {
		return true
	}
	_, ok := allowed[consumer]
	return ok
}
