package config

import (
	"math"
	"net/url"
	"strings"
)

const (
	AuthAPIKey = "api_key"
	AuthJWT    = "jwt"

	RateKeyIP       = "ip"
	RateKeyConsumer = "consumer"

	DefaultAPIKeyHeader      = "X-API-Key"
	DefaultJWKSCacheSeconds  = 300
	DefaultClockSkewSeconds  = 30
	DefaultConsumerClaim     = "sub"
	DefaultCORSMaxAgeSeconds = 600
)

// Consumer is an API client identified by one or more API keys. Only the
// SHA-256 of each key is stored: a leaked config file or snapshot does not
// leak usable credentials. (Keys are 256-bit random values, so a fast hash is
// the right tool; slow password hashes are for low-entropy human passwords.)
// Generate a key and its hash with `gwtool apikey`.
type Consumer struct {
	Name    string   `json:"name"`
	APIKeys []APIKey `json:"api_keys"`
}

type APIKey struct {
	ID   string `json:"id"`   // free-form label, handy for rotation ("2026-11")
	Hash string `json:"hash"` // lower-case hex SHA-256 of the key
}

// JWTProvider describes a token issuer whose JWTs the gateway accepts.
// Issuer and audiences are mandatory: a signature alone proves who signed a
// token, not that it was meant for this API.
type JWTProvider struct {
	Name      string   `json:"name"`
	Issuer    string   `json:"issuer"`
	Audiences []string `json:"audiences"` // token must carry at least one

	// HS256: the shared secret is read from this environment variable when
	// the config is compiled, so secrets never live in the config file or in
	// control-plane snapshots. At least 32 bytes.
	HS256SecretEnv string `json:"hs256_secret_env"`

	// RS256: either static public keys or a JWKS endpoint (not both).
	PublicKeys []PublicKey `json:"public_keys"`
	JWKSURL    string      `json:"jwks_url"`
	// How long fetched JWKS keys are trusted before a refresh is attempted.
	JWKSCacheSeconds int `json:"jwks_cache_seconds"`

	ClockSkewSeconds int `json:"clock_skew_seconds"`
	// Claim that names the caller (becomes X-Consumer-Name). Default "sub".
	ConsumerClaim string `json:"consumer_claim"`
}

type PublicKey struct {
	KID string `json:"kid"`
	PEM string `json:"pem"` // PKIX "PUBLIC KEY" or PKCS#1 "RSA PUBLIC KEY"
}

// Auth is a route's authentication requirement.
type Auth struct {
	Type string `json:"type"` // api_key | jwt

	// api_key: header carrying the key. Default X-API-Key.
	KeyHeader string `json:"key_header"`
	// jwt: name of a jwt_providers entry.
	Provider string `json:"provider"`

	// By default the credential (API key header / Authorization header) is
	// removed before the request goes upstream. Set true to pass it through.
	ForwardCredentials bool `json:"forward_credentials"`
	// If set, only these consumers (api_key) or subjects (jwt) may use the route.
	AllowedConsumers []string `json:"allowed_consumers"`
}

// RateLimit is a per-key token bucket: Burst tokens max, refilled at
// RequestsPerSecond. The limit is per gateway node (Redis-backed global limits
// come in Phase 5).
type RateLimit struct {
	RequestsPerSecond float64 `json:"requests_per_second"`
	Burst             int     `json:"burst"` // default ceil(requests_per_second)
	// ip (default) | consumer. "consumer" falls back to ip for anonymous
	// callers and requires the route to have auth.
	Key string `json:"key"`
}

type CORS struct {
	// "*", exact origins ("https://app.example.com") or one-level-or-more
	// subdomain patterns ("https://*.example.com").
	AllowedOrigins   []string `json:"allowed_origins"`
	AllowedMethods   []string `json:"allowed_methods"` // default GET HEAD POST PUT PATCH DELETE
	AllowedHeaders   []string `json:"allowed_headers"` // default ["*"] = whatever the preflight asks for
	ExposedHeaders   []string `json:"exposed_headers"`
	AllowCredentials bool     `json:"allow_credentials"`
	MaxAgeSeconds    int      `json:"max_age_seconds"` // default 600
}

// normalizeIdentity validates consumers and JWT providers, applying defaults,
// and returns the sets of valid names for routes to reference.
func (c *Config) normalizeIdentity(add func(string, ...any)) (consumers, providers map[string]struct{}) {
	consumers = make(map[string]struct{}, len(c.Consumers))
	owners := map[string]string{} // key hash -> consumer
	for i := range c.Consumers {
		cn := &c.Consumers[i]
		if cn.Name == "" {
			add("consumers[%d]: name is required", i)
			continue
		}
		if _, dup := consumers[cn.Name]; dup {
			add("consumer %q: defined more than once", cn.Name)
		}
		consumers[cn.Name] = struct{}{}
		if len(cn.APIKeys) == 0 {
			add("consumer %q: at least one api key is required", cn.Name)
		}
		for j := range cn.APIKeys {
			k := &cn.APIKeys[j]
			h := strings.ToLower(k.Hash)
			if !isSHA256Hex(h) {
				add("consumer %q: api_keys[%d].hash must be 64 hex characters (the sha256 of the key; see `gwtool apikey`)", cn.Name, j)
				continue
			}
			k.Hash = h
			if prev, dup := owners[h]; dup {
				add("consumer %q: api_keys[%d] has the same hash as a key of consumer %q", cn.Name, j, prev)
			}
			owners[h] = cn.Name
		}
	}

	providers = make(map[string]struct{}, len(c.JWTProviders))
	for i := range c.JWTProviders {
		p := &c.JWTProviders[i]
		if p.Name == "" {
			add("jwt_providers[%d]: name is required", i)
			continue
		}
		if _, dup := providers[p.Name]; dup {
			add("jwt provider %q: defined more than once", p.Name)
		}
		providers[p.Name] = struct{}{}

		if p.Issuer == "" {
			add("jwt provider %q: issuer is required", p.Name)
		}
		if len(p.Audiences) == 0 {
			add("jwt provider %q: at least one audience is required (otherwise a token minted for another API would be accepted here)", p.Name)
		}
		for _, a := range p.Audiences {
			if a == "" {
				add("jwt provider %q: audiences must not contain an empty string", p.Name)
			}
		}

		if p.HS256SecretEnv == "" && len(p.PublicKeys) == 0 && p.JWKSURL == "" {
			add("jwt provider %q: configure hs256_secret_env, public_keys or jwks_url", p.Name)
		}
		if len(p.PublicKeys) > 0 && p.JWKSURL != "" {
			add("jwt provider %q: public_keys and jwks_url are mutually exclusive", p.Name)
		}
		if p.HS256SecretEnv != "" && !isEnvName(p.HS256SecretEnv) {
			add("jwt provider %q: hs256_secret_env %q is not a valid environment variable name", p.Name, p.HS256SecretEnv)
		}
		kids := map[string]struct{}{}
		for j, k := range p.PublicKeys {
			if k.KID == "" || k.PEM == "" {
				add("jwt provider %q: public_keys[%d] needs both kid and pem", p.Name, j)
			}
			if _, dup := kids[k.KID]; dup {
				add("jwt provider %q: duplicate public key kid %q", p.Name, k.KID)
			}
			kids[k.KID] = struct{}{}
		}
		if p.JWKSURL != "" {
			u, err := url.Parse(p.JWKSURL)
			switch {
			case err != nil || u.Host == "":
				add("jwt provider %q: jwks_url must be an absolute URL", p.Name)
			case u.Scheme == "https":
			case u.Scheme == "http" && isLoopback(u.Hostname()):
				// plain http only for local development
			default:
				add("jwt provider %q: jwks_url must use https (http is allowed only for localhost)", p.Name)
			}
		}

		p.JWKSCacheSeconds = defaultInt(p.JWKSCacheSeconds, DefaultJWKSCacheSeconds, "jwks_cache_seconds", p.Name, add)
		p.ClockSkewSeconds = defaultInt(p.ClockSkewSeconds, DefaultClockSkewSeconds, "clock_skew_seconds", p.Name, add)
		if p.ConsumerClaim == "" {
			p.ConsumerClaim = DefaultConsumerClaim
		}
	}
	return consumers, providers
}

func defaultInt(v, def int, field, provider string, add func(string, ...any)) int {
	switch {
	case v == 0:
		return def
	case v < 0:
		add("jwt provider %q: %s must be positive", provider, field)
	}
	return v
}

// normalizeSecurity validates a route's auth, rate_limit, cors and body limit.
func (r *Route) normalizeSecurity(add func(string, ...any), consumers, providers map[string]struct{}) {
	if a := r.Auth; a != nil {
		switch a.Type {
		case AuthAPIKey:
			switch {
			case a.KeyHeader == "":
				a.KeyHeader = DefaultAPIKeyHeader
			case !isToken(a.KeyHeader):
				add("route %q: auth.key_header %q is not a valid header name", r.Name, a.KeyHeader)
			}
			if a.Provider != "" {
				add("route %q: auth.provider is only valid for type %q", r.Name, AuthJWT)
			}
			if len(consumers) == 0 {
				add("route %q: auth type %q needs at least one entry in consumers", r.Name, AuthAPIKey)
			}
			for _, n := range a.AllowedConsumers {
				if _, ok := consumers[n]; !ok {
					add("route %q: auth.allowed_consumers references unknown consumer %q", r.Name, n)
				}
			}
		case AuthJWT:
			if _, ok := providers[a.Provider]; !ok {
				add("route %q: auth.provider %q is not a defined jwt provider", r.Name, a.Provider)
			}
			if a.KeyHeader != "" {
				add("route %q: auth.key_header is only valid for type %q", r.Name, AuthAPIKey)
			}
		default:
			add("route %q: auth.type %q must be %q or %q", r.Name, a.Type, AuthAPIKey, AuthJWT)
		}
	}

	if rl := r.RateLimit; rl != nil {
		switch {
		case math.IsNaN(rl.RequestsPerSecond) || rl.RequestsPerSecond <= 0 || rl.RequestsPerSecond > 1e6:
			add("route %q: rate_limit.requests_per_second must be in (0, 1000000]", r.Name)
		case rl.Burst < 0 || rl.Burst > 10_000_000:
			add("route %q: rate_limit.burst must be between 0 and 10000000", r.Name)
		case rl.Burst == 0:
			rl.Burst = int(math.Ceil(rl.RequestsPerSecond))
		}
		switch rl.Key {
		case "":
			rl.Key = RateKeyIP
		case RateKeyIP:
		case RateKeyConsumer:
			if r.Auth == nil {
				add("route %q: rate_limit.key %q requires the route to have auth", r.Name, RateKeyConsumer)
			}
		default:
			add("route %q: rate_limit.key %q must be %q or %q", r.Name, rl.Key, RateKeyIP, RateKeyConsumer)
		}
	}

	if cc := r.CORS; cc != nil {
		if len(cc.AllowedOrigins) == 0 {
			add("route %q: cors.allowed_origins must not be empty", r.Name)
		}
		for _, o := range cc.AllowedOrigins {
			if !validOriginPattern(o) {
				add("route %q: cors origin %q must be \"*\", \"null\", scheme://host[:port] or scheme://*.host", r.Name, o)
			}
			if o == "*" && cc.AllowCredentials {
				add("route %q: cors.allow_credentials cannot be combined with the \"*\" origin (browsers refuse it); list origins explicitly", r.Name)
			}
		}
		if len(cc.AllowedMethods) == 0 {
			cc.AllowedMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}
		}
		for _, m := range cc.AllowedMethods {
			if m == "" || strings.ToUpper(m) != m || !isToken(m) {
				add("route %q: cors method %q must be an upper-case token such as GET", r.Name, m)
			}
		}
		if len(cc.AllowedHeaders) == 0 {
			cc.AllowedHeaders = []string{"*"}
		}
		for _, h := range cc.AllowedHeaders {
			if h != "*" && !isToken(h) {
				add("route %q: cors allowed header %q is not a valid header name", r.Name, h)
			}
		}
		for _, h := range cc.ExposedHeaders {
			if !isToken(h) {
				add("route %q: cors exposed header %q is not a valid header name", r.Name, h)
			}
		}
		switch {
		case cc.MaxAgeSeconds == 0:
			cc.MaxAgeSeconds = DefaultCORSMaxAgeSeconds
		case cc.MaxAgeSeconds < 0:
			add("route %q: cors.max_age_seconds must be positive", r.Name)
		}
	}

	if r.MaxBodyBytes < 0 {
		add("route %q: max_body_bytes must not be negative", r.Name)
	}
}

func validOriginPattern(o string) bool {
	if o == "*" || o == "null" {
		return true
	}
	scheme, host, ok := strings.Cut(o, "://")
	if !ok || (scheme != "http" && scheme != "https") || host == "" {
		return false
	}
	host = strings.TrimPrefix(host, "*.")
	if host == "" || strings.ContainsAny(host, "*/?#@ \t") {
		return false
	}
	return true
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func isEnvName(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c == '_':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return s != ""
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// isToken reports whether s is a valid HTTP token (RFC 9110): the grammar for
// header field names and methods.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}
