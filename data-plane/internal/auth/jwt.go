package auth

import (
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"apigw/dataplane/internal/config"
	"apigw/dataplane/internal/filter"
)

const (
	maxTokenBytes      = 8192
	minRSABits         = 2048
	minHMACSecretBytes = 32 // RFC 7518 §3.2: at least the hash output size
	maxConsumerLen     = 256
)

// VerifyError carries a short machine-readable reason. It goes to the access
// log, never to the client.
type VerifyError struct{ Reason string }

func (e *VerifyError) Error() string { return "jwt: " + e.Reason }

func fail(reason string) (string, error) { return "", &VerifyError{reason} }

// JWTVerifier validates compact JWS tokens against one provider's settings.
// It is safe for concurrent use.
//
// Defenses against the classic JWT attacks:
//   - "alg":"none" and any algorithm other than HS256/RS256 are rejected.
//   - The algorithm never selects the key *type*. HS256 verifies only with the
//     configured shared secret; RS256 only with RSA public keys. So the
//     RS256->HS256 confusion attack (signing with the public key as an HMAC
//     secret) cannot succeed: the public key is never used as an HMAC key.
//   - A provider with no HMAC secret rejects HS256 tokens outright, and one
//     with no RSA keys rejects RS256 tokens.
//   - The signature is checked before any claim is trusted.
//   - exp is mandatory; iss and aud must match the provider config.
type JWTVerifier struct {
	issuer    string
	audiences map[string]struct{}
	secret    []byte // HS256; nil = HS256 disabled
	static    *keySet
	jwks      *jwksSource
	skew      time.Duration
	claim     string
	now       func() time.Time
}

// NewJWTVerifier builds a verifier. It reads the HS256 secret from the
// environment and parses static keys, so a bad provider fails the whole config
// compile (and the previous config keeps serving).
func NewJWTVerifier(p config.JWTProvider, log *slog.Logger) (*JWTVerifier, error) {
	v := &JWTVerifier{
		issuer:    p.Issuer,
		audiences: toSet(p.Audiences),
		skew:      time.Duration(p.ClockSkewSeconds) * time.Second,
		claim:     p.ConsumerClaim,
		now:       time.Now,
	}

	if p.HS256SecretEnv != "" {
		s := os.Getenv(p.HS256SecretEnv)
		if len(s) < minHMACSecretBytes {
			return nil, fmt.Errorf("jwt provider %q: environment variable %s must hold an HS256 secret of at least %d bytes",
				p.Name, p.HS256SecretEnv, minHMACSecretBytes)
		}
		v.secret = []byte(s)
	}

	if len(p.PublicKeys) > 0 {
		ks := &keySet{byKID: make(map[string]*rsa.PublicKey, len(p.PublicKeys))}
		for _, k := range p.PublicKeys {
			pub, err := parseRSAPublicKey(k.PEM)
			if err != nil {
				return nil, fmt.Errorf("jwt provider %q: public key %q: %w", p.Name, k.KID, err)
			}
			ks.byKID[k.KID] = pub
		}
		v.static = ks
	}

	if p.JWKSURL != "" {
		if log == nil {
			log = slog.New(slog.NewTextHandler(io.Discard, nil))
		}
		v.jwks = newJWKSSource(p.Name, p.JWKSURL, time.Duration(p.JWKSCacheSeconds)*time.Second, log)
	}
	return v, nil
}

// Verify checks token and returns the consumer name from the configured claim.
// Errors are always *VerifyError.
func (v *JWTVerifier) Verify(token string) (string, error) {
	if len(token) > maxTokenBytes {
		return fail("malformed")
	}
	h64, rest, ok1 := strings.Cut(token, ".")
	p64, s64, ok2 := strings.Cut(rest, ".")
	if !ok1 || !ok2 || strings.Contains(s64, ".") {
		return fail("malformed")
	}

	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSegment(h64, &hdr); err != nil {
		return fail("malformed")
	}
	sig, err := base64.RawURLEncoding.DecodeString(s64)
	if err != nil {
		return fail("malformed")
	}
	signingInput := token[:len(h64)+1+len(p64)]

	switch hdr.Alg {
	case "HS256":
		if v.secret == nil {
			return fail("alg_not_allowed")
		}
		mac := hmac.New(sha256.New, v.secret)
		mac.Write([]byte(signingInput))
		if !hmac.Equal(mac.Sum(nil), sig) {
			return fail("bad_signature")
		}
	case "RS256":
		key, err := v.rsaKey(hdr.Kid)
		if err != nil {
			return "", err
		}
		digest := sha256.Sum256([]byte(signingInput))
		if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) != nil {
			return fail("bad_signature")
		}
	default: // includes "none", "", ES256, PS256, ...
		return fail("alg_not_allowed")
	}

	// The signature is valid, so the payload is the issuer's word.
	var claims map[string]any
	if err := decodeSegment(p64, &claims); err != nil {
		return fail("malformed")
	}
	return v.checkClaims(claims)
}

func (v *JWTVerifier) rsaKey(kid string) (*rsa.PublicKey, error) {
	switch {
	case v.static != nil:
		if k := v.static.find(kid); k != nil {
			return k, nil
		}
		return nil, &VerifyError{"unknown_key"}
	case v.jwks != nil:
		return v.jwks.lookup(kid)
	default:
		return nil, &VerifyError{"alg_not_allowed"}
	}
}

func (v *JWTVerifier) checkClaims(c map[string]any) (string, error) {
	now := v.now()

	expF, ok := c["exp"].(float64)
	if !ok {
		return fail("missing_exp")
	}
	exp, ok := unixTime(expF)
	if !ok {
		return fail("malformed")
	}
	if !now.Before(exp.Add(v.skew)) {
		return fail("expired")
	}

	if raw, present := c["nbf"]; present {
		f, isNum := raw.(float64)
		nbf, valid := unixTime(f)
		if !isNum || !valid {
			return fail("malformed")
		}
		if now.Add(v.skew).Before(nbf) {
			return fail("not_yet_valid")
		}
	}

	if iss, _ := c["iss"].(string); iss != v.issuer {
		return fail("bad_issuer")
	}
	if !v.audienceOK(c["aud"]) {
		return fail("bad_audience")
	}

	consumer, _ := c[v.claim].(string)
	if consumer == "" || len(consumer) > maxConsumerLen || hasControl(consumer) {
		return fail("bad_consumer_claim")
	}
	return consumer, nil
}

// audienceOK accepts the two shapes RFC 7519 allows: a string or an array of
// strings. The token needs to name at least one of our audiences.
func (v *JWTVerifier) audienceOK(aud any) bool {
	switch a := aud.(type) {
	case string:
		_, ok := v.audiences[a]
		return ok
	case []any:
		for _, e := range a {
			if s, isStr := e.(string); isStr {
				if _, ok := v.audiences[s]; ok {
					return true
				}
			}
		}
	}
	return false
}

func decodeSegment(seg string, into any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, into)
}

// unixTime converts a JWT NumericDate, rejecting values that are negative or
// beyond year 9999 (and so cannot overflow the int64 conversion).
func unixTime(f float64) (time.Time, bool) {
	if f < 0 || f > 253402300799 {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// keySet holds RSA public keys by kid.
type keySet struct {
	byKID   map[string]*rsa.PublicKey
	fetched time.Time // JWKS only
}

// find returns the key for kid. A token without a kid is accepted only when
// the set has exactly one key, so the choice is never ambiguous.
func (ks *keySet) find(kid string) *rsa.PublicKey {
	if kid != "" {
		return ks.byKID[kid]
	}
	if len(ks.byKID) == 1 {
		for _, k := range ks.byKID {
			return k
		}
	}
	return nil
}

func parseRSAPublicKey(pemStr string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("not valid PEM")
	}
	var (
		pub any
		err error
	)
	switch block.Type {
	case "PUBLIC KEY":
		pub, err = x509.ParsePKIXPublicKey(block.Bytes)
	case "RSA PUBLIC KEY":
		pub, err = x509.ParsePKCS1PublicKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unsupported PEM type %q (want PUBLIC KEY or RSA PUBLIC KEY)", block.Type)
	}
	if err != nil {
		return nil, err
	}
	rk, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("not an RSA public key")
	}
	if err := checkRSAKey(rk); err != nil {
		return nil, err
	}
	return rk, nil
}

func checkRSAKey(k *rsa.PublicKey) error {
	if k.N == nil || k.N.BitLen() < minRSABits {
		return fmt.Errorf("RSA key is smaller than %d bits", minRSABits)
	}
	return nil
}

// ---- filter ----

type jwtFilter struct {
	v       *JWTVerifier
	forward bool
	allowed map[string]struct{}
}

func NewJWT(v *JWTVerifier, a config.Auth) filter.Filter {
	return &jwtFilter{v: v, forward: a.ForwardCredentials, allowed: toSet(a.AllowedConsumers)}
}

func (f *jwtFilter) Name() string { return "auth_jwt" }

const bearerChallenge = `Bearer realm="gateway"`

func (f *jwtFilter) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vals := r.Header.Values("Authorization")
		if len(vals) == 0 {
			unauthorized(w, r, f.Name(), "missing_credentials", bearerChallenge)
			return
		}
		if len(vals) > 1 {
			unauthorized(w, r, f.Name(), "multiple_credentials", bearerChallenge)
			return
		}
		const prefix = "Bearer "
		h := vals[0]
		if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
			unauthorized(w, r, f.Name(), "not_bearer", bearerChallenge)
			return
		}

		consumer, err := f.v.Verify(strings.TrimSpace(h[len(prefix):]))
		if err != nil {
			reason := "invalid"
			if ve, ok := err.(*VerifyError); ok {
				reason = ve.Reason
			}
			unauthorized(w, r, f.Name(), reason, bearerChallenge+`, error="invalid_token"`)
			return
		}
		if !allowedConsumer(f.allowed, consumer) {
			forbidden(w, r, f.Name())
			return
		}
		admit(r, consumer)
		if !f.forward {
			r.Header.Del("Authorization")
		}
		next.ServeHTTP(w, r)
	})
}
