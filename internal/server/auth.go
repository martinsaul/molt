package server

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// JWTVerifier checks RS256 JWTs from one issuer (iss == Issuer, aud contains
// Audience, sub is the caller's id). Only RS256 is accepted, which blocks
// alg=none and HS/RS key confusion. Keys come from the issuer's JWKS and are
// refetched when an unknown kid shows up (at most once a minute).
type JWTVerifier struct {
	JWKSURL  string
	Issuer   string
	Audience string
	HTTP     *http.Client
	Now      func() time.Time

	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey
	lastFetch time.Time
}

// Principal is the authenticated caller.
type Principal struct {
	Sub  string // the token's sub claim
	Name string // display name (informational only)
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type jwtClaims struct {
	Iss  string          `json:"iss"`
	Sub  string          `json:"sub"`
	Name string          `json:"name"`
	Aud  json.RawMessage `json:"aud"`
	Exp  *int64          `json:"exp"`
	Nbf  *int64          `json:"nbf"`
}

var errUnauthorized = errors.New("unauthorized")

func (v *JWTVerifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Verify validates a compact JWT and returns its principal.
func (v *JWTVerifier) Verify(ctx context.Context, token string) (Principal, error) {
	var p Principal
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return p, fmt.Errorf("%w: malformed token", errUnauthorized)
	}
	var h jwtHeader
	if err := decodeSegment(parts[0], &h); err != nil {
		return p, fmt.Errorf("%w: header: %v", errUnauthorized, err)
	}
	if h.Alg != "RS256" {
		return p, fmt.Errorf("%w: alg %q not allowed", errUnauthorized, h.Alg)
	}
	key, err := v.key(ctx, h.Kid)
	if err != nil {
		return p, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return p, fmt.Errorf("%w: signature encoding", errUnauthorized)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return p, fmt.Errorf("%w: bad signature", errUnauthorized)
	}
	var c jwtClaims
	if err := decodeSegment(parts[1], &c); err != nil {
		return p, fmt.Errorf("%w: claims: %v", errUnauthorized, err)
	}
	now := v.now().Unix()
	switch {
	case v.Issuer == "" || c.Iss != v.Issuer:
		return p, fmt.Errorf("%w: iss %q", errUnauthorized, c.Iss)
	case c.Exp == nil || now >= *c.Exp:
		return p, fmt.Errorf("%w: expired or no exp", errUnauthorized)
	case c.Nbf != nil && now < *c.Nbf-30:
		return p, fmt.Errorf("%w: not yet valid", errUnauthorized)
	case c.Sub == "":
		return p, fmt.Errorf("%w: no sub", errUnauthorized)
	case !audContains(c.Aud, v.Audience):
		return p, fmt.Errorf("%w: audience", errUnauthorized)
	}
	return Principal{Sub: c.Sub, Name: c.Name}, nil
}

func audContains(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == want {
				return true
			}
		}
	}
	return false
}

func decodeSegment(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (v *JWTVerifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	if !v.lastFetch.IsZero() && v.now().Sub(v.lastFetch) < time.Minute {
		return nil, fmt.Errorf("%w: unknown kid %q", errUnauthorized, kid)
	}
	v.lastFetch = v.now()
	keys, err := v.fetch(ctx)
	if err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	v.keys = keys
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("%w: unknown kid %q", errUnauthorized, kid)
}

func (v *JWTVerifier) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	hc := v.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.JWKSURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct {
			Kty, Kid, N, E, Alg, Use string
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, err
	}
	out := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || (k.Alg != "" && k.Alg != "RS256") || (k.Use != "" && k.Use != "sig") {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		out[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	if len(out) == 0 {
		return nil, errors.New("no usable RS256 keys")
	}
	return out, nil
}

// ACL maps package -> allowed principals (JWT sub values). Admins may act on any
// package, including creating new ones.
type ACL struct {
	Packages map[string]map[string]bool
	Admins   map[string]bool
}

// ParseACL reads "pkg=id1,id2;pkg2=id3" and a comma-separated admin list.
func ParseACL(packages, admins string) (ACL, error) {
	a := ACL{Packages: map[string]map[string]bool{}, Admins: map[string]bool{}}
	for _, id := range strings.Split(admins, ",") {
		if id = strings.TrimSpace(id); id != "" {
			a.Admins[id] = true
		}
	}
	for _, entry := range strings.Split(packages, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		pkg, ids, ok := strings.Cut(entry, "=")
		pkg = strings.TrimSpace(pkg)
		if !ok || !reName.MatchString(pkg) {
			return a, fmt.Errorf("bad ACL entry %q", entry)
		}
		set := map[string]bool{}
		for _, id := range strings.Split(ids, ",") {
			if id = strings.TrimSpace(id); id != "" {
				set[id] = true
			}
		}
		a.Packages[pkg] = set
	}
	return a, nil
}

func (a ACL) Allowed(sub, pkg string) bool {
	return a.Admins[sub] || a.Packages[pkg][sub]
}
