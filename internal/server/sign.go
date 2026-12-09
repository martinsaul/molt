package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/martinsaul/molt/client"
)

const (
	// manifestTTL is the signed expiry: an offline-captured manifest cannot be
	// replayed (freeze attack) for longer than this.
	manifestTTL = 7 * 24 * time.Hour
	// resignAfter bounds how stale a cached signature gets before re-signing.
	resignAfter = time.Hour
)

// ParseSigningKeys reads comma-separated base64 (std or url) Ed25519 seeds (32 bytes) or
// full private keys (64 bytes). Every key signs every manifest (rollover).
func ParseSigningKeys(s string) ([]ed25519.PrivateKey, error) {
	var keys []ed25519.PrivateKey
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		b, err := decodeAnyB64(part)
		if err != nil {
			return nil, fmt.Errorf("signing key %d: %w", len(keys)+1, err)
		}
		switch len(b) {
		case ed25519.SeedSize:
			keys = append(keys, ed25519.NewKeyFromSeed(b))
		case ed25519.PrivateKeySize:
			keys = append(keys, ed25519.PrivateKey(b))
		default:
			return nil, fmt.Errorf("signing key %d: want 32 or 64 bytes, got %d", len(keys)+1, len(b))
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no signing keys")
	}
	return keys, nil
}

func decodeAnyB64(s string) ([]byte, error) {
	var err error
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		var b []byte
		if b, err = enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, err
}

// Signer produces and caches signed manifests.
type Signer struct {
	keys    []ed25519.PrivateKey
	baseURL string
	now     func() time.Time

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	body     []byte
	issuedAt time.Time
}

func NewSigner(keys []ed25519.PrivateKey, publicBaseURL string) *Signer {
	return &Signer{keys: keys, baseURL: strings.TrimRight(publicBaseURL, "/"), now: time.Now, cache: map[string]cached{}}
}

// PublicKeys returns base64 public keys and their key ids, for docs/clients.
func (s *Signer) PublicKeys() map[string]string {
	out := map[string]string{}
	for _, k := range s.keys {
		pub := k.Public().(ed25519.PublicKey)
		out[client.KeyID(pub)] = base64.StdEncoding.EncodeToString(pub)
	}
	return out
}

// BlobURL is the public download URL for a release.
func (s *Signer) BlobURL(rel Release) string {
	return fmt.Sprintf("%s/v1/blobs/%s/%s", s.baseURL, rel.SHA256, rel.Filename)
}

// Manifest returns the signed envelope JSON for rel as served under channel
// ("" = build-pinned). key identifies the cache slot; Invalidate drops it.
func (s *Signer) Manifest(key, channel string, rel Release, minSupported int64) ([]byte, error) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.cache[key]; ok && now.Sub(c.issuedAt) < resignAfter {
		return c.body, nil
	}
	p := client.Payload{
		Schema:            client.SchemaVersion,
		Package:           rel.Package,
		Channel:           channel,
		Platform:          rel.Platform,
		Version:           rel.Version,
		Build:             rel.Build,
		Kind:              rel.Kind,
		Filename:          rel.Filename,
		SHA256:            rel.SHA256,
		Size:              rel.Size,
		URL:               s.BlobURL(rel),
		ReleasedAt:        rel.ReleasedAt,
		Notes:             rel.Notes,
		MinSupportedBuild: minSupported,
		IssuedAt:          now.UTC().Truncate(time.Second),
		ExpiresAt:         now.UTC().Truncate(time.Second).Add(manifestTTL),
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(client.Sign(raw, s.keys...))
	if err != nil {
		return nil, err
	}
	s.cache[key] = cached{body: body, issuedAt: now}
	return body, nil
}

// Invalidate drops every cached manifest of pkg (cheap; caches refill lazily).
func (s *Signer) Invalidate(pkg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.cache {
		if strings.HasPrefix(k, pkg+"/") {
			delete(s.cache, k)
		}
	}
}
