package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/golang/snappy"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

const githubOIDCIssuer = "https://token.actions.githubusercontent.com"

// Attester checks that a GitHub Actions build provenance attestation for the
// sha256 digest exists, chains to the Sigstore public-good roots, is in Rekor,
// and was issued to exactly san.
type Attester interface {
	// Verify returns the source commit (Fulcio SourceRepositoryDigest) the
	// verified attestation was built from; "" if the certificate has none.
	Verify(ctx context.Context, repo, sha256hex, san string) (commit string, err error)
}

// SigstoreAttester is the real Attester. Entities fetches the candidate
// attestations; nil means GitHubAttestations against the public API.
type SigstoreAttester struct {
	Trusted root.TrustedMaterial
	// Load supplies Trusted on first use when it is nil, so a TUF outage
	// at startup costs an import, not the update server.
	Load     func() (root.TrustedMaterial, error)
	mu       sync.Mutex
	Entities func(ctx context.Context, repo, sha256hex string) ([]verify.SignedEntity, error)
	HTTP     *http.Client
	APIBase  string // default https://api.github.com
	noSCT    bool   // tests only: the virtual Sigstore has no CT log
}

func (a *SigstoreAttester) Verify(ctx context.Context, repo, sha256hex, san string) (string, error) {
	digest, err := hex.DecodeString(sha256hex)
	if err != nil || len(digest) != 32 {
		return "", fmt.Errorf("bad digest %q", sha256hex)
	}
	fetch := a.Entities
	if fetch == nil {
		fetch = a.GitHubAttestations
	}
	ents, err := fetch(ctx, repo, sha256hex)
	if err != nil {
		return "", fmt.Errorf("fetch attestations: %w", err)
	}
	if len(ents) == 0 {
		return "", fmt.Errorf("no attestations for sha256:%s", sha256hex)
	}
	tm, err := a.trusted()
	if err != nil {
		return "", fmt.Errorf("sigstore trusted root: %w", err)
	}
	opts := []verify.VerifierOption{verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1)}
	if !a.noSCT {
		opts = append(opts, verify.WithSignedCertificateTimestamps(1))
	}
	v, err := verify.NewVerifier(tm, opts...)
	if err != nil {
		return "", err
	}
	id, err := verify.NewShortCertificateIdentity(githubOIDCIssuer, "", san, "")
	if err != nil {
		return "", err
	}
	policy := verify.NewPolicy(verify.WithArtifactDigest("sha256", digest), verify.WithCertificateIdentity(id))
	// A digest can carry attestations from other signers (GitHub's own
	// release attestation, a copy uploaded elsewhere). One that passes the
	// exact policy is enough; report every failure if none does.
	var errs []error
	for i, e := range ents {
		res, err := v.Verify(e, policy)
		if err != nil {
			errs = append(errs, fmt.Errorf("attestation %d: %w", i, err))
			continue
		}
		if res.Signature != nil && res.Signature.Certificate != nil {
			return res.Signature.Certificate.SourceRepositoryDigest, nil
		}
		return "", nil
	}
	return "", fmt.Errorf("no attestation for sha256:%s matches %s: %w", sha256hex, san, errors.Join(errs...))
}

func (a *SigstoreAttester) trusted() (root.TrustedMaterial, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.Trusted == nil {
		if a.Load == nil {
			return nil, errors.New("not configured")
		}
		tm, err := a.Load()
		if err != nil {
			return nil, err
		}
		a.Trusted = tm
	}
	return a.Trusted, nil
}

const maxBundle = 4 << 20

// GitHubAttestations lists attestations from the unauthenticated
// /repos/{repo}/attestations/sha256:{digest} API. GitHub returns either an
// inline bundle or a bundle_url to a snappy-compressed JSON bundle.
func (a *SigstoreAttester) GitHubAttestations(ctx context.Context, repo, sha256hex string) ([]verify.SignedEntity, error) {
	base := a.APIBase
	if base == "" {
		base = "https://api.github.com"
	}
	body, err := a.get(ctx, base+"/repos/"+repo+"/attestations/sha256:"+sha256hex+"?per_page=100", true)
	if errors.Is(err, errNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var resp struct {
		Attestations []struct {
			Bundle    json.RawMessage `json:"bundle"`
			BundleURL string          `json:"bundle_url"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("attestations: %w", err)
	}
	var out []verify.SignedEntity
	for i, att := range resp.Attestations {
		raw := []byte(att.Bundle)
		if len(raw) == 0 || string(raw) == "null" {
			if u, err := url.Parse(att.BundleURL); err != nil || u.Scheme != "https" ||
				!strings.HasSuffix(u.Hostname(), ".blob.core.windows.net") {
				return nil, fmt.Errorf("attestation %d: no bundle and no usable bundle_url", i)
			}
			sn, err := a.get(ctx, att.BundleURL, false)
			if err != nil {
				return nil, fmt.Errorf("attestation %d bundle: %w", i, err)
			}
			if raw, err = decodeBundleBlob(sn); err != nil {
				return nil, fmt.Errorf("attestation %d bundle: %w", i, err)
			}
		}
		var b bundle.Bundle
		if err := b.UnmarshalJSON(raw); err != nil {
			return nil, fmt.Errorf("attestation %d bundle: %w", i, err)
		}
		out = append(out, &b)
	}
	return out, nil
}

func decodeBundleBlob(b []byte) ([]byte, error) {
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '{' {
		return t, nil
	}
	n, err := snappy.DecodedLen(b)
	if err != nil {
		return nil, fmt.Errorf("snappy: %w", err)
	}
	if n > maxBundle {
		return nil, fmt.Errorf("bundle too large (%d bytes)", n)
	}
	return snappy.Decode(nil, b)
}

func (a *SigstoreAttester) get(ctx context.Context, url string, api bool) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if api {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	resp, err := httpClient(a.HTTP).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", redactQuery(url), resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBundle+1))
	if err == nil && len(b) > maxBundle {
		err = errors.New("response too large")
	}
	return b, err
}

// redactQuery drops the query string: bundle URLs carry SAS tokens.
func redactQuery(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i]
	}
	return u
}

func httpClient(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return http.DefaultClient
}

// GitHubRedirects is a CheckRedirect for outbound import traffic: https only,
// to GitHub and the storage hosts it hands out (release assets on
// *.githubusercontent.com, attestation bundles on *.blob.core.windows.net).
func GitHubRedirects(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	h := req.URL.Hostname()
	ok := req.URL.Scheme == "https" && (h == "github.com" || h == "api.github.com" ||
		strings.HasSuffix(h, ".githubusercontent.com") || strings.HasSuffix(h, ".blob.core.windows.net"))
	if !ok {
		return fmt.Errorf("refusing redirect to %s://%s", req.URL.Scheme, h)
	}
	return nil
}
