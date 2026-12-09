package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
)

// TestGitHubAttestationLive runs the production path (GitHub API, snappy
// bundle_url, TUF-fetched public-good root, SCTs) against a real public
// attestation: gh 2.105.0's amd64 .deb. Opt-in: MOLT_NET_TESTS=1.
func TestGitHubAttestationLive(t *testing.T) {
	if os.Getenv("MOLT_NET_TESTS") == "" {
		t.Skip("set MOLT_NET_TESTS=1 to hit api.github.com and the Sigstore TUF repo")
	}
	cache := filepath.Join(t.TempDir(), "tuf")
	a := &SigstoreAttester{Load: func() (root.TrustedMaterial, error) {
		return root.NewLiveTrustedRoot(tuf.DefaultOptions().WithCachePath(cache))
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	const digest = "1dac939af3e84fb3861927c984b357531341be9403b889e4aa86e8822145a09d"
	const san = "https://github.com/cli/cli/.github/workflows/deployment.yml@refs/heads/trunk"
	commit, err := a.Verify(ctx, "cli/cli", digest, san)
	if err != nil {
		t.Fatal(err)
	}
	if !reCommit.MatchString(commit) {
		t.Fatalf("no source commit from a real GitHub certificate: %q", commit)
	}
	if _, err := a.Verify(ctx, "cli/cli", digest, san+"x"); err == nil {
		t.Fatal("near-miss SAN verified")
	}
}
