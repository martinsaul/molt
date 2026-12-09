package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

const testRepo = "example-org/myapp"

func sanFor(tag string) string {
	return "https://github.com/" + testRepo + "/.github/workflows/release.yml@refs/tags/" + tag
}

// fakeAttestations is a GitHub attestation store backed by a virtual
// Sigstore (Fulcio, Rekor, CT, TSA all in memory).
type fakeAttestations struct {
	t  *testing.T
	vs *ca.VirtualSigstore
	mu sync.Mutex
	by map[string][]verify.SignedEntity // sha256 -> entities
}

func newFakeAttestations(t *testing.T) *fakeAttestations {
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	return &fakeAttestations{t: t, vs: vs, by: map[string][]verify.SignedEntity{}}
}

func (f *fakeAttestations) attest(sha, san, issuer string) {
	f.t.Helper()
	stmt, _ := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"name": "asset", "digest": map[string]string{"sha256": sha}}},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate":     map[string]any{},
	})
	e, err := f.vs.Attest(san, issuer, stmt)
	if err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	f.by[sha] = append(f.by[sha], e)
	f.mu.Unlock()
}

func (f *fakeAttestations) attester() *SigstoreAttester {
	return &SigstoreAttester{Trusted: f.vs, noSCT: true, Entities: func(_ context.Context, repo, sha string) ([]verify.SignedEntity, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if repo != testRepo {
			return nil, nil
		}
		return f.by[sha], nil
	}}
}

// commitAttester runs the real Sigstore verification and then reports the
// source commit set per tag: the virtual Sigstore's certificates carry no
// Fulcio GitHub extensions.
type commitAttester struct {
	inner   *SigstoreAttester
	mu      sync.Mutex
	commits map[string]string // san -> commit
}

func (c *commitAttester) Verify(ctx context.Context, repo, sha256hex, san string) (string, error) {
	if _, err := c.inner.Verify(ctx, repo, sha256hex, san); err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.commits[san], nil
}

func (c *commitAttester) set(tag, commit string) {
	c.mu.Lock()
	c.commits[sanFor(tag)] = commit
	c.mu.Unlock()
}

const commitA = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
const commitB = "0123456789abcdef0123456789abcdef01234567"

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestAttestation(t *testing.T) {
	fa := newFakeAttestations(t)
	a := fa.attester()
	ctx := context.Background()
	blob := []byte("asset bytes")
	d := sha(blob)
	fa.attest(d, sanFor("b140"), githubOIDCIssuer)

	if _, err := a.Verify(ctx, testRepo, d, sanFor("b140")); err != nil {
		t.Fatalf("exact SAN: %v", err)
	}
	for name, san := range map[string]string{
		"other tag":      sanFor("b150"),
		"other workflow": "https://github.com/" + testRepo + "/.github/workflows/other.yml@refs/tags/b140",
		"branch ref":     "https://github.com/" + testRepo + "/.github/workflows/release.yml@refs/heads/main",
		"prefix only":    "https://github.com/" + testRepo + "/.github/workflows/release.yml@refs/tags/b224",
	} {
		if _, err := a.Verify(ctx, testRepo, d, san); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	if _, err := a.Verify(ctx, testRepo, sha([]byte("other")), sanFor("b140")); err == nil {
		t.Error("unattested digest verified")
	}
	if _, err := a.Verify(ctx, "someone/else", d, sanFor("b140")); err == nil {
		t.Error("other repo verified")
	}

	// Wrong issuer only: fails. Add a good one next to a bad one: passes.
	d2 := sha([]byte("second"))
	fa.attest(d2, sanFor("b140"), "https://accounts.example.com")
	if _, err := a.Verify(ctx, testRepo, d2, sanFor("b140")); err == nil {
		t.Error("wrong issuer verified")
	}
	fa.attest(d2, sanFor("b140"), githubOIDCIssuer)
	if _, err := a.Verify(ctx, testRepo, d2, sanFor("b140")); err != nil {
		t.Errorf("one good among several: %v", err)
	}

	// A statement about different bytes, attested for d3, does not count.
	d3 := sha([]byte("third"))
	stmt, _ := json.Marshal(map[string]any{
		"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1", "predicate": map[string]any{},
		"subject": []any{map[string]any{"name": "x", "digest": map[string]string{"sha256": sha([]byte("not third"))}}},
	})
	e, err := fa.vs.Attest(sanFor("b140"), githubOIDCIssuer, stmt)
	if err != nil {
		t.Fatal(err)
	}
	fa.by[d3] = []verify.SignedEntity{e}
	if _, err := a.Verify(ctx, testRepo, d3, sanFor("b140")); err == nil {
		t.Error("subject mismatch verified")
	}
}

// --- fake GitHub release + importer rig ---

type ghFake struct {
	mu       sync.Mutex
	releases map[string]*ghRelease
	files    map[string][]byte
	srv      *httptest.Server
}

func newGHFake(t *testing.T) *ghFake {
	g := &ghFake{releases: map[string]*ghRelease{}, files: map[string][]byte{}}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		if r.URL.Path == "/repos/"+testRepo+"/releases" {
			var list []*ghRelease
			for _, rel := range g.releases {
				list = append(list, rel)
			}
			json.NewEncoder(w).Encode(list)
			return
		}
		if tag, ok := strings.CutPrefix(r.URL.Path, "/repos/"+testRepo+"/releases/tags/"); ok {
			if rel := g.releases[tag]; rel != nil {
				json.NewEncoder(w).Encode(rel)
				return
			}
		}
		if b, ok := g.files[r.URL.Path]; ok {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(g.srv.Close)
	return g
}

// addRelease publishes files (name -> bytes) as tag, with a SHA256SUMS
// listing all of them unless sums is given.
func (g *ghFake) addRelease(tag string, files map[string][]byte, sums []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if sums == nil {
		var sb strings.Builder
		for name, b := range files {
			fmt.Fprintf(&sb, "%s  %s\n", sha(b), name)
		}
		sums = []byte(sb.String())
	}
	all := map[string][]byte{sumsName: sums}
	for k, v := range files {
		all[k] = v
	}
	rel := &ghRelease{TagName: tag, Body: "Notes for " + tag}
	for name, b := range all {
		p := "/dl/" + tag + "/" + name
		g.files[p] = b
		rel.Assets = append(rel.Assets, ghAsset{Name: name, Size: int64(len(b)), URL: g.srv.URL + p, Digest: "sha256:" + sha(b)})
	}
	g.releases[tag] = rel
}

const testConfig = `{"sources": {"myapp": {
  "repo": "example-org/myapp",
  "workflow": ".github/workflows/release.yml",
  "secretEnv": "TEST_HOOK_SECRET",
  "authenticodeRootSHA256": "%s",
  "authenticodeLeafCN": "Example Publisher",
  "assets": [
    {"name": "myapp-windows_{ver}-{N}.zip", "package": "myapp", "platform": "windows-amd64", "kind": "zip", "authenticode": true},
    {"name": "myapp_{ver}-{N}_amd64.deb", "package": "myapp", "platform": "linux-amd64", "kind": "deb"},
    {"name": "myapp-linux-extra_{ver}-{N}.zip", "package": "myapp-extra", "platform": "linux-amd64", "kind": "zip"},
    {"name": "molt-swap_{ver}-{N}_windows-amd64.exe", "package": "molt-swap", "platform": "windows-amd64", "kind": "exe", "authenticode": true}
  ]}}}`

const testSecret = "0123456789abcdef0123456789abcdef" // gitleaks:allow (dummy test value)

type importRig struct {
	*rig
	gh  *ghFake
	fa  *fakeAttestations
	ca  *commitAttester
	pki *codeSignPKI
	im  *Importer
}

func newImportRig(t *testing.T) *importRig {
	r := newRig(t)
	acl, _ := ParseACL("myapp="+publisher+";myapp-extra="+publisher+";molt-swap="+publisher, "")
	r.srv.ACL = acl
	ir := &importRig{rig: r, gh: newGHFake(t), fa: newFakeAttestations(t), pki: newCodeSignPKI(t)}
	path := filepath.Join(t.TempDir(), "import.json")
	os.WriteFile(path, []byte(fmt.Sprintf(testConfig, certSHA256(ir.pki.root.cert))), 0o600)
	cfg, err := LoadImportConfig(path, func(k string) string {
		if k == "TEST_HOOK_SECRET" {
			return testSecret
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	ir.ca = &commitAttester{inner: ir.fa.attester(), commits: map[string]string{}}
	ir.im = &Importer{
		Store: r.srv.Store, Signer: r.srv.Signer, Config: cfg, Attest: ir.ca,
		CodeSign: map[string]*CodeSignPolicy{"myapp": ir.pki.policy()},
		APIBase:  ir.gh.srv.URL, MaxAsset: 1 << 20, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	r.srv.Import = ir.im
	return ir
}

// release builds a complete, correctly signed and attested release for tag.
// mutate may alter the files before they are attested and published.
func (ir *importRig) release(tag string, mutate func(files map[string][]byte)) map[string][]byte {
	n, _, ok := parseTag(tag)
	if !ok {
		ir.t.Fatalf("bad tag %s", tag)
	}
	exe := signPE(ir.t, unsignedExe(ir.t), ir.pki.leaf, ir.pki.root, ir.pki.tsa)
	files := map[string][]byte{
		fmt.Sprintf("myapp-windows_1.4.0-%d.zip", n):           mkZip(ir.t, map[string][]byte{"myapp/myapp.exe": exe, "myapp/" + tag: nil}),
		fmt.Sprintf("myapp-windows_1.4.0-%d-unsigned.zip", n):  mkZip(ir.t, map[string][]byte{"myapp/myapp.exe": unsignedExe(ir.t)}),
		fmt.Sprintf("myapp_1.4.0-%d_amd64.deb", n):             []byte("deb " + tag),
		fmt.Sprintf("myapp-linux-extra_1.4.0-%d.zip", n):       mkZip(ir.t, map[string][]byte{"myapp/myapp": []byte("elf " + tag)}),
		fmt.Sprintf("molt-swap_1.4.0-%d_windows-amd64.exe", n): signPE(ir.t, unsignedExe(ir.t), ir.pki.leaf, ir.pki.root, ir.pki.tsa),
	}
	if mutate != nil {
		mutate(files)
	}
	return files
}

func (ir *importRig) publishRelease(tag string, files map[string][]byte, sums []byte, attest bool) {
	ir.ca.mu.Lock()
	if _, ok := ir.ca.commits[sanFor(tag)]; !ok {
		ir.ca.commits[sanFor(tag)] = commitA
	}
	ir.ca.mu.Unlock()
	if attest {
		for _, b := range files {
			ir.fa.attest(sha(b), sanFor(tag), githubOIDCIssuer)
		}
	}
	ir.gh.addRelease(tag, files, sums)
	if attest {
		ir.gh.mu.Lock()
		ir.fa.attest(sha(ir.gh.files["/dl/"+tag+"/"+sumsName]), sanFor(tag), githubOIDCIssuer)
		ir.gh.mu.Unlock()
	}
}

func (ir *importRig) run(tag string) ImportRecord {
	ir.t.Helper()
	if _, err := ir.im.Start("myapp", tag, "test", ""); err != nil {
		ir.t.Fatalf("start %s: %v", tag, err)
	}
	ir.im.Wait()
	recs, err := ir.im.Store.ListImports("myapp")
	if err != nil {
		ir.t.Fatal(err)
	}
	for _, r := range recs {
		if r.Tag == tag {
			return r
		}
	}
	ir.t.Fatalf("no record for %s", tag)
	return ImportRecord{}
}

func (ir *importRig) channel(pkg, ch, platform string) int64 {
	c, err := ir.im.Store.GetChannel(pkg, ch, platform)
	if err != nil {
		return 0
	}
	return c.Current.Build
}

var targets = [][2]string{{"myapp", "windows-amd64"}, {"myapp", "linux-amd64"}, {"myapp-extra", "linux-amd64"}, {"molt-swap", "windows-amd64"}}

func TestImportHappyPathAndChannels(t *testing.T) {
	ir := newImportRig(t)
	ir.publishRelease("b140", ir.release("b140", nil), nil, true)
	rec := ir.run("b140")
	if rec.Status != "ok" {
		t.Fatalf("b140: %+v", rec)
	}
	if len(rec.Releases) != len(targets) {
		t.Fatalf("releases: %+v", rec.Releases)
	}
	for _, tg := range targets {
		if got := ir.channel(tg[0], "beta", tg[1]); got != 140 {
			t.Errorf("%v beta = %d", tg, got)
		}
		if got := ir.channel(tg[0], "stable", tg[1]); got != 0 {
			t.Errorf("%v stable moved by a beta tag: %d", tg, got)
		}
		rel, err := ir.im.Store.GetRelease(tg[0], tg[1], 140)
		if err != nil || rel.Version != "1.4.0" || rel.Notes != "Notes for b140" || rel.PublishedBy != "github:example-org/myapp@b140" {
			t.Errorf("%v release: %+v %v", tg, rel, err)
		}
		if _, err := os.Stat(ir.im.Store.BlobPath(rel.SHA256)); err != nil {
			t.Errorf("%v blob: %v", tg, err)
		}
	}
	if w := rec.Releases[0]; w.Platform != "windows-amd64" || len(w.Signed) != 1 {
		t.Errorf("windows asset: %+v", w)
	}
	if strings.Contains(fmt.Sprint(rec.Releases), "unsigned") {
		t.Error("imported the -unsigned zip")
	}

	// Promote: b141-stable sets stable and pulls beta up from 140.
	ir.publishRelease("b141-stable", ir.release("b141-stable", nil), nil, true)
	if rec := ir.run("b141-stable"); rec.Status != "ok" {
		t.Fatalf("b141-stable: %+v", rec)
	}
	for _, tg := range targets {
		if s, b := ir.channel(tg[0], "stable", tg[1]), ir.channel(tg[0], "beta", tg[1]); s != 141 || b != 141 {
			t.Errorf("%v after stable: stable=%d beta=%d", tg, s, b)
		}
	}

	// A newer beta moves beta only.
	ir.publishRelease("b150", ir.release("b150", nil), nil, true)
	if rec := ir.run("b150"); rec.Status != "ok" {
		t.Fatalf("b150: %+v", rec)
	}
	// Stable for an older build than beta: stable moves, beta stays.
	ir.publishRelease("b151-stable", ir.release("b151-stable", nil), nil, true)
	ir.run("b151-stable")
	if s, b := ir.channel("myapp", "stable", "linux-amd64"), ir.channel("myapp", "beta", "linux-amd64"); s != 151 || b != 151 {
		t.Fatalf("stable=%d beta=%d", s, b)
	}

	// Replaying an old import is idempotent and never rolls channels back.
	rec = ir.run("b140")
	if rec.Status != "ok" {
		t.Fatalf("replay: %+v", rec)
	}
	for _, r := range rec.Releases {
		if r.Created {
			t.Errorf("replay re-created %+v", r)
		}
	}
	for _, m := range rec.Channels {
		if m.Moved {
			t.Errorf("replay moved %+v", m)
		}
	}
	if b := ir.channel("myapp", "beta", "linux-amd64"); b != 151 {
		t.Fatalf("beta rolled back to %d", b)
	}
}

func TestImportFailuresPublishNothing(t *testing.T) {
	cases := []struct {
		name   string
		tag    string
		mutate func(ir *importRig, files map[string][]byte) (sums []byte, attest bool)
		want   string
	}{
		{"unattested", "b100", func(ir *importRig, f map[string][]byte) ([]byte, bool) { return nil, false }, "no attestations"},
		{"one asset unattested", "b100", func(ir *importRig, f map[string][]byte) ([]byte, bool) {
			for name, b := range f {
				if !strings.HasSuffix(name, ".deb") {
					ir.fa.attest(sha(b), sanFor("b100"), githubOIDCIssuer)
				}
			}
			return nil, false
		}, "_amd64.deb: no attestations"},
		{"attested for another tag", "b100", func(ir *importRig, f map[string][]byte) ([]byte, bool) {
			for _, b := range f {
				ir.fa.attest(sha(b), sanFor("b90"), githubOIDCIssuer)
			}
			return nil, false
		}, "no attestation"},
		{"asset missing from sums", "b100", func(ir *importRig, f map[string][]byte) ([]byte, bool) {
			var sb strings.Builder
			for name, b := range f {
				if !strings.HasSuffix(name, ".deb") {
					fmt.Fprintf(&sb, "%s  %s\n", sha(b), name)
				}
			}
			return []byte(sb.String()), true
		}, "is not in SHA256SUMS"},
		{"sums wrong hash", "b100", func(ir *importRig, f map[string][]byte) ([]byte, bool) {
			var sb strings.Builder
			for name, b := range f {
				if strings.HasSuffix(name, ".deb") {
					b = []byte("something else")
				}
				fmt.Fprintf(&sb, "%s *%s\n", sha(b), name)
			}
			return []byte(sb.String()), true
		}, "differs from SHA256SUMS"},
		{"build number mismatch", "b100", func(ir *importRig, f map[string][]byte) ([]byte, bool) {
			for name, b := range f {
				if strings.HasSuffix(name, ".deb") {
					delete(f, name)
					f["myapp_1.4.0-110_amd64.deb"] = b
				}
			}
			return nil, true
		}, "has build 110"},
		{"missing asset", "b100", func(ir *importRig, f map[string][]byte) ([]byte, bool) {
			for name := range f {
				if strings.HasPrefix(name, "myapp-linux-extra") {
					delete(f, name)
				}
			}
			return nil, true
		}, "matched 0 assets"},
		{"unsigned molt-swap exe", "b100", func(ir *importRig, f map[string][]byte) ([]byte, bool) {
			f["molt-swap_1.4.0-100_windows-amd64.exe"] = unsignedExe(ir.t)
			return nil, true
		}, "molt-swap_1.4.0-100_windows-amd64.exe: authenticode"},
		{"unsigned exe in windows zip", "b100", func(ir *importRig, f map[string][]byte) ([]byte, bool) {
			f["myapp-windows_1.4.0-100.zip"] = mkZip(ir.t, map[string][]byte{"myapp/myapp.exe": unsignedExe(ir.t)})
			return nil, true
		}, "no signatures"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ir := newImportRig(t)
			files := ir.release(c.tag, nil)
			sums, attest := c.mutate(ir, files)
			ir.publishRelease(c.tag, files, sums, attest)
			if !attest && sums == nil {
				// still attest SHA256SUMS so the failure is the asset's own
				ir.gh.mu.Lock()
				ir.fa.attest(sha(ir.gh.files["/dl/"+c.tag+"/"+sumsName]), sanFor(c.tag), githubOIDCIssuer)
				ir.gh.mu.Unlock()
			}
			rec := ir.run(c.tag)
			if rec.Status != "failed" || !strings.Contains(rec.Error, c.want) {
				t.Fatalf("want failure containing %q, got %s: %s", c.want, rec.Status, rec.Error)
			}
			for _, tg := range targets {
				if rels, _ := ir.im.Store.ListReleases(tg[0]); len(rels) != 0 {
					t.Fatalf("published despite failure: %+v", rels)
				}
			}
		})
	}
}

func TestImportBuildClashFailsLoudly(t *testing.T) {
	ir := newImportRig(t)
	tok := ir.idp.good(t, publisher)
	f := debFields(140)
	f["version"] = "1.4.0"
	if code, body := ir.publish(tok, "myapp", f, []byte("a different deb")); code != 201 {
		t.Fatalf("pre-publish: %d %s", code, body)
	}
	ir.publishRelease("b140", ir.release("b140", nil), nil, true)
	rec := ir.run("b140")
	if rec.Status != "failed" || !strings.Contains(rec.Error, "conflict") {
		t.Fatalf("want conflict, got %+v", rec)
	}
}

func TestImportUnattestedSums(t *testing.T) {
	ir := newImportRig(t)
	files := ir.release("b100", nil)
	for _, b := range files {
		ir.fa.attest(sha(b), sanFor("b100"), githubOIDCIssuer)
	}
	ir.gh.addRelease("b100", files, nil) // SHA256SUMS itself not attested
	if rec := ir.run("b100"); rec.Status != "failed" || !strings.HasPrefix(rec.Error, "SHA256SUMS") {
		t.Fatalf("got %+v", rec)
	}
}

func TestTagsAndSums(t *testing.T) {
	for tag, want := range map[string]string{
		"b140": "140 beta", "b141-stable": "141 stable", "b10": "10 beta", "b11-stable": "11 stable",
		"b141": "", "b140-stable": "", "b0": "", "b01-stable": "", "v140": "", "b140-rc": "", "B140": "", "b": "",
	} {
		n, stable, ok := parseTag(tag)
		got := ""
		if ok {
			got = fmt.Sprintf("%d %s", n, map[bool]string{true: "stable", false: "beta"}[stable])
		}
		if got != want {
			t.Errorf("%s: got %q want %q", tag, got, want)
		}
	}
	s, err := parseSums([]byte(strings.Repeat("a", 64) + "  x.zip\n" + strings.Repeat("B", 64) + " *y.deb\r\n\n"))
	if err != nil || s["x.zip"] != strings.Repeat("a", 64) || s["y.deb"] != strings.Repeat("b", 64) {
		t.Fatalf("sums: %v %v", s, err)
	}
	for _, bad := range []string{"", "zz  x\n", strings.Repeat("a", 64) + "  ../x\n", strings.Repeat("a", 64) + "  x\n" + strings.Repeat("a", 64) + "  x\n"} {
		if _, err := parseSums([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// --- webhook ---

func signBody(b []byte) string {
	m := hmac.New(sha256.New, []byte(testSecret))
	m.Write(b)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

func (ir *importRig) hook(h *Hook, event, delivery, ip string, payload any, sig string) (int, string) {
	b, _ := json.Marshal(payload)
	if sig == "" {
		sig = signBody(b)
	}
	if h.ClientIP == nil {
		h.ClientIP = loopbackProxy
	}
	srv := httptest.NewServer(ir.srv.WriteHandler(h))
	defer srv.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/v1/hooks/github/myapp", strings.NewReader(string(b)))
	req.Header.Set("X-GitHub-Event", event)
	req.Header.Set("X-GitHub-Delivery", delivery)
	req.Header.Set("X-Hub-Signature-256", sig)
	if ip != "" { // as the (loopback) reverse proxy sets it
		req.Header.Set("X-Real-Ip", ip)
	}
	return do(ir.t, req)
}

func published(tag string) map[string]any {
	return map[string]any{"action": "published", "release": map[string]any{"tag_name": tag},
		"repository": map[string]any{"full_name": testRepo}}
}

func TestHook(t *testing.T) {
	ir := newImportRig(t)
	meta := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"hooks": ["192.30.252.0/22", "2a0a:a440::/29"]}`)
	}))
	defer meta.Close()
	ips := &GitHubIPs{URL: meta.URL}
	if err := ips.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := &Hook{Importer: ir.im, IPs: ips, Log: ir.im.Log}
	gh := "192.30.252.10"

	ir.publishRelease("b140", ir.release("b140", nil), nil, true)

	// HMAC first: a bad signature is 401 wherever it comes from.
	if code, _ := ir.hook(h, "release", "d1", "203.0.113.9", published("b140"), "sha256="+strings.Repeat("0", 64)); code != 401 {
		t.Errorf("bad signature, foreign IP: %d", code)
	}
	if code, _ := ir.hook(h, "release", "d1", "203.0.113.9", published("b140"), ""); code != 403 {
		t.Errorf("signed, foreign IP: %d", code)
	}
	if code, _ := ir.hook(h, "release", "d1", gh, published("b140"), "sha256="+strings.Repeat("0", 64)); code != 401 {
		t.Errorf("bad signature: %d", code)
	}
	if code, _ := ir.hook(h, "release", "d1", gh, published("b140"), "garbage"); code != 401 {
		t.Errorf("malformed signature: %d", code)
	}
	if code, _ := ir.hook(h, "ping", "d0", gh, map[string]any{"zen": "hi", "repository": map[string]any{"full_name": testRepo}}, ""); code != 200 {
		t.Errorf("ping: %d", code)
	}
	wrongRepo := published("b140")
	wrongRepo["repository"] = map[string]any{"full_name": "evil/myapp"}
	if code, _ := ir.hook(h, "release", "d9", gh, wrongRepo, ""); code != 400 {
		t.Errorf("wrong repo: %d", code)
	}
	edited := published("b140")
	edited["action"] = "edited"
	if code, body := ir.hook(h, "release", "d2", gh, edited, ""); code != 202 || !strings.Contains(body, "ignored") {
		t.Errorf("edited: %d %s", code, body)
	}
	if code, body := ir.hook(h, "release", "d3", gh, published("v1.0"), ""); code != 202 || !strings.Contains(body, "ignored") {
		t.Errorf("bad tag: %d %s", code, body)
	}

	if code, body := ir.hook(h, "release", "d4", "2a0a:a440::1", published("b140"), ""); code != 202 || !strings.Contains(body, `"running"`) {
		t.Fatalf("published: %d %s", code, body)
	}
	if code, body := ir.hook(h, "release", "d4", gh, published("b140"), ""); code != 200 || !strings.Contains(body, "duplicate") {
		t.Errorf("redelivery: %d %s", code, body)
	}
	ir.im.Wait()
	if b := ir.channel("myapp", "beta", "windows-amd64"); b != 140 {
		t.Fatalf("webhook import did not land: beta=%d", b)
	}

	// Oversized body.
	big := published("b140")
	big["pad"] = strings.Repeat("x", maxHookBody)
	if code, _ := ir.hook(h, "release", "d5", gh, big, ""); code != 413 {
		t.Errorf("oversized: %d", code)
	}

	// /meta never loaded: a signed request is accepted on HMAC alone, and
	// no request ever triggers an outbound fetch.
	fetches := 0
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches++
		http.Error(w, "rate limited", 403)
	}))
	defer dead.Close()
	cold := &GitHubIPs{URL: dead.URL}
	h2 := &Hook{Importer: ir.im, IPs: cold, Log: ir.im.Log}
	if code, _ := ir.hook(h2, "ping", "d6", "203.0.113.9", map[string]any{"repository": map[string]any{"full_name": testRepo}}, ""); code != 200 {
		t.Errorf("cold cache, signed: %d", code)
	}
	if code, _ := ir.hook(h2, "release", "d7", "203.0.113.9", published("b140"), "sha256="+strings.Repeat("0", 64)); code != 401 {
		t.Errorf("cold cache, unsigned: %d", code)
	}
	if fetches != 0 {
		t.Errorf("requests triggered %d /meta fetches", fetches)
	}
	ir.im.Wait()

	// A failed refresh keeps the previous list.
	stale := &GitHubIPs{URL: meta.URL}
	stale.Refresh(context.Background())
	stale.URL = dead.URL
	if err := stale.Refresh(context.Background()); err == nil {
		t.Error("refresh against a 403 succeeded")
	}
	if ok, known := stale.Contains(gh); !ok || !known {
		t.Errorf("stale list dropped: ok=%v known=%v", ok, known)
	}
}

// loopbackProxy trusts the test client as the reverse proxy.
var loopbackProxy = &ClientIPs{Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}}

func TestClientIP(t *testing.T) {
	mk := func(remote string, h map[string][]string) *http.Request {
		r := httptest.NewRequest("POST", "/", nil)
		r.RemoteAddr = remote
		for k, vs := range h {
			for _, v := range vs {
				r.Header.Add(k, v)
			}
		}
		return r
	}
	trusted, err := ParseTrustedProxies("172.30.53.0/24, 10.0.0.9")
	if err != nil {
		t.Fatal(err)
	}
	realIP := &ClientIPs{Trusted: trusted}
	xff := &ClientIPs{Trusted: trusted, Header: "X-Forwarded-For"}
	for name, c := range map[string]struct {
		c    *ClientIPs
		r    *http.Request
		want string
	}{
		"trusted proxy":          {realIP, mk("172.30.53.5:4000", map[string][]string{"X-Real-Ip": {"192.30.252.10"}}), "192.30.252.10"},
		"trusted single address": {realIP, mk("10.0.0.9:4000", map[string][]string{"X-Real-Ip": {"192.30.252.10"}}), "192.30.252.10"},
		"untrusted peer spoofs":  {realIP, mk("10.0.0.7:4000", map[string][]string{"X-Real-Ip": {"192.30.252.10"}}), "10.0.0.7"},
		"other header ignored":   {realIP, mk("172.30.53.5:4000", map[string][]string{"CF-Connecting-IP": {"192.30.252.10"}}), "172.30.53.5"},
		"garbage header":         {realIP, mk("172.30.53.5:4000", map[string][]string{"X-Real-Ip": {"nope"}}), "172.30.53.5"},
		"no config":              {nil, mk("172.30.53.5:4000", map[string][]string{"X-Real-Ip": {"192.30.252.10"}}), "172.30.53.5"},
		"xff last entry":         {xff, mk("172.30.53.5:4000", map[string][]string{"X-Forwarded-For": {"1.2.3.4, 192.30.252.10"}}), "192.30.252.10"},
		"xff last of repeated":   {xff, mk("172.30.53.5:4000", map[string][]string{"X-Forwarded-For": {"1.2.3.4", "192.30.252.11"}}), "192.30.252.11"},
		"ipv6 untrusted peer":    {realIP, mk("[2001:db8::1]:4000", map[string][]string{"X-Real-Ip": {"192.30.252.10"}}), "2001:db8::1"},
	} {
		if got := c.c.Of(c.r); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	if _, err := ParseTrustedProxies("10.0.0.0/33"); err == nil {
		t.Error("bad CIDR accepted")
	}
}

func TestGitHubRedirects(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://release-assets.githubusercontent.com/x": true,
		"https://objects.githubusercontent.com/x":        true,
		"https://tmaproduction.blob.core.windows.net/a":  true,
		"https://github.com/x":                           true,
		"http://objects.githubusercontent.com/x":         false,
		"https://evil.example.com/x":                     false,
		"https://githubusercontent.com.evil.com/x":       false,
	} {
		req := httptest.NewRequest("GET", u, nil)
		if err := GitHubRedirects(req, nil); (err == nil) != ok {
			t.Errorf("%s: err=%v", u, err)
		}
	}
}

func TestAdminImportRoutes(t *testing.T) {
	ir := newImportRig(t)
	ir.publishRelease("b140", ir.release("b140", nil), nil, true)
	post := func(tok, source, body string) (int, string) {
		req, _ := http.NewRequest("POST", ir.admin.URL+"/v1/import/"+source, strings.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		return do(t, req)
	}
	if code, _ := post("", "myapp", `{"tag":"b140"}`); code != 401 {
		t.Errorf("no token: %d", code)
	}
	if code, _ := post(ir.idp.good(t, other), "myapp", `{"tag":"b140"}`); code != 403 {
		t.Errorf("other publisher: %d", code)
	}
	// Allowed on myapp but not myapp-extra, which the source also publishes.
	acl, _ := ParseACL("myapp="+other, "")
	saved := ir.srv.ACL
	ir.srv.ACL = acl
	if code, body := post(ir.idp.good(t, other), "myapp", `{"tag":"b140"}`); code != 403 || !strings.Contains(body, "myapp-extra") {
		t.Errorf("partial ACL: %d %s", code, body)
	}
	ir.srv.ACL = saved
	tok := ir.idp.good(t, publisher)
	if code, _ := post(tok, "myapp", `{"tag":"b141"}`); code != 400 {
		t.Errorf("bad tag: %d", code)
	}
	if code, body := post(tok, "myapp", `{"tag":"b140"}`); code != 202 {
		t.Fatalf("import: %d %s", code, body)
	}
	ir.im.Wait()
	resp, err := http.Get(ir.admin.URL + "/v1/imports/myapp")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var recs []ImportRecord
	json.NewDecoder(resp.Body).Decode(&recs)
	if len(recs) != 1 || recs[0].Status != "ok" || !strings.HasPrefix(recs[0].Trigger, "admin:") {
		t.Fatalf("records: %+v", recs)
	}
	if resp, _ := http.Get(ir.admin.URL + "/v1/imports/nope"); resp.StatusCode != 404 {
		t.Errorf("unknown source: %d", resp.StatusCode)
	}
	// The hook path is not on the admin or public listener.
	if resp, _ := http.Post(ir.pub.URL+"/v1/hooks/github/myapp", "application/json", strings.NewReader("{}")); resp.StatusCode != 405 && resp.StatusCode != 404 {
		t.Errorf("hook on public listener: %d", resp.StatusCode)
	}
}

func TestImportConfigValidation(t *testing.T) {
	env := func(string) string { return testSecret }
	write := func(s string) string {
		p := filepath.Join(t.TempDir(), "c.json")
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	good := fmt.Sprintf(testConfig, strings.Repeat("ab", 32))
	if _, err := LoadImportConfig(write(good), env); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadImportConfig(write(good), func(string) string { return "short" }); err == nil {
		t.Error("short secret accepted")
	}
	// No secret: loads, webhook off for the source (503), admin import unaffected.
	cfg, err := LoadImportConfig(write(good), func(string) string { return "" })
	if err != nil || cfg.Sources["myapp"].HookEnabled() {
		t.Fatalf("no secret: %v", err)
	}
	ir := newImportRig(t)
	ir.im.Config = cfg
	if code, _ := ir.hook(&Hook{Importer: ir.im, Log: ir.im.Log}, "ping", "p", "", map[string]any{}, ""); code != 503 {
		t.Errorf("hook without secret: %d", code)
	}
	for name, bad := range map[string]string{
		"unknown field": strings.Replace(good, `"repo"`, `"rpeo": "x", "repo"`, 1),
		"no {N}":        strings.Replace(good, `myapp_{ver}-{N}_amd64.deb`, `myapp_{ver}_amd64.deb`, 1),
		"bad kind":      strings.Replace(good, `"kind": "deb"`, `"kind": "msi"`, 1),
		"dup target":    strings.Replace(good, `"package": "myapp-extra"`, `"package": "myapp"`, 1),
		"no pin":        strings.Replace(good, strings.Repeat("ab", 32), "", 1),
		"bad workflow":  strings.Replace(good, `.github/workflows/release.yml`, `release.yml`, 1),
	} {
		if _, err := LoadImportConfig(write(bad), env); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestImportStableBindsToBetaCommit(t *testing.T) {
	ir := newImportRig(t)
	// No beta import yet: refused.
	ir.publishRelease("b141-stable", ir.release("b141-stable", nil), nil, true)
	if rec := ir.run("b141-stable"); rec.Status != "failed" || !strings.Contains(rec.Error, "needs a successful import of beta b140") {
		t.Fatalf("stable without beta: %+v", rec)
	}
	ir.publishRelease("b140", ir.release("b140", nil), nil, true)
	if rec := ir.run("b140"); rec.Status != "ok" || rec.Commit != commitA {
		t.Fatalf("beta: %+v", rec)
	}
	// Different commit: refused, nothing published or moved.
	ir.ca.set("b151-stable", commitB)
	ir.publishRelease("b150", ir.release("b150", nil), nil, true)
	ir.run("b150")
	ir.publishRelease("b151-stable", ir.release("b151-stable", nil), nil, true)
	if rec := ir.run("b151-stable"); rec.Status != "failed" || !strings.Contains(rec.Error, "but beta b150 was commit") {
		t.Fatalf("commit mismatch: %+v", rec)
	}
	if s := ir.channel("myapp", "stable", "linux-amd64"); s != 0 {
		t.Fatalf("stable moved to %d", s)
	}
	// Same commit: ok.
	if rec := ir.run("b141-stable"); rec.Status != "ok" {
		t.Fatalf("stable, same commit: %+v", rec)
	}
	// An asset attested from another commit than SHA256SUMS: refused.
	ir.publishRelease("b160", ir.release("b160", nil), nil, true)
	inner := ir.ca
	ir.im.Attest = attesterFunc(func(ctx context.Context, repo, sha, san string) (string, error) {
		c, err := inner.Verify(ctx, repo, sha, san)
		if err == nil && sha != ir.sumsSHA("b160") {
			c = commitB
		}
		return c, err
	})
	if rec := ir.run("b160"); rec.Status != "failed" || !strings.Contains(rec.Error, "attested commit") {
		t.Fatalf("mixed commits: %+v", rec)
	}
}

type attesterFunc func(ctx context.Context, repo, sha, san string) (string, error)

func (f attesterFunc) Verify(ctx context.Context, repo, sha, san string) (string, error) {
	return f(ctx, repo, sha, san)
}

func (ir *importRig) sumsSHA(tag string) string {
	ir.gh.mu.Lock()
	defer ir.gh.mu.Unlock()
	return sha(ir.gh.files["/dl/"+tag+"/"+sumsName])
}

func TestImportConflictPublishesNothing(t *testing.T) {
	ir := newImportRig(t)
	tok := ir.idp.good(t, publisher)
	// The deb (second rule) clashes; the windows zip (first rule) must not
	// be published or even stored.
	f := debFields(140)
	f["version"] = "1.4.0"
	if code, body := ir.publish(tok, "myapp", f, []byte("a different deb")); code != 201 {
		t.Fatalf("pre-publish: %d %s", code, body)
	}
	files := ir.release("b140", nil)
	ir.publishRelease("b140", files, nil, true)
	rec := ir.run("b140")
	if rec.Status != "failed" || !strings.Contains(rec.Error, "conflict") {
		t.Fatalf("want conflict, got %+v", rec)
	}
	if _, err := ir.im.Store.GetRelease("myapp", "windows-amd64", 140); err == nil {
		t.Error("windows release written despite the conflict")
	}
	for name, b := range files {
		if _, err := os.Stat(ir.im.Store.BlobPath(sha(b))); err == nil {
			t.Errorf("blob of %s stored despite the conflict", name)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(ir.im.Store.dir, "tmp", "*")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
}

func TestImportDraftRejected(t *testing.T) {
	ir := newImportRig(t)
	ir.publishRelease("b140", ir.release("b140", nil), nil, true)
	ir.gh.mu.Lock()
	ir.gh.releases["b140"].Draft = true
	ir.gh.mu.Unlock()
	if rec := ir.run("b140"); rec.Status != "failed" || !strings.Contains(rec.Error, "draft") {
		t.Fatalf("draft: %+v", rec)
	}
}

// Many imports of different tags at once: every channel ends at the highest
// build, whatever the interleaving.
func TestChannelAdvanceIsAtomic(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for b := int64(1); b <= 40; b++ {
		if _, err := store.PutReleases([]Release{{Package: "p", Platform: "linux-amd64", Build: b, SHA256: fmt.Sprint(b)}}); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for b := int64(1); b <= 40; b++ {
		wg.Add(1)
		go func(b int64) {
			defer wg.Done()
			if _, _, err := store.AdvanceChannel("p", "beta", "linux-amd64", ChannelEntry{Build: b}); err != nil {
				t.Error(err)
			}
		}(41 - b)
	}
	wg.Wait()
	ch, _ := store.GetChannel("p", "beta", "linux-amd64")
	if ch.Current.Build != 40 {
		t.Fatalf("channel ended at %d", ch.Current.Build)
	}
	for i := 1; i < len(ch.History); i++ {
		if ch.History[i].Build <= ch.History[i-1].Build {
			t.Fatalf("history went backwards: %+v", ch.History)
		}
	}
	// Carried minSupportedBuild.
	store.SetChannel("p", "stable", "linux-amd64", ChannelEntry{Build: 10, MinSupportedBuild: 7})
	store.AdvanceChannel("p", "stable", "linux-amd64", ChannelEntry{Build: 20})
	if ch, _ := store.GetChannel("p", "stable", "linux-amd64"); ch.Current.MinSupportedBuild != 7 {
		t.Fatalf("minSupportedBuild not carried: %+v", ch.Current)
	}
}

func TestReconcile(t *testing.T) {
	ir := newImportRig(t)
	ctx := context.Background()
	// Two releases whose webhooks never arrived; the stable one only
	// imports if its beta goes first.
	ir.publishRelease("b141-stable", ir.release("b141-stable", nil), nil, true)
	ir.publishRelease("b140", ir.release("b140", nil), nil, true)
	// One that will fail (unattested), one non-scheme tag, one draft.
	ir.gh.addRelease("b150", ir.release("b150", nil), nil)
	ir.gh.addRelease("v9.9", nil, nil)
	ir.publishRelease("b160", ir.release("b160", nil), nil, true)
	ir.gh.mu.Lock()
	ir.gh.releases["b160"].Draft = true
	ir.gh.mu.Unlock()

	started, err := ir.im.Reconcile(ctx, "myapp", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(started) != "[b140 b141-stable b150]" {
		t.Fatalf("started %v", started)
	}
	if s, b := ir.channel("myapp", "stable", "linux-amd64"), ir.channel("myapp", "beta", "linux-amd64"); s != 141 || b != 141 {
		t.Fatalf("stable=%d beta=%d", s, b)
	}
	rec, _ := ir.im.Store.getImport("myapp", "b150")
	if rec.Status != "failed" || rec.Trigger != "reconcile" {
		t.Fatalf("b150: %+v", rec)
	}
	// Second sweep: ok tags skipped, the recent failure not retried yet.
	if started, _ := ir.im.Reconcile(ctx, "myapp", 24*time.Hour); len(started) != 0 {
		t.Fatalf("second sweep started %v", started)
	}
	// Once retryAfter has passed (and the release is fixed), it is retried.
	ir.gh.mu.Lock()
	for _, a := range ir.gh.releases["b150"].Assets {
		ir.fa.attest(sha(ir.gh.files["/dl/b150/"+a.Name]), sanFor("b150"), githubOIDCIssuer)
	}
	ir.gh.mu.Unlock()
	ir.ca.set("b150", commitA)
	if started, _ := ir.im.Reconcile(ctx, "myapp", 0); fmt.Sprint(started) != "[b150]" {
		t.Fatalf("retry started %v", started)
	}
	if rec, _ := ir.im.Store.getImport("myapp", "b150"); rec.Status != "ok" {
		t.Fatalf("b150 after retry: %+v", rec)
	}
}
