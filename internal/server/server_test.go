package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/martinsaul/molt/client"
)

const (
	publisher = "5b1f6e2a-3c4d-4e5f-8a9b-0c1d2e3f4a5b"
	other     = "00000000-0000-0000-0000-000000000bad"
)

// fakeIdP issues RS256 tokens and serves their JWKS.
type fakeIdP struct {
	key *rsa.PrivateKey
	srv *httptest.Server
}

func newFakeIdP(t *testing.T) *fakeIdP {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &fakeIdP{key: k}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "idp-1",
			"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
		}}})
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *fakeIdP) token(t *testing.T, alg string, claims map[string]any) string {
	seg := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	signing := seg(map[string]string{"alg": alg, "kid": "idp-1", "typ": "JWT"}) + "." + seg(claims)
	if alg == "none" {
		return signing + "."
	}
	d := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (m *fakeIdP) good(t *testing.T, sub string) string {
	return m.token(t, "RS256", map[string]any{
		"iss": "test-idp", "sub": sub, "name": "Test Publisher", "aud": []string{"molt"},
		"exp": time.Now().Add(time.Hour).Unix(),
	})
}

type rig struct {
	t       *testing.T
	idp     *fakeIdP
	pub     *httptest.Server
	admin   *httptest.Server
	signKey ed25519.PrivateKey
	srv     *Server
}

func newRig(t *testing.T) *rig {
	t.Helper()
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	idp := newFakeIdP(t)
	acl, _ := ParseACL("myapp="+publisher, "")
	r := &rig{t: t, idp: idp, signKey: sk}
	r.srv = &Server{
		Store: store, Auth: &JWTVerifier{JWKSURL: idp.srv.URL, Issuer: "test-idp", Audience: "molt"},
		ACL: acl, MaxUpload: 1 << 20, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	r.pub = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { r.srv.Public().ServeHTTP(w, q) }))
	r.admin = httptest.NewServer(r.srv.Admin())
	r.srv.Signer = NewSigner([]ed25519.PrivateKey{sk}, r.pub.URL)
	t.Cleanup(r.pub.Close)
	t.Cleanup(r.admin.Close)
	return r
}

func (r *rig) publish(token, pkg string, fields map[string]string, file []byte) (int, string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("file", fields["fname"])
	fw.Write(file)
	mw.Close()
	req, _ := http.NewRequest("POST", r.admin.URL+"/v1/releases/"+pkg, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return do(r.t, req)
}

func (r *rig) setChannel(token, path, body string) (int, string) {
	req, _ := http.NewRequest("PUT", r.admin.URL+"/v1/channels/"+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	return do(r.t, req)
}

func do(t *testing.T, req *http.Request) (int, string) {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func debFields(build int) map[string]string {
	return map[string]string{
		"platform": "linux-amd64", "version": "0.1.0", "build": fmt.Sprint(build),
		"kind": "deb", "notes": "first", "fname": fmt.Sprintf("myapp_0.1.0-%d_amd64.deb", build),
	}
}

func (r *rig) client(build int64) *client.Client {
	return &client.Client{
		BaseURL: r.pub.URL, Package: "myapp", Channel: "stable", Platform: "linux-amd64",
		Version: "0.1.0", Build: build, Keys: []ed25519.PublicKey{r.signKey.Public().(ed25519.PublicKey)},
	}
}

func TestPublishPromoteCheckDownload(t *testing.T) {
	r := newRig(t)
	tok := r.idp.good(t, publisher)
	payload := []byte("pretend this is a .deb")

	if code, body := r.publish(tok, "myapp", debFields(17), payload); code != 201 {
		t.Fatalf("publish: %d %s", code, body)
	}
	// Idempotent re-publish of identical bytes; conflict for different bytes.
	if code, _ := r.publish(tok, "myapp", debFields(17), payload); code != 200 {
		t.Fatalf("republish identical: %d", code)
	}
	if code, _ := r.publish(tok, "myapp", debFields(17), []byte("other")); code != 409 {
		t.Fatalf("republish different: %d", code)
	}

	// Not on a channel yet: no manifest, and the build is not publicly visible.
	if _, err := r.client(10).Check(context.Background()); !errors.Is(err, client.ErrNoRelease) {
		t.Fatalf("pre-promote check: %v", err)
	}
	if _, err := r.client(10).Release(context.Background(), 17); !errors.Is(err, client.ErrNoRelease) {
		t.Fatalf("pre-promote release: %v", err)
	}

	if code, body := r.setChannel(tok, "myapp/stable/linux-amd64", `{"build":17,"minSupportedBuild":12}`); code != 200 {
		t.Fatalf("set channel: %d %s", code, body)
	}

	c := r.client(10)
	u, err := c.Check(context.Background())
	if err != nil || u == nil {
		t.Fatalf("check: %v %v", u, err)
	}
	if u.Build != 17 || !u.Mandatory || u.Notes != "first" || u.Kind != "deb" {
		t.Fatalf("update: %+v", u)
	}
	path, err := c.Download(context.Background(), u.Payload, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, payload) || filepath.Base(path) != "myapp_0.1.0-17_amd64.deb" {
		t.Fatalf("downloaded %s: %q", path, got)
	}

	// Up to date, and never downgrade.
	for _, b := range []int64{17, 30} {
		if u, err := r.client(b).Check(context.Background()); u != nil || err != nil {
			t.Fatalf("build %d: %v %v", b, u, err)
		}
	}
	// Optional update is not mandatory.
	if u, _ := r.client(12).Check(context.Background()); u == nil || u.Mandatory {
		t.Fatalf("build 12: %+v", u)
	}
	// Build-pinned manifest is visible once promoted.
	if p, err := r.client(10).Release(context.Background(), 17); err != nil || p.Channel != "" || p.Build != 17 {
		t.Fatalf("release: %+v %v", p, err)
	}
	// Stable install link.
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).
		Get(r.pub.URL + "/v1/latest/myapp/stable/linux-amd64")
	if err != nil || resp.StatusCode != 302 || !strings.Contains(resp.Header.Get("Location"), u.SHA256) {
		t.Fatalf("latest: %v %v", resp, err)
	}
}

func TestPublicListenerHasNoWriteAPI(t *testing.T) {
	r := newRig(t)
	req, _ := http.NewRequest("POST", r.pub.URL+"/v1/releases/myapp", strings.NewReader("x"))
	req.Header.Set("Authorization", "Bearer "+r.idp.good(t, publisher))
	if code, _ := do(t, req); code != 404 && code != 405 {
		t.Fatalf("public POST: %d", code)
	}
	req, _ = http.NewRequest("PUT", r.pub.URL+"/v1/channels/myapp/stable/linux-amd64", strings.NewReader("{}"))
	if code, _ := do(t, req); code != 404 && code != 405 {
		t.Fatalf("public PUT: %d", code)
	}
}

func TestAuthRejections(t *testing.T) {
	r := newRig(t)
	exp := time.Now().Add(time.Hour).Unix()
	cases := map[string]struct {
		tok  string
		want int
	}{
		"none":      {"", 401},
		"alg none":  {r.idp.token(t, "none", map[string]any{"iss": "test-idp", "sub": publisher, "aud": "molt", "exp": exp}), 401},
		"wrong aud": {r.idp.token(t, "RS256", map[string]any{"iss": "test-idp", "sub": publisher, "aud": "other-service", "exp": exp}), 401},
		"wrong iss": {r.idp.token(t, "RS256", map[string]any{"iss": "evil", "sub": publisher, "aud": "molt", "exp": exp}), 401},
		"expired":   {r.idp.token(t, "RS256", map[string]any{"iss": "test-idp", "sub": publisher, "aud": "molt", "exp": time.Now().Add(-time.Minute).Unix()}), 401},
		"no exp":    {r.idp.token(t, "RS256", map[string]any{"iss": "test-idp", "sub": publisher, "aud": "molt"}), 401},
		"not acl":   {r.idp.good(t, other), 403},
		"tampered":  {strings.Replace(r.idp.good(t, publisher), ".", ".x", 1), 401},
	}
	for name, c := range cases {
		if code, body := r.publish(c.tok, "myapp", debFields(1), []byte("x")); code != c.want {
			t.Errorf("%s: got %d want %d (%s)", name, code, c.want, body)
		}
	}
	// Allowed on myapp, not on another package.
	if code, _ := r.publish(r.idp.good(t, publisher), "otherapp", debFields(1), []byte("x")); code != 403 {
		t.Errorf("cross-package: %d", code)
	}
}

func TestValidation(t *testing.T) {
	r := newRig(t)
	tok := r.idp.good(t, publisher)
	bad := []func(map[string]string){
		func(f map[string]string) { f["platform"] = "Linux_AMD64" },
		func(f map[string]string) { f["build"] = "0" },
		func(f map[string]string) { f["build"] = "abc" },
		func(f map[string]string) { f["kind"] = "msi" },
		func(f map[string]string) { f["version"] = "../x" },
		func(f map[string]string) { f["fname"] = "../../etc/passwd" },
		func(f map[string]string) { f["sha256"] = strings.Repeat("0", 64) },
	}
	for i, mut := range bad {
		f := debFields(5)
		mut(f)
		if code, body := r.publish(tok, "myapp", f, []byte("x")); code != 400 {
			// "../../etc/passwd" is reduced to its base name "passwd", which is valid.
			if f["fname"] == "../../etc/passwd" && code == 201 && strings.Contains(body, `"filename": "passwd"`) {
				continue
			}
			t.Errorf("case %d: got %d (%s)", i, code, body)
		}
	}
	if code, _ := r.setChannel(tok, "myapp/stable/linux-amd64", `{"build":99}`); code != 404 {
		t.Errorf("channel to unpublished build: %d", code)
	}
	r.publish(tok, "myapp", debFields(6), []byte("y"))
	if code, _ := r.setChannel(tok, "myapp/stable/linux-amd64", `{"build":6,"minSupportedBuild":7}`); code != 400 {
		t.Errorf("minSupported > build: %d", code)
	}
}

func TestClientRejectsTamperingAndMixups(t *testing.T) {
	r := newRig(t)
	tok := r.idp.good(t, publisher)
	r.publish(tok, "myapp", debFields(17), []byte("deb"))
	r.setChannel(tok, "myapp/stable/linux-amd64", `{"build":17}`)

	// Untrusted key.
	c := r.client(1)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	c.Keys = []ed25519.PublicKey{other}
	if _, err := c.Check(context.Background()); !errors.Is(err, client.ErrBadSignature) {
		t.Fatalf("untrusted key: %v", err)
	}
	// Rollover: an extra unknown key alongside the real one still verifies.
	c.Keys = append(c.Keys, r.signKey.Public().(ed25519.PublicKey))
	if u, err := c.Check(context.Background()); err != nil || u == nil {
		t.Fatalf("rollover keys: %v", err)
	}
	// Mix-and-match: a validly signed manifest for another platform.
	c = r.client(1)
	c.Platform = "windows-amd64"
	c.BaseURL = "http://unused"
	c.HTTP = &http.Client{Transport: rewrite(r.pub.URL + "/v1/manifest/myapp/stable/linux-amd64")}
	if _, err := c.Check(context.Background()); !errors.Is(err, client.ErrBadSignature) {
		t.Fatalf("mix-and-match: %v", err)
	}
	// Expired manifest is "could not check", not tampering.
	c = r.client(1)
	c.Now = func() time.Time { return time.Now().Add(8 * 24 * time.Hour) }
	if _, err := c.Check(context.Background()); !errors.Is(err, client.ErrCouldNotCheck) {
		t.Fatalf("expired: %v", err)
	}
	// Unreachable server is "could not check".
	c = r.client(1)
	c.BaseURL = "http://127.0.0.1:1"
	if _, err := c.Check(context.Background()); !errors.Is(err, client.ErrCouldNotCheck) {
		t.Fatalf("unreachable: %v", err)
	}
	// Corrupted blob fails verification and leaves nothing behind.
	u, _ := r.client(1).Check(context.Background())
	sum := sha256.Sum256([]byte("deb"))
	if u.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("sha mismatch in manifest")
	}
	os.Chmod(r.srv.Store.BlobPath(u.SHA256), 0o640)
	os.WriteFile(r.srv.Store.BlobPath(u.SHA256), []byte("DEB"), 0o640)
	dir := t.TempDir()
	if _, err := r.client(1).Download(context.Background(), u.Payload, dir); !errors.Is(err, client.ErrBadPayload) {
		t.Fatalf("corrupt blob: %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("leftovers: %v", ents)
	}
}

// rewrite sends every request to a fixed URL (simulates a hostile mirror
// replaying another platform's manifest).
type rewrite string

func (u rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	r2, _ := http.NewRequestWithContext(req.Context(), req.Method, string(u), nil)
	return http.DefaultTransport.RoundTrip(r2)
}
