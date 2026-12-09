package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/martinsaul/molt/client"
)

// fakeSystem records what the Windows integration would have done.
type fakeSystem struct {
	lad, self                        string
	messages, ran                    []string
	shortcuts, entry, removed, swept bool
	desktop                          bool
	entryBuild                       int64
}

func (f *fakeSystem) localAppData() (string, error) { return f.lad, nil }
func (f *fakeSystem) selfPath() (string, error)     { return f.self, nil }
func (f *fakeSystem) message(_, text string, _ bool) {
	f.messages = append(f.messages, text)
}
func (f *fakeSystem) createShortcuts(_ settings, _ layout, desktop bool) ([]string, error) {
	f.shortcuts, f.desktop = true, desktop
	return []string{"My App.lnk"}, nil
}
func (f *fakeSystem) removeShortcuts(settings) error { f.shortcuts = false; return nil }
func (f *fakeSystem) writeUninstallEntry(_ settings, _ layout, build int64, _ string) error {
	f.entry, f.entryBuild = true, build
	return nil
}
func (f *fakeSystem) removeUninstallEntry(settings) error { f.entry = false; return nil }
func (f *fakeSystem) run(_, exe string, args []string, _ time.Duration) error {
	f.ran = append(f.ran, filepath.Base(exe)+" "+strings.Join(args, " "))
	return nil
}
func (f *fakeSystem) deleteAfterExit(paths ...string) error {
	f.swept = true
	for _, p := range paths {
		os.RemoveAll(p)
	}
	return nil
}

// molt is a minimal Molt server publishing one zip release per channel.
func molt(t *testing.T, priv ed25519.PrivateKey, build int64, files map[string]string) *httptest.Server {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		h := &zip.FileHeader{Name: "app/" + name, Method: zip.Deflate}
		h.SetMode(0o755)
		w, _ := zw.CreateHeader(h)
		w.Write([]byte(body))
	}
	zw.Close()
	blob := buf.Bytes()
	sum := sha256.Sum256(blob)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/manifest/myapp/beta/"+platform:
			now := time.Now().UTC()
			p := client.Payload{Schema: client.SchemaVersion, Package: "myapp", Channel: "beta", Platform: platform,
				Version: "1.0.0", Build: build, Kind: "zip", Filename: "myapp.zip",
				SHA256: hex.EncodeToString(sum[:]), Size: int64(len(blob)), URL: srv.URL + "/blob",
				ReleasedAt: now, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
			raw, _ := json.Marshal(p)
			json.NewEncoder(w).Encode(client.Sign(raw, priv))
		case r.URL.Path == "/blob":
			http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(blob))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func configure(t *testing.T, url string, pub ed25519.PublicKey) {
	t.Helper()
	saved := []string{appID, displayName, publisher, channel, baseURL, trustedKeys, exe, hookExe, postInstall, preUninstall}
	t.Cleanup(func() {
		appID, displayName, publisher, channel, baseURL, trustedKeys, exe, hookExe, postInstall, preUninstall =
			saved[0], saved[1], saved[2], saved[3], saved[4], saved[5], saved[6], saved[7], saved[8], saved[9]
	})
	appID, displayName, publisher, channel = "myapp", "My App", "Example", "stable"
	baseURL, trustedKeys = url+"/", base64.StdEncoding.EncodeToString(pub)
	exe, hookExe, postInstall, preUninstall = "launcher.sh", "bin/app.sh", "-register", "-unregister"
}

func TestInstallUpgradeAndUninstall(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses unix shell scripts as the app")
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	healthy := "#!/bin/sh\n[ -n \"$MOLT_HEALTH_FILE\" ] && echo ok > \"$MOLT_HEALTH_FILE\"\nsleep 1\n"
	srv := molt(t, priv, 7, map[string]string{"launcher.sh": healthy, "bin/app.sh": "#!/bin/sh\n", "v.txt": "7"})
	configure(t, srv.URL, pub)

	lad := t.TempDir()
	self := filepath.Join(t.TempDir(), "setup.exe")
	os.WriteFile(self, []byte("setup binary"), 0o755)
	sys := &fakeSystem{lad: lad, self: self}
	root := filepath.Join(lad, "Programs", "My App")

	// Silent install from the beta channel: files in place, no launch.
	if code := realMain([]string{"/S", "/channel", "beta"}, sys); code != 0 {
		t.Fatalf("install exit %d, messages %q", code, sys.messages)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "v.txt")); string(b) != "7" {
		t.Fatalf("v.txt = %q (top-level zip dir not stripped?)", b)
	}
	if !sys.shortcuts || !sys.desktop || !sys.entry || sys.entryBuild != 7 {
		t.Errorf("integration not done: %+v", sys)
	}
	if len(sys.ran) != 1 || sys.ran[0] != "app.sh -register" {
		t.Errorf("post-install ran %q", sys.ran)
	}
	l := newLayout(lad, settings{appID: "myapp", name: "My App"})
	if b, _ := os.ReadFile(l.uninstall); string(b) != "setup binary" {
		t.Errorf("uninstaller copy = %q", b)
	}
	if len(sys.messages) != 0 {
		t.Errorf("silent install showed %q", sys.messages)
	}

	// Interactive re-run (repair): stale files go, app is launched and healthy.
	os.WriteFile(filepath.Join(root, "stale.txt"), []byte("x"), 0o644)
	if code := realMain([]string{"-channel", "beta"}, sys); code != 0 {
		t.Fatalf("repair exit %d, messages %q", code, sys.messages)
	}
	if _, err := os.Stat(filepath.Join(root, "stale.txt")); err == nil {
		t.Error("repair kept a file that is not in the release")
	}

	// Silent uninstall.
	if code := realMain([]string{"/uninstall", "/S"}, sys); code != 0 {
		t.Fatalf("uninstall exit %d, messages %q", code, sys.messages)
	}
	if _, err := os.Stat(root); err == nil {
		t.Error("install dir still exists")
	}
	if sys.shortcuts || sys.entry || !sys.swept {
		t.Errorf("uninstall left integration behind: %+v", sys)
	}
	if last := sys.ran[len(sys.ran)-1]; last != "app.sh -unregister" {
		t.Errorf("pre-uninstall ran %q", last)
	}
}

func TestInstallRejectsUntrustedManifest(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	otherPub, _, _ := ed25519.GenerateKey(nil)
	srv := molt(t, priv, 3, map[string]string{"launcher.sh": "x", "bin/app.sh": "x"})
	configure(t, srv.URL, otherPub)
	lad := t.TempDir()
	sys := &fakeSystem{lad: lad, self: os.Args[0]}
	if code := realMain([]string{"/channel", "beta"}, sys); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if len(sys.messages) != 1 || !strings.Contains(sys.messages[0], "could not be installed") {
		t.Errorf("messages %q", sys.messages)
	}
	if _, err := os.Stat(filepath.Join(lad, "Programs", "My App")); err == nil {
		t.Error("installed despite a bad signature")
	}
}

func TestParseArgs(t *testing.T) {
	o, err := parseArgs([]string{"/s", "--Channel", "beta"})
	if err != nil || !o.silent || o.channel != "beta" || !o.desktop || o.uninstall {
		t.Errorf("parsed %+v, %v (desktop shortcut should default on)", o, err)
	}
	if o, err := parseArgs([]string{"/S", "/NoDesktop"}); err != nil || o.desktop {
		t.Errorf("/nodesktop: parsed %+v, %v", o, err)
	}
	if _, err := parseArgs([]string{"/channel"}); err == nil {
		t.Error("accepted /channel without a name")
	}
	if _, err := parseArgs([]string{"/bogus"}); err == nil {
		t.Error("accepted an unknown option")
	}
}

func TestSettingsRejectEscapingPaths(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	configure(t, "https://updates.example.com", pub)
	hookExe = "../evil.exe"
	if _, err := loadSettings(); err == nil {
		t.Error("accepted a hook exe outside the install dir")
	}
}

func TestFirstInstallUnconfirmedStillIntegrates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses unix shell scripts as the app")
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	// The launched app exits 0 without reporting healthy (e.g. it handed over
	// to an instance that was already running).
	srv := molt(t, priv, 5, map[string]string{"launcher.sh": "#!/bin/sh\nexit 0\n", "bin/app.sh": "#!/bin/sh\n"})
	configure(t, srv.URL, pub)
	lad := t.TempDir()
	self := filepath.Join(t.TempDir(), "setup.exe")
	os.WriteFile(self, []byte("setup binary"), 0o755)
	sys := &fakeSystem{lad: lad, self: self}

	if code := realMain([]string{"/channel", "beta"}, sys); code != 0 {
		t.Fatalf("exit %d, messages %q", code, sys.messages)
	}
	if !sys.shortcuts || !sys.entry {
		t.Errorf("shortcuts/entry missing after an unconfirmed first install: %+v", sys)
	}
	if len(sys.messages) != 1 || !strings.Contains(sys.messages[0], "is installed, but") ||
		!strings.Contains(sys.messages[0], "did not confirm that it started") {
		t.Errorf("messages %q", sys.messages)
	}
	if _, err := os.Stat(filepath.Join(lad, "Programs", "My App", "launcher.sh")); err != nil {
		t.Errorf("files not kept: %v", err)
	}
}
