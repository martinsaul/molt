//go:build !windows

package swap

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func init() {
	retryTimeout = time.Second
	killGrace = 2 * time.Second
	healthPoll = 20 * time.Millisecond
}

// testLogger logs to a file that is dumped if the test fails.
func testLogger(t *testing.T) *log.Logger {
	p := filepath.Join(t.TempDir(), "swap.log")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.Close()
		if t.Failed() {
			b, _ := os.ReadFile(p)
			t.Logf("molt-swap log:\n%s", b)
		}
	})
	return log.New(f, "", log.Lmicroseconds)
}

// appScript writes an executable shell script that runs the test binary as
// the helper app in the given mode.
func appScript(t *testing.T, mode, label string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("#!/bin/sh\nMOLT_SWAP_TEST_APP=%s MOLT_SWAP_TEST_LABEL=%s exec '%s' \"$@\"\n", mode, label, self)
}

// startPrevious starts a stand-in for the running app that exits shortly,
// and reaps it so its pid does not linger as a zombie.
func startPrevious(t *testing.T, mode string) int {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), "MOLT_SWAP_TEST_APP="+mode)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go cmd.Wait()
	return cmd.Process.Pid
}

// waitMarker polls the marker file until it contains want.
func waitMarker(t *testing.T, path, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		b, _ := os.ReadFile(path)
		if strings.Contains(string(b), want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("marker %s = %q, want it to contain %q", path, b, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type zipFixture struct {
	root, payload, marker string
	cfg                   config
}

// newZipFixture installs an "old" app in root and builds a payload whose app
// behaves per newMode. The payload uses a single top-level dir (stripped).
func newZipFixture(t *testing.T, newMode string) zipFixture {
	tmp := t.TempDir()
	root := filepath.Join(tmp, "inst", "App")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, "app.sh"), []byte(appScript(t, "exit", "old")), 0o755)
	os.WriteFile(filepath.Join(root, "version.txt"), []byte("v1"), 0o644)
	os.WriteFile(filepath.Join(root, "only-in-v1.txt"), []byte("x"), 0o644)

	payload := filepath.Join(tmp, "app-2.zip")
	writeZip(t, payload,
		zfile{name: "App-2/"},
		zfile{name: "App-2/app.sh", mode: 0o755, body: appScript(t, newMode, "new")},
		zfile{name: "App-2/version.txt", body: "v2"},
	)
	marker := filepath.Join(tmp, "marker")
	return zipFixture{root: root, payload: payload, marker: marker, cfg: config{
		pid: startPrevious(t, "exit"), kind: "zip", payload: payload, exe: "app.sh",
		fromBuild: 1, toBuild: 2, installDir: root,
		healthTimeout: 3 * time.Second, waitTimeout: 5 * time.Second,
		args: []string{marker},
	}}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestZipHealthy(t *testing.T) {
	fx := newZipFixture(t, "healthy")
	res := newSwapper(fx.cfg, testLogger(t)).run()
	if res.Outcome != outcomeUpdated || res.FromBuild != 1 || res.ToBuild != 2 {
		t.Fatalf("result %+v", res)
	}
	if got := readFile(t, filepath.Join(fx.root, "version.txt")); got != "v2" {
		t.Errorf("version.txt = %q", got)
	}
	if exists(filepath.Join(fx.root, "only-in-v1.txt")) {
		t.Errorf("old file survived the swap")
	}
	for _, d := range []string{".old", ".new", ".bad"} {
		if exists(fx.root + d) {
			t.Errorf("%s left behind", d)
		}
	}
	waitMarker(t, fx.marker, "new updated")
}

func TestZipNewVersionCrashes(t *testing.T) {
	fx := newZipFixture(t, "crash")
	res := newSwapper(fx.cfg, testLogger(t)).run()
	if res.Outcome != outcomeRolledBack || !strings.Contains(res.Reason, "exited before reporting") {
		t.Fatalf("result %+v", res)
	}
	assertRolledBack(t, fx)
}

func TestZipNewVersionHangs(t *testing.T) {
	fx := newZipFixture(t, "hang")
	fx.cfg.healthTimeout = 300 * time.Millisecond
	start := time.Now()
	res := newSwapper(fx.cfg, testLogger(t)).run()
	if res.Outcome != outcomeRolledBack || !strings.Contains(res.Reason, "did not report healthy") {
		t.Fatalf("result %+v", res)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
	assertRolledBack(t, fx)
}

func assertRolledBack(t *testing.T, fx zipFixture) {
	t.Helper()
	if got := readFile(t, filepath.Join(fx.root, "version.txt")); got != "v1" {
		t.Errorf("version.txt = %q after rollback", got)
	}
	if !exists(filepath.Join(fx.root, "only-in-v1.txt")) {
		t.Errorf("old install not fully restored")
	}
	for _, d := range []string{".old", ".new", ".bad"} {
		if exists(fx.root + d) {
			t.Errorf("%s left behind", d)
		}
	}
	waitMarker(t, fx.marker, "new updated")     // the new version was tried
	waitMarker(t, fx.marker, "old rolled-back") // and the old one relaunched
}

func TestZipPayloadMissingExeKeepsOld(t *testing.T) {
	fx := newZipFixture(t, "healthy")
	fx.cfg.exe = "missing.sh"
	res := newSwapper(fx.cfg, testLogger(t)).run()
	if res.Outcome != outcomeFailed {
		t.Fatalf("result %+v", res)
	}
	if got := readFile(t, filepath.Join(fx.root, "version.txt")); got != "v1" {
		t.Errorf("install touched: version.txt = %q", got)
	}
	if exists(fx.root + ".new") {
		t.Errorf(".new left behind")
	}
}

func TestZipRecoversInterruptedSwap(t *testing.T) {
	fx := newZipFixture(t, "healthy")
	// Simulate a crash between the two renames of an earlier swap.
	if err := os.Rename(fx.root, fx.root+".old"); err != nil {
		t.Fatal(err)
	}
	res := newSwapper(fx.cfg, testLogger(t)).run()
	if res.Outcome != outcomeUpdated {
		t.Fatalf("result %+v", res)
	}
	if exists(fx.root + ".old") {
		t.Errorf(".old left behind")
	}
}

func TestWaitForExitKillsStragglers(t *testing.T) {
	pid := startPrevious(t, "hang")
	start := time.Now()
	if err := waitForExit(pid, 200*time.Millisecond, testLogger(t)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestWriteStatusMatchesClientShape(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "last-update.json")
	at := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	if err := writeStatus(p, Result{Outcome: "rolled-back", FromBuild: 1, ToBuild: 2, Reason: "boom", At: at}); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(readFile(t, p)), &m); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"outcome": "rolled-back", "fromBuild": 1.0, "toBuild": 2.0, "reason": "boom", "at": "2026-10-24T12:00:00Z"}
	if fmt.Sprint(m) != fmt.Sprint(want) {
		t.Errorf("status = %v, want %v", m, want)
	}
	if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 1 {
		t.Errorf("temp files left: %v", ents)
	}
}

// --- deb ---

type aptCall struct{ deb string }

// stubApt replaces runApt. Installing payload/rollback rewrites exe as the
// new/old app; failOn makes that path's install fail.
func stubApt(t *testing.T, exe, payload, newMode, rollback, failOn string) *[]aptCall {
	calls := &[]aptCall{}
	orig := runApt
	t.Cleanup(func() { runApt = orig })
	runApt = func(lg *log.Logger, deb string) error {
		*calls = append(*calls, aptCall{deb})
		if !filepath.IsAbs(deb) {
			t.Errorf("apt got relative path %q", deb)
		}
		if deb == failOn {
			return errors.New("exit status 100")
		}
		switch deb {
		case payload:
			return os.WriteFile(exe, []byte(appScript(t, newMode, "new")), 0o755)
		case rollback:
			return os.WriteFile(exe, []byte(appScript(t, "exit", "old")), 0o755)
		}
		return fmt.Errorf("unexpected deb %s", deb)
	}
	return calls
}

func debFixture(t *testing.T) (cfg config, exe, payload, rollback, marker string) {
	tmp := t.TempDir()
	exe = filepath.Join(tmp, "usr", "bin", "app")
	os.MkdirAll(filepath.Dir(exe), 0o755)
	os.WriteFile(exe, []byte(appScript(t, "exit", "old")), 0o755)
	payload = filepath.Join(tmp, "app_2.deb")
	rollback = filepath.Join(tmp, "app_1.deb")
	marker = filepath.Join(tmp, "marker")
	cfg = config{
		pid: startPrevious(t, "exit"), kind: "deb", payload: payload, exe: exe,
		fromBuild: 1, toBuild: 2, debPackage: "app", rollback: rollback,
		healthTimeout: 3 * time.Second, waitTimeout: 5 * time.Second, args: []string{marker},
	}
	return
}

func TestDebHealthy(t *testing.T) {
	cfg, exe, payload, rollback, marker := debFixture(t)
	calls := stubApt(t, exe, payload, "healthy", rollback, "")
	res := newSwapper(cfg, testLogger(t)).run()
	if res.Outcome != outcomeUpdated || len(*calls) != 1 {
		t.Fatalf("result %+v calls %v", res, *calls)
	}
	waitMarker(t, marker, "new updated")
}

func TestDebInstallFails(t *testing.T) {
	cfg, exe, payload, rollback, marker := debFixture(t)
	calls := stubApt(t, exe, payload, "healthy", rollback, payload)
	res := newSwapper(cfg, testLogger(t)).run()
	if res.Outcome != outcomeFailed || !strings.Contains(res.Reason, "apt install") || len(*calls) != 1 {
		t.Fatalf("result %+v calls %v", res, *calls)
	}
	waitMarker(t, marker, "old rolled-back")
}

func TestDebUnhealthyRollsBack(t *testing.T) {
	cfg, exe, payload, rollback, marker := debFixture(t)
	calls := stubApt(t, exe, payload, "crash", rollback, "")
	res := newSwapper(cfg, testLogger(t)).run()
	if res.Outcome != outcomeRolledBack || len(*calls) != 2 || (*calls)[1].deb != rollback {
		t.Fatalf("result %+v calls %v", res, *calls)
	}
	waitMarker(t, marker, "old rolled-back")
}

func TestDebUnhealthyNoRollback(t *testing.T) {
	cfg, exe, payload, _, _ := debFixture(t)
	cfg.rollback = ""
	calls := stubApt(t, exe, payload, "crash", "", "")
	res := newSwapper(cfg, testLogger(t)).run()
	if res.Outcome != outcomeFailed || !strings.Contains(res.Reason, "cannot roll back") || len(*calls) != 1 {
		t.Fatalf("result %+v calls %v", res, *calls)
	}
}

func TestDebRollbackFails(t *testing.T) {
	cfg, exe, payload, rollback, _ := debFixture(t)
	stubApt(t, exe, payload, "crash", rollback, rollback)
	res := newSwapper(cfg, testLogger(t)).run()
	if res.Outcome != outcomeFailed || !strings.Contains(res.Reason, "exited before reporting") ||
		!strings.Contains(res.Reason, "rollback install failed") {
		t.Fatalf("result %+v", res)
	}
}
