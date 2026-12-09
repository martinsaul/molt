//go:build !windows

package swap

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// installCfg turns a fixture into install mode: no running app to wait for.
func installCfg(fx zipFixture, launch bool) config {
	c := fx.cfg
	c.pid, c.install, c.launch = 0, true, launch
	return c
}

func TestInstallFreshNoLaunch(t *testing.T) {
	windowsRename(t)
	fx := newZipFixture(t, "healthy")
	os.RemoveAll(fx.root)
	c := installCfg(fx, false)
	var hookRoot string
	c.beforeLaunch = func(root string) error { hookRoot = root; return nil }

	r := newSwapper(c, testLogger(t)).run()
	if r.Outcome != outcomeUpdated {
		t.Fatalf("outcome %+v", r)
	}
	if got := readFile(t, filepath.Join(fx.root, "version.txt")); got != "v2" {
		t.Errorf("version.txt = %q", got)
	}
	if hookRoot != fx.root {
		t.Errorf("beforeLaunch got %q, want %q", hookRoot, fx.root)
	}
	if exists(fx.marker) {
		t.Error("app was launched without Launch")
	}
}

func TestInstallRepairsExistingAndLaunches(t *testing.T) {
	windowsRename(t)
	fx := newZipFixture(t, "healthy")
	addTree(t, fx.root)
	r := newSwapper(installCfg(fx, true), testLogger(t)).run()
	if r.Outcome != outcomeUpdated {
		t.Fatalf("outcome %+v", r)
	}
	if got := readFile(t, filepath.Join(fx.root, "version.txt")); got != "v2" {
		t.Errorf("version.txt = %q", got)
	}
	if exists(filepath.Join(fx.root, "bin", "tool.txt")) {
		t.Error("stale file from the old install survived")
	}
	waitMarker(t, fx.marker, "new ")
}

func TestInstallHookFailureRestoresOldAndLaunchesNothing(t *testing.T) {
	fx := newZipFixture(t, "healthy")
	c := installCfg(fx, true)
	c.beforeLaunch = func(string) error { return errors.New("register failed") }

	r := newSwapper(c, testLogger(t)).run()
	if r.Outcome != outcomeRolledBack {
		t.Fatalf("outcome %+v", r)
	}
	if got := readFile(t, filepath.Join(fx.root, "version.txt")); got != "v1" {
		t.Errorf("version.txt = %q, want the old install back", got)
	}
	if exists(fx.marker) {
		t.Error("install mode launched an app after a failure")
	}
}

func TestInstallRejectsDeb(t *testing.T) {
	c := config{install: true, kind: "deb", payload: "/x.deb", exe: "/usr/bin/x", healthTimeout: 1, waitTimeout: 1}
	if err := c.validate(); err == nil {
		t.Error("install mode accepted kind=deb")
	}
}

func TestInstallFirstUnhealthyKeepsFiles(t *testing.T) {
	fx := newZipFixture(t, "crash")
	os.RemoveAll(fx.root)
	r := newSwapper(installCfg(fx, true), testLogger(t)).run()
	if r.Outcome != outcomeUnconfirmed {
		t.Fatalf("outcome %+v", r)
	}
	if got := readFile(t, filepath.Join(fx.root, "version.txt")); got != "v2" {
		t.Errorf("version.txt = %q, want the new files kept", got)
	}
}
