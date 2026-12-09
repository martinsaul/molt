//go:build !windows

package swap

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// windowsRename emulates the Windows failure mode: a directory that is open in
// Explorer (or is a process's cwd) cannot be renamed. The swap must never
// need to rename one.
func windowsRename(t *testing.T) {
	orig := renameFile
	renameFile = func(from, to string) error {
		if isDir(from) {
			t.Errorf("swap renamed a directory: %s -> %s", from, to)
			return errors.New("The process cannot access the file because it is being used by another process.")
		}
		return orig(from, to)
	}
	t.Cleanup(func() { renameFile = orig })
}

// addTree gives the old install a MyApp-like layout (bin\, lib\ subdirs).
func addTree(t *testing.T, root string) {
	for _, d := range []string{"bin", "lib/plugins", "only-in-v1-dir"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	os.WriteFile(filepath.Join(root, "bin", "tool.txt"), []byte("v1"), 0o644)
	os.WriteFile(filepath.Join(root, "lib", "plugins", "plugin.dll"), []byte("v1"), 0o644)
	os.WriteFile(filepath.Join(root, "only-in-v1-dir", "x"), []byte("v1"), 0o644)
}

func TestZipSwapNeverRenamesDirectories(t *testing.T) {
	windowsRename(t)
	fx := newZipFixture(t, "healthy")
	addTree(t, fx.root)
	r := newSwapper(fx.cfg, testLogger(t)).run()
	if r.Outcome != outcomeUpdated {
		t.Fatalf("outcome %+v", r)
	}
	if got := readFile(t, filepath.Join(fx.root, "version.txt")); got != "v2" {
		t.Errorf("version.txt = %q", got)
	}
	for _, gone := range []string{"only-in-v1.txt", "bin/tool.txt", "lib/plugins/plugin.dll", "only-in-v1-dir"} {
		if exists(filepath.Join(fx.root, gone)) {
			t.Errorf("%s survived the update", gone)
		}
	}
	for _, d := range []string{".old", ".new", ".bad"} {
		if exists(fx.root + d) {
			t.Errorf("%s left behind", d)
		}
	}
}

func TestZipRollbackNeverRenamesDirectories(t *testing.T) {
	windowsRename(t)
	fx := newZipFixture(t, "crash")
	addTree(t, fx.root)
	r := newSwapper(fx.cfg, testLogger(t)).run()
	if r.Outcome != outcomeRolledBack {
		t.Fatalf("outcome %+v", r)
	}
	for rel, want := range map[string]string{
		"version.txt": "v1", "only-in-v1.txt": "x", "bin/tool.txt": "v1",
		"lib/plugins/plugin.dll": "v1", "only-in-v1-dir/x": "v1",
	} {
		if got := readFile(t, filepath.Join(fx.root, rel)); got != want {
			t.Errorf("%s = %q, want %q", rel, got, want)
		}
	}
	waitMarker(t, fx.marker, "old rolled-back")
}

func TestZipLockedFileKeepsOldInstall(t *testing.T) {
	fx := newZipFixture(t, "healthy")
	addTree(t, fx.root)
	locked := filepath.Join(fx.root, "lib", "plugins", "plugin.dll")
	orig := renameFile
	renameFile = func(from, to string) error {
		if from == locked {
			return errors.New("The process cannot access the file because it is being used by another process.")
		}
		return orig(from, to)
	}
	t.Cleanup(func() { renameFile = orig })

	r := newSwapper(fx.cfg, testLogger(t)).run()
	if r.Outcome != outcomeFailed || !strings.Contains(r.Reason, "in use by another program") {
		t.Fatalf("outcome %+v", r)
	}
	for rel, want := range map[string]string{"version.txt": "v1", "bin/tool.txt": "v1", "only-in-v1.txt": "x"} {
		if got := readFile(t, filepath.Join(fx.root, rel)); got != want {
			t.Errorf("%s = %q, want %q (old install not intact)", rel, got, want)
		}
	}
	waitMarker(t, fx.marker, "old rolled-back")
}

func TestZipRecoversInterruptedFileSwap(t *testing.T) {
	fx := newZipFixture(t, "healthy")
	// State after dying mid phase 2: old files in .old with the journal,
	// a partial new version in root.
	old := fx.root + ".old"
	os.MkdirAll(old, 0o755)
	os.WriteFile(filepath.Join(old, journalName), []byte(fx.root), 0o644)
	for _, f := range []string{"app.sh", "version.txt", "only-in-v1.txt"} {
		os.Rename(filepath.Join(fx.root, f), filepath.Join(old, f))
	}
	os.WriteFile(filepath.Join(fx.root, "version.txt"), []byte("partial"), 0o644)

	r := newSwapper(fx.cfg, testLogger(t)).run()
	if r.Outcome != outcomeUpdated {
		t.Fatalf("outcome %+v", r)
	}
	if got := readFile(t, filepath.Join(fx.root, "version.txt")); got != "v2" {
		t.Errorf("version.txt = %q", got)
	}
	if exists(old) {
		t.Error(".old left behind")
	}
}
