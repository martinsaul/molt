package swap

import (
	"archive/zip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type zfile struct {
	name string
	mode os.FileMode
	body string
}

func writeZip(t *testing.T, path string, files ...zfile) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, zf := range files {
		h := &zip.FileHeader{Name: zf.name, Method: zip.Deflate}
		mode := zf.mode
		if mode == 0 {
			mode = 0o644
			if strings.HasSuffix(zf.name, "/") {
				mode = os.ModeDir | 0o755
			}
		}
		h.SetMode(mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(zf.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestExtractRejectsUnsafeEntries(t *testing.T) {
	cases := map[string]zfile{
		"traversal":           {name: "../evil", body: "x"},
		"nested traversal":    {name: "a/../../evil", body: "x"},
		"backslash traversal": {name: `a\..\..\evil`, body: "x"},
		"absolute":            {name: "/tmp/evil", body: "x"},
		"drive letter":        {name: `C:\evil`, body: "x"},
		"ntfs stream":         {name: "app.exe:evil", body: "x"},
		"symlink":             {name: "link", mode: os.ModeSymlink | 0o777, body: "/etc/passwd"},
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			tmp := t.TempDir()
			zp := filepath.Join(tmp, "p.zip")
			writeZip(t, zp, zfile{name: "ok.txt", body: "fine"}, bad)
			dest := filepath.Join(tmp, "out", "inst.new")
			if err := extractZip(zp, dest); err == nil {
				t.Fatalf("extract accepted %q", bad.name)
			}
			// Validation happens before any write.
			if exists(dest) {
				t.Errorf("dest was created despite rejection")
			}
			if exists(filepath.Join(tmp, "evil")) || exists(filepath.Join(tmp, "out", "evil")) {
				t.Errorf("file escaped dest")
			}
		})
	}
}

func TestExtractStripsSingleTopDir(t *testing.T) {
	tmp := t.TempDir()
	zp := filepath.Join(tmp, "p.zip")
	writeZip(t, zp,
		zfile{name: "App-1.2/"},
		zfile{name: "App-1.2/app.exe", body: "bin"},
		zfile{name: "App-1.2/lib/x.dll", body: "lib"},
	)
	dest := filepath.Join(tmp, "out")
	if err := extractZip(zp, dest); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"app.exe", "lib/x.dll"} {
		if !exists(filepath.Join(dest, p)) {
			t.Errorf("missing %s", p)
		}
	}
	if exists(filepath.Join(dest, "App-1.2")) {
		t.Errorf("top-level dir not stripped")
	}
}

func TestExtractKeepsLayoutWhenNotSingleDir(t *testing.T) {
	for name, files := range map[string][]zfile{
		"dir plus root file": {{name: "App/app.exe", body: "a"}, {name: "readme.txt", body: "r"}},
		"single root file":   {{name: "app.exe", body: "a"}},
		"two dirs":           {{name: "a/x", body: "x"}, {name: "b/y", body: "y"}},
	} {
		t.Run(name, func(t *testing.T) {
			tmp := t.TempDir()
			zp := filepath.Join(tmp, "p.zip")
			writeZip(t, zp, files...)
			dest := filepath.Join(tmp, "out")
			if err := extractZip(zp, dest); err != nil {
				t.Fatal(err)
			}
			for _, f := range files {
				if !exists(filepath.Join(dest, filepath.FromSlash(f.name))) {
					t.Errorf("missing %s", f.name)
				}
			}
		})
	}
}

func TestExtractPreservesExecBit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no exec bits on windows")
	}
	tmp := t.TempDir()
	zp := filepath.Join(tmp, "p.zip")
	writeZip(t, zp, zfile{name: "app", mode: 0o755, body: "#!/bin/sh\n"}, zfile{name: "data", mode: 0o644, body: "d"})
	dest := filepath.Join(tmp, "out")
	if err := extractZip(zp, dest); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dest, "app"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&0o111 == 0 {
		t.Errorf("exec bit lost: %v", fi.Mode())
	}
	fi, err = os.Stat(filepath.Join(dest, "data"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&0o111 != 0 {
		t.Errorf("data became executable: %v", fi.Mode())
	}
}
