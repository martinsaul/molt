package swap

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// extractZip extracts the archive at src into dest, which must not exist.
//
// Every entry is validated before anything is written: absolute paths, ".."
// traversal, drive letters / NTFS streams (any ':'), symlinks and other
// special files are rejected. If all entries live under one top-level
// directory, that prefix is stripped. Exec bits are preserved on unix.
func extractZip(src, dest string) error {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer zr.Close()

	entries := make([]zipEntry, 0, len(zr.File))
	for _, f := range zr.File {
		rel, err := safeName(f.Name)
		if err != nil {
			return err
		}
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			return fmt.Errorf("zip entry %q: symlinks are not allowed", f.Name)
		}
		if mode&(os.ModeType&^os.ModeDir) != 0 {
			return fmt.Errorf("zip entry %q: special file (%v) not allowed", f.Name, mode)
		}
		entries = append(entries, zipEntry{f, rel})
	}

	prefix := commonTopDir(entries)

	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	for _, e := range entries {
		rel := e.rel
		if prefix != "" {
			rel = strings.TrimPrefix(strings.TrimPrefix(rel, prefix), "/")
			if rel == "" {
				continue // the stripped top-level directory itself
			}
		}
		target := filepath.Join(dest, filepath.FromSlash(rel))
		if e.f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		perm := os.FileMode(0o644)
		if e.f.Mode()&0o111 != 0 {
			perm = 0o755
		}
		if err := writeEntry(e.f, target, perm); err != nil {
			return fmt.Errorf("zip entry %q: %w", e.f.Name, err)
		}
	}
	return nil
}

// safeName validates a zip entry name and returns it cleaned, slash-separated,
// with no trailing slash. Backslashes are treated as separators so that
// Windows-made archives cannot smuggle "..\" past the check.
func safeName(name string) (string, error) {
	n := strings.ReplaceAll(name, `\`, "/")
	bad := func(why string) (string, error) { return "", fmt.Errorf("zip entry %q: %s", name, why) }
	switch {
	case n == "" || strings.HasPrefix(n, "/"):
		return bad("absolute or empty path")
	case strings.ContainsRune(n, ':'):
		return bad("drive letter or stream name")
	case strings.ContainsRune(n, 0):
		return bad("NUL in name")
	}
	for _, part := range strings.Split(n, "/") {
		if part == ".." {
			return bad("path traversal")
		}
	}
	clean := path.Clean(n)
	if clean == "." || !filepath.IsLocal(filepath.FromSlash(clean)) {
		return bad("not a local path")
	}
	return clean, nil
}

type zipEntry struct {
	f   *zip.File
	rel string // validated, slash-separated, top-level prefix not yet stripped
}

// commonTopDir returns the single top-level directory name if every entry is
// that directory or lies beneath it, else "".
func commonTopDir(entries []zipEntry) string {
	top := ""
	for _, e := range entries {
		first, _, nested := strings.Cut(e.rel, "/")
		if !nested && !e.f.FileInfo().IsDir() {
			return "" // a plain file at the root
		}
		if top != "" && first != top {
			return ""
		}
		top = first
	}
	return top
}

func writeEntry(f *zip.File, target string, perm os.FileMode) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	// O_EXCL: dest is fresh and symlink-free, so an existing file means a
	// duplicate entry; refuse rather than silently overwrite.
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, rc); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	// The umask may have stripped bits; apply the intended mode explicitly.
	return os.Chmod(target, perm)
}
