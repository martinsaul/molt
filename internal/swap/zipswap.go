package swap

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The zip swap moves FILES, never the install root or its subdirectories.
// Windows refuses to rename a directory while it is open in Explorer or is
// some process's current directory, but a file inside it can still
// be renamed, including a DLL that is mapped by a straggling process.
//
//	<root>.new   the extracted payload (staging)
//	<root>.old   the previous install's files, moved out of root
//	<root>.bad   a failed new version's files, moved out during rollback
//
// journalName in .old marks a swap in progress: if molt-swap dies midway, the
// next run restores .old before doing anything else. The install dir is
// replaced wholesale; apps must keep user data elsewhere.
const journalName = ".molt-swap-in-progress"

// renameFile is os.Rename; tests replace it to enforce the Windows rule that
// directories cannot be renamed.
var renameFile = os.Rename

func (s *swapper) applyZip() Result {
	root := filepath.Clean(s.cfg.installDir)
	newDir, oldDir, badDir := root+".new", root+".old", root+".bad"
	exe := filepath.Join(root, s.cfg.exe)

	// Interrupted file-level swap: the journal is still in .old.
	if exists(filepath.Join(oldDir, journalName)) {
		s.log.Printf("found %s in %s (interrupted swap); restoring the previous install", journalName, oldDir)
		if err := s.restoreOld(root, oldDir, badDir); err != nil {
			return s.result(outcomeFailed, "restoring interrupted swap: "+err.Error())
		}
	}
	// Interrupted swap by an older molt-swap, which renamed whole roots.
	if !exists(root) && exists(oldDir) {
		s.log.Printf("install root missing but %s exists (interrupted swap?); restoring it", oldDir)
		if err := renameRetry(oldDir, root, s.log); err != nil {
			return s.result(outcomeFailed, "restoring interrupted swap: "+err.Error())
		}
	}
	for _, d := range []string{newDir, oldDir, badDir} {
		if err := removeAllRetry(d, s.log); err != nil {
			s.log.Printf("warning: removing stale %s: %v (continuing in a fresh dir)", d, err)
		}
	}
	// A stale dir we could not delete (held open) would poison the swap;
	// stage into fresh names instead.
	newDir, oldDir, badDir = freshDir(newDir), freshDir(oldDir), freshDir(badDir)

	s.log.Printf("extracting %s into %s", s.cfg.payload, newDir)
	if err := extractZip(s.cfg.payload, newDir); err != nil {
		_ = os.RemoveAll(newDir)
		return s.failKeepOld("extract: " + err.Error())
	}
	if fi, err := os.Stat(filepath.Join(newDir, s.cfg.exe)); err != nil || fi.IsDir() {
		_ = os.RemoveAll(newDir)
		return s.failKeepOld(fmt.Sprintf("payload does not contain %s", s.cfg.exe))
	}
	newFiles, err := listFiles(newDir)
	if err != nil {
		_ = os.RemoveAll(newDir)
		return s.failKeepOld("listing payload: " + err.Error())
	}

	oldFiles, err := listFiles(root)
	if errors.Is(err, fs.ErrNotExist) {
		oldFiles, err = nil, nil
	}
	if err != nil {
		_ = os.RemoveAll(newDir)
		return s.failKeepOld("listing installed files: " + err.Error())
	}
	hadOld := len(oldFiles) > 0
	if !hadOld {
		s.log.Printf("%s has no files: first install, no rollback possible", root)
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		_ = os.RemoveAll(newDir)
		return s.failKeepOld("creating install dir: " + err.Error())
	}

	// Phase 1: move the old install's files out to .old (journal first).
	if hadOld {
		if err := os.MkdirAll(oldDir, 0o755); err == nil {
			err = os.WriteFile(filepath.Join(oldDir, journalName), []byte(root+"\n"), 0o644)
		}
		if err != nil {
			_ = os.RemoveAll(newDir)
			return s.failKeepOld("creating " + oldDir + ": " + err.Error())
		}
		s.log.Printf("moving %d installed files to %s", len(oldFiles), oldDir)
		if moved, err := s.moveFiles(root, oldDir, oldFiles); err != nil {
			if _, uerr := s.moveFiles(oldDir, root, moved); uerr != nil {
				return s.result(outcomeFailed, inUse(root, err)+"; undo also failed: "+uerr.Error())
			}
			_ = os.RemoveAll(oldDir)
			_ = os.RemoveAll(newDir)
			return s.failKeepOld(inUse(root, err))
		}
	}

	// Phase 2: move the new files in.
	s.log.Printf("moving %d new files into %s", len(newFiles), root)
	if moved, err := s.moveFiles(newDir, root, newFiles); err != nil {
		reason := inUse(root, err)
		_, _ = s.moveFiles(root, newDir, moved)
		if hadOld {
			if rerr := s.restoreOld(root, oldDir, badDir); rerr != nil {
				return s.result(outcomeFailed, reason+"; restoring old install also failed: "+rerr.Error())
			}
		}
		_ = os.RemoveAll(newDir)
		return s.failKeepOld(reason)
	}
	pruneEmptyDirs(root, newFiles)
	_ = os.RemoveAll(newDir)

	var healthy bool
	var reason string
	if hook := s.cfg.beforeLaunch; hook != nil {
		if err := hook(root); err != nil {
			reason = "post-install step: " + err.Error()
		}
	}
	switch {
	case reason != "":
	case s.cfg.install && !s.cfg.launch:
		healthy = true // nothing to launch; the files are in place
	default:
		healthy, reason = s.launchAndCheck(exe, filepath.Dir(exe))
	}
	if healthy {
		if hadOld {
			if err := removeAllRetry(oldDir, s.log); err != nil {
				s.log.Printf("warning: removing %s: %v (will be cleaned up next update)", oldDir, err)
			}
		}
		return s.result(outcomeUpdated, "")
	}

	s.log.Printf("new version unhealthy: %s", reason)
	if !hadOld {
		if s.cfg.install {
			s.log.Printf("first install: keeping the files despite: %s", reason)
			return s.result(outcomeUnconfirmed, reason)
		}
		return s.result(outcomeFailed, reason+"; first install, nothing to roll back to")
	}
	if err := s.restoreOld(root, oldDir, badDir); err != nil {
		return s.result(outcomeFailed, reason+"; rollback failed: "+err.Error())
	}
	s.log.Printf("rolled back to previous install")
	if !s.cfg.install {
		s.relaunchOld(exe, filepath.Dir(exe))
	}
	return s.result(outcomeRolledBack, reason)
}

// restoreOld puts the files in oldDir back into root: whatever is in root now
// (a new or partial version) moves to badDir first.
func (s *swapper) restoreOld(root, oldDir, badDir string) error {
	cur, err := listFiles(root)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(cur) > 0 {
		s.log.Printf("moving %d files out of %s to %s", len(cur), root, badDir)
		if _, err := s.moveFiles(root, badDir, cur); err != nil {
			return errors.New(inUse(root, err))
		}
	}
	olds, err := listFiles(oldDir)
	if err != nil {
		return err
	}
	s.log.Printf("restoring %d files from %s", len(olds), oldDir)
	if _, err := s.moveFiles(oldDir, root, olds); err != nil {
		return errors.New(inUse(root, err))
	}
	pruneEmptyDirs(root, olds)
	_ = os.Remove(filepath.Join(oldDir, journalName))
	for _, d := range []string{oldDir, badDir} {
		if err := removeAllRetry(d, s.log); err != nil {
			s.log.Printf("warning: removing %s: %v", d, err)
		}
	}
	return nil
}

// moveFiles renames each relative path from one tree to the other, creating
// parent directories. It returns the paths moved so far, for undo.
func (s *swapper) moveFiles(from, to string, rels []string) ([]string, error) {
	var moved []string
	for _, rel := range rels {
		dst := filepath.Join(to, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return moved, err
		}
		src := filepath.Join(from, rel)
		err := retry("move "+src, s.log, func() error {
			err := renameFile(src, dst)
			if err != nil && exists(dst) && !isDir(dst) {
				// Windows rename does not replace an existing file. Remove
				// the stale target and retry.
				if rerr := os.Remove(dst); rerr == nil {
					err = renameFile(src, dst)
				}
			}
			return err
		})
		if err != nil {
			return moved, err
		}
		moved = append(moved, rel)
	}
	return moved, nil
}

// listFiles returns every non-directory under dir (relative, sorted),
// excluding the swap journal.
func listFiles(dir string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if rel != journalName {
			out = append(out, rel)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

// pruneEmptyDirs removes now-empty directories under root that the kept file
// set does not need. Best effort: a directory held open (Explorer) just stays.
func pruneEmptyDirs(root string, keep []string) {
	need := map[string]bool{}
	for _, rel := range keep {
		for d := filepath.Dir(rel); d != "." && d != string(filepath.Separator); d = filepath.Dir(d) {
			need[d] = true
		}
	}
	var dirs []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && p != root {
			dirs = append(dirs, p)
		}
		return nil
	})
	// Deepest first, so parents empty out after their children.
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, p := range dirs {
		if rel, _ := filepath.Rel(root, p); !need[rel] {
			_ = os.Remove(p) // fails harmlessly if not empty or held open
		}
	}
}

// freshDir returns p, or p.1, p.2... if p still exists (undeletable leftover).
func freshDir(p string) string {
	if !exists(p) {
		return p
	}
	for i := 1; ; i++ {
		if q := fmt.Sprintf("%s.%d", p, i); !exists(q) {
			return q
		}
	}
}

func isDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}

// inUse turns a move failure into a reason a user can act on.
func inUse(root string, err error) string {
	msg := err.Error()
	if strings.Contains(strings.ToLower(msg), "used by another process") || strings.Contains(strings.ToLower(msg), "access is denied") {
		return fmt.Sprintf("a file in %s is in use by another program; close it and try again (%s)", root, msg)
	}
	return "swapping files in " + root + ": " + msg
}
