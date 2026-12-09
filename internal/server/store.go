package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The store is plain files under one directory, written atomically:
//
//	blobs/<sha256>                              immutable payloads
//	releases/<pkg>/<platform>/<build>.json      immutable release metadata
//	channels/<pkg>/<channel>/<platform>.json    the movable pointer + history
//
// Volumes are tiny (a few releases per app per week), so files beat a DB.

var (
	reName     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	rePlatform = regexp.MustCompile(`^[a-z0-9]{1,16}-[a-z0-9]{1,16}$`)
	reSHA      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reVersion  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~-]{0,63}$`)
	reFilename = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+~-]{0,127}$`)
	kinds      = map[string]bool{"zip": true, "deb": true, "exe": true, "bin": true}
)

var (
	errNotFound = errors.New("not found")
	errConflict = errors.New("conflict")
)

// Release is the immutable record of one published build.
type Release struct {
	Package     string    `json:"package"`
	Platform    string    `json:"platform"`
	Version     string    `json:"version"`
	Build       int64     `json:"build"`
	Kind        string    `json:"kind"`
	Filename    string    `json:"filename"`
	SHA256      string    `json:"sha256"`
	Size        int64     `json:"size"`
	Notes       string    `json:"notes,omitempty"`
	ReleasedAt  time.Time `json:"releasedAt"`
	PublishedBy string    `json:"publishedBy"`
}

// ChannelEntry is one historical pointer value.
type ChannelEntry struct {
	Build             int64     `json:"build"`
	MinSupportedBuild int64     `json:"minSupportedBuild"`
	At                time.Time `json:"at"`
	By                string    `json:"by"`
}

// Channel is the movable pointer for (pkg, channel, platform). History keeps
// every value it ever had, so no blob a channel pointed at is ever orphaned.
type Channel struct {
	Current ChannelEntry   `json:"current"`
	History []ChannelEntry `json:"history"`
}

type Store struct {
	dir string
	mu  sync.Mutex // serializes writes; reads are lock-free file reads
}

func OpenStore(dir string) (*Store, error) {
	for _, d := range []string{"blobs", "releases", "channels", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o750); err != nil {
			return nil, err
		}
	}
	return &Store{dir: dir}, nil
}

func (s *Store) BlobPath(sha string) string { return filepath.Join(s.dir, "blobs", sha) }

func (s *Store) releasePath(pkg, platform string, build int64) string {
	return filepath.Join(s.dir, "releases", pkg, platform, strconv.FormatInt(build, 10)+".json")
}

func (s *Store) channelPath(pkg, channel, platform string) string {
	return filepath.Join(s.dir, "channels", pkg, channel, platform+".json")
}

// IngestBlob streams r into the blob store, returning its sha256 and size.
// limit bounds the size; exceeding it is an error.
func (s *Store) IngestBlob(r io.Reader, limit int64) (sha string, size int64, err error) {
	tmp, err := os.CreateTemp(filepath.Join(s.dir, "tmp"), "upload-*")
	if err != nil {
		return "", 0, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	size, err = io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, limit+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", 0, err
	}
	if size > limit {
		return "", 0, fmt.Errorf("upload exceeds %d bytes", limit)
	}
	if size == 0 {
		return "", 0, errors.New("empty upload")
	}
	sha = hex.EncodeToString(h.Sum(nil))
	dst := s.BlobPath(sha)
	if _, err := os.Stat(dst); err == nil {
		return sha, size, nil // content-addressed: already have it
	}
	if err := os.Chmod(tmp.Name(), 0o440); err != nil {
		return "", 0, err
	}
	return sha, size, os.Rename(tmp.Name(), dst)
}

// PutRelease records rel. It is idempotent for an identical sha256 and a
// conflict for anything else: builds are immutable.
func (s *Store) PutRelease(rel Release) (Release, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, err := s.GetRelease(rel.Package, rel.Platform, rel.Build); err == nil {
		if old.SHA256 == rel.SHA256 {
			return old, false, nil
		}
		return old, false, fmt.Errorf("%w: build %d already published with sha256 %s", errConflict, rel.Build, old.SHA256)
	} else if !errors.Is(err, errNotFound) {
		return rel, false, err
	}
	return rel, true, writeJSON(s.releasePath(rel.Package, rel.Platform, rel.Build), rel)
}

func (s *Store) GetRelease(pkg, platform string, build int64) (Release, error) {
	var r Release
	return r, readJSON(s.releasePath(pkg, platform, build), &r)
}

// ListReleases returns every release of pkg, newest build first.
func (s *Store) ListReleases(pkg string) ([]Release, error) {
	var out []Release
	root := filepath.Join(s.dir, "releases", pkg)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".json") {
			return nil
		}
		var r Release
		if err := readJSON(p, &r); err != nil {
			return err
		}
		out = append(out, r)
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].Build != out[j].Build {
			return out[i].Build > out[j].Build
		}
		return out[i].Platform < out[j].Platform
	})
	return out, err
}

// SetChannel moves the pointer. The target release must exist.
func (s *Store) SetChannel(pkg, channel, platform string, e ChannelEntry) (Channel, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ch Channel
	if _, err := s.GetRelease(pkg, platform, e.Build); err != nil {
		return ch, err
	}
	if err := readJSON(s.channelPath(pkg, channel, platform), &ch); err != nil && !errors.Is(err, errNotFound) {
		return ch, err
	}
	ch.Current = e
	ch.History = append(ch.History, e)
	return ch, writeJSON(s.channelPath(pkg, channel, platform), ch)
}

// AdvanceChannel moves the pointer to e.Build only if it is currently
// lower (or unset), as one step under the write lock, so concurrent imports
// can never move a channel backwards. It reports the previous build and
// whether it moved; MinSupportedBuild is carried over from the old pointer.
func (s *Store) AdvanceChannel(pkg, channel, platform string, e ChannelEntry) (from int64, moved bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.GetRelease(pkg, platform, e.Build); err != nil {
		return 0, false, err
	}
	var ch Channel
	if err := readJSON(s.channelPath(pkg, channel, platform), &ch); err != nil && !errors.Is(err, errNotFound) {
		return 0, false, err
	}
	from = ch.Current.Build
	if from >= e.Build {
		return from, false, nil
	}
	e.MinSupportedBuild = ch.Current.MinSupportedBuild
	ch.Current = e
	ch.History = append(ch.History, e)
	return from, true, writeJSON(s.channelPath(pkg, channel, platform), ch)
}

// CheckReleases reports a conflict if any of rels exists with different
// bytes, without writing anything.
func (s *Store) CheckReleases(rels []Release) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkReleasesLocked(rels)
}

func (s *Store) checkReleasesLocked(rels []Release) error {
	for _, rel := range rels {
		old, err := s.GetRelease(rel.Package, rel.Platform, rel.Build)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if old.SHA256 != rel.SHA256 {
			return fmt.Errorf("%w: %s/%s build %d already published with sha256 %s",
				errConflict, rel.Package, rel.Platform, rel.Build, old.SHA256)
		}
	}
	return nil
}

// PutReleases records several releases all-or-nothing: if any conflicts,
// none is written. created[i] is false for an identical existing release.
func (s *Store) PutReleases(rels []Release) (created []bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkReleasesLocked(rels); err != nil {
		return nil, err
	}
	created = make([]bool, len(rels))
	for i, rel := range rels {
		if _, err := s.GetRelease(rel.Package, rel.Platform, rel.Build); err == nil {
			continue
		}
		if err := writeJSON(s.releasePath(rel.Package, rel.Platform, rel.Build), rel); err != nil {
			return created, err
		}
		created[i] = true
	}
	return created, nil
}

func (s *Store) GetChannel(pkg, channel, platform string) (Channel, error) {
	var ch Channel
	return ch, readJSON(s.channelPath(pkg, channel, platform), &ch)
}

// ListChannels returns "channel/platform" -> Channel for pkg.
func (s *Store) ListChannels(pkg string) (map[string]Channel, error) {
	out := map[string]Channel{}
	root := filepath.Join(s.dir, "channels", pkg)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".json") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		var ch Channel
		if err := readJSON(p, &ch); err != nil {
			return err
		}
		out[strings.TrimSuffix(filepath.ToSlash(rel), ".json")] = ch
		return nil
	})
	return out, err
}

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return errNotFound
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
