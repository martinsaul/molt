package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Importer pulls a GitHub release into the store: every mapped
// asset must be listed in the attested SHA256SUMS, carry its own exact-SAN
// build attestation and, for Windows zips, valid Authenticode on every .exe.
// Nothing is published unless all of them pass; then the channels move.
type Importer struct {
	Store    *Store
	Signer   *Signer
	Config   *ImportConfig
	Attest   Attester
	CodeSign map[string]*CodeSignPolicy // by source name
	HTTP     *http.Client
	APIBase  string // default https://api.github.com
	MaxAsset int64
	Timeout  time.Duration // per import; default 30 min
	Log      *slog.Logger

	mu      sync.Mutex
	running map[string]bool // source/tag
	wg      sync.WaitGroup
}

// ImportRecord is the outcome of one import attempt, newest per tag kept on
// disk under imports/<source>/<tag>.json.
type ImportRecord struct {
	Source   string          `json:"source"`
	Tag      string          `json:"tag"`
	Status   string          `json:"status"` // running | ok | failed
	Trigger  string          `json:"trigger"`
	Delivery string          `json:"delivery,omitempty"`
	Started  time.Time       `json:"started"`
	Finished *time.Time      `json:"finished,omitempty"`
	Error    string          `json:"error,omitempty"`
	Commit   string          `json:"commit,omitempty"` // source commit all attestations name
	Releases []ImportedAsset `json:"releases,omitempty"`
	Channels []ChannelMove   `json:"channels,omitempty"`
}

type ImportedAsset struct {
	Asset    string   `json:"asset"`
	Package  string   `json:"package"`
	Platform string   `json:"platform"`
	Version  string   `json:"version"`
	Build    int64    `json:"build"`
	SHA256   string   `json:"sha256"`
	Created  bool     `json:"created"`
	Signed   []string `json:"authenticode,omitempty"`
}

type ChannelMove struct {
	Package  string `json:"package"`
	Channel  string `json:"channel"`
	Platform string `json:"platform"`
	From     int64  `json:"from"`
	To       int64  `json:"to"`
	Moved    bool   `json:"moved"` // false: already at or past the build
}

var errBusy = errors.New("import already running for this tag")

const sumsName = "SHA256SUMS"

// Start validates the request and runs the import in the background. The
// returned record is the "running" one.
func (im *Importer) Start(source, tag, trigger, delivery string) (ImportRecord, error) {
	src := im.Config.Sources[source]
	if src == nil {
		return ImportRecord{}, errNotFound
	}
	if !reTag.MatchString(tag) {
		return ImportRecord{}, fmt.Errorf("tag %q does not match b<N>0 or b<N>1-stable", tag)
	}
	key := source + "/" + tag
	im.mu.Lock()
	if im.running == nil {
		im.running = map[string]bool{}
	}
	if im.running[key] {
		im.mu.Unlock()
		return ImportRecord{}, errBusy
	}
	im.running[key] = true
	im.mu.Unlock()

	rec := ImportRecord{Source: source, Tag: tag, Status: "running", Trigger: trigger, Delivery: delivery,
		Started: time.Now().UTC().Truncate(time.Second)}
	if err := im.Store.putImport(rec); err != nil {
		im.done(key)
		return rec, err
	}
	im.wg.Add(1)
	go func() {
		defer im.wg.Done()
		defer im.done(key)
		timeout := im.Timeout
		if timeout == 0 {
			timeout = 30 * time.Minute
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		out := rec
		err := im.run(ctx, src, &out)
		fin := time.Now().UTC().Truncate(time.Second)
		out.Finished = &fin
		out.Status = "ok"
		if err != nil {
			out.Status, out.Error = "failed", err.Error()
			im.Log.Error("import failed", "source", source, "tag", tag, "trigger", trigger, "err", err)
		} else {
			im.Log.Info("import ok", "source", source, "tag", tag, "trigger", trigger,
				"releases", len(out.Releases), "channels", len(out.Channels))
		}
		if err := im.Store.putImport(out); err != nil {
			im.Log.Error("import record", "err", err)
		}
	}()
	return rec, nil
}

func (im *Importer) done(key string) {
	im.mu.Lock()
	delete(im.running, key)
	im.mu.Unlock()
}

// Wait blocks until background imports finish (tests, shutdown).
func (im *Importer) Wait() { im.wg.Wait() }

type ghRelease struct {
	TagName string    `json:"tag_name"`
	Draft   bool      `json:"draft"`
	Body    string    `json:"body"`
	Assets  []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"` // "sha256:<hex>", GitHub-computed; absent on old releases
}

type plannedAsset struct {
	rule  *AssetRule
	asset ghAsset
	ver   string
	sha   string
}

func (im *Importer) run(ctx context.Context, src *ImportSource, rec *ImportRecord) error {
	n, stable, _ := parseTag(rec.Tag)
	rel, err := im.release(ctx, src.Repo, rec.Tag)
	if err != nil {
		return err
	}
	if rel.Draft {
		return errors.New("release is a draft")
	}
	if rel.TagName != rec.Tag {
		return fmt.Errorf("release tag %q, want %q", rel.TagName, rec.Tag)
	}
	san := src.SAN(rec.Tag)

	// SHA256SUMS: attested itself, and it must list exactly the other assets.
	byName := map[string]ghAsset{}
	for _, a := range rel.Assets {
		byName[a.Name] = a
	}
	sumsAsset, ok := byName[sumsName]
	if !ok {
		return errors.New("release has no " + sumsName)
	}
	sumsRaw, sumsSHA, err := im.fetchSmall(ctx, sumsAsset)
	if err != nil {
		return fmt.Errorf("%s: %w", sumsName, err)
	}
	commit, err := im.Attest.Verify(ctx, src.Repo, sumsSHA, san)
	if err != nil {
		return fmt.Errorf("%s: %w", sumsName, err)
	}
	if !reCommit.MatchString(commit) {
		return fmt.Errorf("%s: attestation names no source commit", sumsName)
	}
	rec.Commit = commit
	sums, err := parseSums(sumsRaw)
	if err != nil {
		return fmt.Errorf("%s: %w", sumsName, err)
	}
	for _, a := range rel.Assets {
		if _, ok := sums[a.Name]; !ok && a.Name != sumsName {
			return fmt.Errorf("asset %s is not in %s", a.Name, sumsName)
		}
	}
	for name := range sums {
		if _, ok := byName[name]; !ok {
			return fmt.Errorf("%s lists %s, which is not a release asset", sumsName, name)
		}
	}

	// A stable tag promotes an already imported beta: same commit, build N-1.
	if stable {
		beta := fmt.Sprintf("b%d", n-1)
		prev, err := im.Store.getImport(src.Name(), beta)
		if err != nil || prev.Status != "ok" || prev.Commit == "" {
			return fmt.Errorf("stable %s needs a successful import of beta %s first", rec.Tag, beta)
		}
		if prev.Commit != commit {
			return fmt.Errorf("stable %s is commit %s, but beta %s was commit %s", rec.Tag, commit, beta, prev.Commit)
		}
	}

	// Map assets to rules: exactly one per rule, N must be the tag's.
	var plan []plannedAsset
	for i := range src.Assets {
		rule := &src.Assets[i]
		var hits []plannedAsset
		for _, a := range rel.Assets {
			if strings.Contains(a.Name, "-unsigned") {
				continue // never imported, whatever the rules say
			}
			ver, an, ok := rule.match(a.Name)
			if !ok {
				continue
			}
			if an != strconv.FormatInt(n, 10) {
				return fmt.Errorf("asset %s has build %s, tag %s says %d", a.Name, an, rec.Tag, n)
			}
			hits = append(hits, plannedAsset{rule: rule, asset: a, ver: ver, sha: sums[a.Name]})
		}
		if len(hits) != 1 {
			return fmt.Errorf("rule %s matched %d assets, want 1", rule.Name, len(hits))
		}
		plan = append(plan, hits[0])
	}

	// Download and verify everything; nothing touches the store yet.
	notes := truncateUTF8(strings.TrimSpace(rel.Body), maxNotes)
	by := "github:" + src.Repo + "@" + rec.Tag
	now := time.Now().UTC().Truncate(time.Second)
	var rels []Release
	var files []string
	var signed [][]string
	defer func() {
		for _, f := range files {
			os.Remove(f)
		}
	}()
	for _, p := range plan {
		file, size, sig, err := im.fetchAndVerify(ctx, src, p, san, commit)
		if err != nil {
			return fmt.Errorf("%s: %w", p.asset.Name, err)
		}
		files = append(files, file)
		signed = append(signed, sig)
		r := Release{
			Package: p.rule.Package, Platform: p.rule.Platform, Version: p.ver, Build: n, Kind: p.rule.Kind,
			Filename: p.asset.Name, SHA256: p.sha, Size: size, Notes: notes, ReleasedAt: now, PublishedBy: by,
		}
		if !reVersion.MatchString(r.Version) || !reFilename.MatchString(r.Filename) {
			return fmt.Errorf("%s: bad version or filename", p.asset.Name)
		}
		rels = append(rels, r)
	}

	// Publish all or nothing: a reused build number (409) is caught before
	// any blob is stored, and PutReleases re-checks under the lock.
	if err := im.Store.CheckReleases(rels); err != nil {
		return err
	}
	for i, f := range files {
		if err := im.ingest(f, rels[i]); err != nil {
			return fmt.Errorf("%s: %w", rels[i].Filename, err)
		}
	}
	created, err := im.Store.PutReleases(rels)
	if err != nil {
		return err
	}
	for i, r := range rels {
		rec.Releases = append(rec.Releases, ImportedAsset{Asset: r.Filename, Package: r.Package,
			Platform: r.Platform, Version: r.Version, Build: n, SHA256: r.SHA256, Created: created[i], Signed: signed[i]})
		if created[i] {
			im.Log.Info("published", "pkg", r.Package, "platform", r.Platform, "version", r.Version,
				"build", n, "sha256", r.SHA256, "size", r.Size, "by", by)
		}
	}

	chans := []string{"beta"}
	if stable {
		chans = []string{"stable", "beta"}
	}
	for _, r := range rels {
		for _, c := range chans {
			from, moved, err := im.Store.AdvanceChannel(r.Package, c, r.Platform, ChannelEntry{Build: n, At: now, By: by})
			if err != nil {
				return fmt.Errorf("channel %s/%s/%s: %w", r.Package, c, r.Platform, err)
			}
			rec.Channels = append(rec.Channels, ChannelMove{Package: r.Package, Channel: c, Platform: r.Platform, From: from, To: n, Moved: moved})
			if moved {
				im.Signer.Invalidate(r.Package)
				im.Log.Info("channel moved", "pkg", r.Package, "channel", c, "platform", r.Platform, "build", n, "from", from, "by", by)
			}
		}
	}
	return nil
}

// fetchAndVerify downloads one asset to a temp file (the caller removes it)
// and checks its hash, attestation (same commit as SHA256SUMS) and, if the
// rule says so, Authenticode.
func (im *Importer) fetchAndVerify(ctx context.Context, src *ImportSource, p plannedAsset, san, commit string) (string, int64, []string, error) {
	if want := strings.TrimPrefix(p.asset.Digest, "sha256:"); p.asset.Digest != "" && want != p.sha {
		return "", 0, nil, fmt.Errorf("GitHub digest %s differs from %s entry %s", p.asset.Digest, sumsName, p.sha)
	}
	tmp, size, sha, err := im.download(ctx, p.asset)
	if err != nil {
		return "", 0, nil, err
	}
	fail := func(err error) (string, int64, []string, error) {
		os.Remove(tmp)
		return "", 0, nil, err
	}
	if sha != p.sha {
		return fail(fmt.Errorf("sha256 %s, %s says %s", sha, sumsName, p.sha))
	}
	got, err := im.Attest.Verify(ctx, src.Repo, sha, san)
	if err != nil {
		return fail(err)
	}
	if got != commit {
		return fail(fmt.Errorf("attested commit %q differs from %s's %s", got, sumsName, commit))
	}
	var signed []string
	if p.rule.Authenticode {
		pol := im.CodeSign[src.Name()]
		if pol == nil {
			return fail(errors.New("no authenticode policy configured"))
		}
		if p.rule.Kind == "exe" {
			err = verifyPEFile(pol, tmp)
			signed = []string{p.asset.Name}
		} else {
			signed, err = pol.VerifyZip(tmp, filepath.Join(im.Store.dir, "tmp"))
		}
		if err != nil {
			return fail(err)
		}
	}
	return tmp, size, signed, nil
}

func verifyPEFile(pol *CodeSignPolicy, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return pol.VerifyPE(f)
}

func (im *Importer) ingest(path string, r Release) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	got, size, err := im.Store.IngestBlob(f, im.MaxAsset)
	if err != nil {
		return err
	}
	if got != r.SHA256 || size != r.Size {
		return errors.New("file changed between verification and ingest")
	}
	return nil
}

// download streams an asset to a temp file in the store, hashing as it goes.
func (im *Importer) download(ctx context.Context, a ghAsset) (path string, size int64, sha string, err error) {
	if a.Size > im.MaxAsset {
		return "", 0, "", fmt.Errorf("asset is %d bytes, limit %d", a.Size, im.MaxAsset)
	}
	resp, err := im.get(ctx, a.URL, "application/octet-stream")
	if err != nil {
		return "", 0, "", err
	}
	defer resp.Body.Close()
	f, err := os.CreateTemp(filepath.Join(im.Store.dir, "tmp"), "import-*")
	if err != nil {
		return "", 0, "", err
	}
	h := sha256.New()
	size, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, im.MaxAsset+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && size > im.MaxAsset {
		err = fmt.Errorf("download exceeds %d bytes", im.MaxAsset)
	}
	if err == nil && a.Size > 0 && size != a.Size {
		err = fmt.Errorf("downloaded %d bytes, release says %d", size, a.Size)
	}
	if err != nil {
		os.Remove(f.Name())
		return "", 0, "", err
	}
	return f.Name(), size, hex.EncodeToString(h.Sum(nil)), nil
}

func (im *Importer) fetchSmall(ctx context.Context, a ghAsset) ([]byte, string, error) {
	const limit = 1 << 20
	resp, err := im.get(ctx, a.URL, "application/octet-stream")
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, "", err
	}
	if len(b) > limit {
		return nil, "", errors.New("too large")
	}
	h := sha256.Sum256(b)
	return b, hex.EncodeToString(h[:]), nil
}

func (im *Importer) release(ctx context.Context, repo, tag string) (*ghRelease, error) {
	base := im.APIBase
	if base == "" {
		base = "https://api.github.com"
	}
	resp, err := im.get(ctx, base+"/repos/"+repo+"/releases/tags/"+tag, "application/vnd.github+json")
	if err != nil {
		return nil, fmt.Errorf("release %s: %w", tag, err)
	}
	defer resp.Body.Close()
	var rel ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rel); err != nil {
		return nil, fmt.Errorf("release %s: %w", tag, err)
	}
	return &rel, nil
}

func (im *Importer) get(ctx context.Context, url, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "molt-server")
	resp, err := httpClient(im.HTTP).Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: HTTP %d", redactQuery(url), resp.StatusCode)
	}
	return resp, nil
}

func parseTag(tag string) (n int64, stable bool, ok bool) {
	m := reTag.FindStringSubmatch(tag)
	if m == nil {
		return 0, false, false
	}
	stable = m[2] != ""
	n, err := strconv.ParseInt(m[1]+m[2], 10, 64)
	return n, stable, err == nil
}

// parseSums reads sha256sum output: "<hex>  <name>" or "<hex> *<name>".
func parseSums(b []byte) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for line := 1; sc.Scan(); line++ {
		t := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(t) == "" {
			continue
		}
		sha, name, ok := strings.Cut(t, " ")
		name = strings.TrimPrefix(strings.TrimPrefix(name, " "), "*")
		sha = strings.ToLower(sha)
		if !ok || !reSHA.MatchString(sha) || name == "" || strings.ContainsAny(name, "/\\") {
			return nil, fmt.Errorf("line %d: malformed", line)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("line %d: %s listed twice", line, name)
		}
		out[name] = sha
	}
	if len(out) == 0 {
		return nil, errors.New("empty")
	}
	return out, sc.Err()
}

func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// --- import records ---

func (s *Store) importPath(source, tag string) string {
	return filepath.Join(s.dir, "imports", source, tag+".json")
}

func (s *Store) getImport(source, tag string) (ImportRecord, error) {
	var r ImportRecord
	return r, readJSON(s.importPath(source, tag), &r)
}

func (s *Store) putImport(r ImportRecord) error {
	return writeJSON(s.importPath(r.Source, r.Tag), r)
}

// ListImports returns the latest record per tag, newest first.
func (s *Store) ListImports(source string) ([]ImportRecord, error) {
	paths, err := filepath.Glob(filepath.Join(s.dir, "imports", source, "*.json"))
	if err != nil {
		return nil, err
	}
	out := []ImportRecord{}
	for _, p := range paths {
		var r ImportRecord
		if err := readJSON(p, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started.After(out[j].Started) })
	return out, nil
}
