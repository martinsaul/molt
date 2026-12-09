package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxNotes = 16 << 10

// Server wires the store, signer and auth into two handlers: Public (served
// to the internet: read-only) and Admin (internal only: everything Public
// does plus publish and channel moves). They are separate listeners so a
// proxy misroute can never expose the write API.
type Server struct {
	Store     *Store
	Signer    *Signer
	Auth      *JWTVerifier
	ACL       ACL
	MaxUpload int64
	Log       *slog.Logger
	Import    *Importer // nil: GitHub import disabled
	Reports   *Reports  // nil: failure reports disabled

	statsMu sync.Mutex
	stats   map[string]int64 // X-Client -> manifest fetches
}

func (s *Server) Public() http.Handler {
	mux := http.NewServeMux()
	s.routePublic(mux)
	return s.logged("public", mux)
}

func (s *Server) Admin() http.Handler {
	mux := http.NewServeMux()
	s.routePublic(mux)
	mux.HandleFunc("POST /v1/releases/{pkg}", s.authed(s.publish))
	mux.HandleFunc("PUT /v1/channels/{pkg}/{channel}/{platform}", s.authed(s.setChannel))
	mux.HandleFunc("GET /v1/packages/{pkg}", s.packageInfo)
	mux.HandleFunc("GET /v1/stats", s.statsHandler)
	mux.HandleFunc("POST /v1/import/{pkg}", s.authed(s.startImport))
	mux.HandleFunc("GET /v1/imports/{pkg}", s.listImports)
	mux.HandleFunc("GET /v1/reports/{pkg}", s.authed(s.listReports))
	mux.HandleFunc("GET /v1/reports/{pkg}/{id}", s.authed(s.getReport))
	return s.logged("admin", mux)
}

// WriteHandler serves the internet-facing write listener: the GitHub
// webhook (h may be nil) and failure-report uploads, with request logging.
func (s *Server) WriteHandler(h *Hook) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		io.WriteString(w, "ok\n")
	})
	if h != nil {
		mux.HandleFunc("POST /v1/hooks/github/{source}", h.serve)
	}
	if s.Reports != nil {
		mux.HandleFunc("POST /v1/reports/{pkg}", s.Reports.post)
	}
	return s.logged("write", mux)
}

func (s *Server) routePublic(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /v1/keys", s.keys)
	mux.HandleFunc("GET /v1/manifest/{pkg}/{channel}/{platform}", s.channelManifest)
	mux.HandleFunc("GET /v1/release/{pkg}/{platform}/{build}", s.releaseManifest)
	mux.HandleFunc("GET /v1/latest/{pkg}/{channel}/{platform}", s.latest)
	mux.HandleFunc("GET /v1/blobs/{sha}", s.blob)
	mux.HandleFunc("GET /v1/blobs/{sha}/{name}", s.blob)
}

// --- public ---

func (s *Server) keys(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSONResp(w, http.StatusOK, s.Signer.PublicKeys())
}

// resolve finds the release a channel points at, validating path params.
func (s *Server) resolve(r *http.Request) (Release, ChannelEntry, error) {
	pkg, channel, platform := r.PathValue("pkg"), r.PathValue("channel"), r.PathValue("platform")
	if !reName.MatchString(pkg) || !reName.MatchString(channel) || !rePlatform.MatchString(platform) {
		return Release{}, ChannelEntry{}, errNotFound
	}
	ch, err := s.Store.GetChannel(pkg, channel, platform)
	if err != nil {
		return Release{}, ChannelEntry{}, err
	}
	rel, err := s.Store.GetRelease(pkg, platform, ch.Current.Build)
	return rel, ch.Current, err
}

func (s *Server) channelManifest(w http.ResponseWriter, r *http.Request) {
	s.count(r)
	rel, cur, err := s.resolve(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	key := rel.Package + "/" + r.PathValue("channel") + "/" + rel.Platform
	body, err := s.Signer.Manifest(key, r.PathValue("channel"), rel, cur.MinSupportedBuild)
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=60")
	writeRaw(w, body)
}

// releaseManifest serves a build-pinned manifest, used for rollback payloads.
// Only builds that some channel has pointed at are visible publicly, so a
// published-but-unpromoted build does not leak.
func (s *Server) releaseManifest(w http.ResponseWriter, r *http.Request) {
	pkg, platform := r.PathValue("pkg"), r.PathValue("platform")
	build, err := strconv.ParseInt(r.PathValue("build"), 10, 64)
	if err != nil || !reName.MatchString(pkg) || !rePlatform.MatchString(platform) {
		s.fail(w, errNotFound)
		return
	}
	if ok, err := s.everPromoted(pkg, platform, build); err != nil || !ok {
		s.fail(w, errors.Join(errNotFound, err))
		return
	}
	rel, err := s.Store.GetRelease(pkg, platform, build)
	if err != nil {
		s.fail(w, err)
		return
	}
	body, err := s.Signer.Manifest(fmt.Sprintf("%s//%s/%d", pkg, platform, build), "", rel, 0)
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeRaw(w, body)
}

func (s *Server) everPromoted(pkg, platform string, build int64) (bool, error) {
	chans, err := s.Store.ListChannels(pkg)
	if err != nil {
		return false, err
	}
	for key, ch := range chans {
		if !strings.HasSuffix(key, "/"+platform) {
			continue
		}
		for _, e := range ch.History {
			if e.Build == build {
				return true, nil
			}
		}
	}
	return false, nil
}

// latest redirects to the current payload: a stable "download MyApp" link.
func (s *Server) latest(w http.ResponseWriter, r *http.Request) {
	rel, _, err := s.resolve(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=60")
	http.Redirect(w, r, "/v1/blobs/"+rel.SHA256+"/"+rel.Filename, http.StatusFound)
}

func (s *Server) blob(w http.ResponseWriter, r *http.Request) {
	sha := r.PathValue("sha")
	if !reSHA.MatchString(sha) {
		s.fail(w, errNotFound)
		return
	}
	f, err := os.Open(s.Store.BlobPath(sha))
	if err != nil {
		s.fail(w, errNotFound)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		s.fail(w, err)
		return
	}
	name := r.PathValue("name")
	if !reFilename.MatchString(name) {
		name = sha
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("ETag", `"`+sha+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, "", st.ModTime(), f)
}

// --- admin ---

func (s *Server) authed(next func(http.ResponseWriter, *http.Request, Principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			httpError(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		p, err := s.Auth.Verify(r.Context(), strings.TrimSpace(tok))
		if err != nil {
			s.Log.Warn("auth rejected", "err", err)
			if errors.Is(err, errUnauthorized) {
				httpError(w, http.StatusUnauthorized, "invalid token")
			} else {
				httpError(w, http.StatusServiceUnavailable, "cannot verify token")
			}
			return
		}
		if pkg := r.PathValue("pkg"); !reName.MatchString(pkg) || !s.ACL.Allowed(p.Sub, pkg) {
			s.Log.Warn("acl denied", "sub", p.Sub, "name", p.Name, "pkg", pkg)
			httpError(w, http.StatusForbidden, "not allowed for package "+pkg)
			return
		}
		next(w, r, p)
	}
}

// publish: POST /v1/releases/{pkg}, multipart fields platform, version, build,
// kind, notes?, sha256?, filename?, and the file part "file".
func (s *Server) publish(w http.ResponseWriter, r *http.Request, who Principal) {
	pkg := r.PathValue("pkg")
	r.Body = http.MaxBytesReader(w, r.Body, s.MaxUpload+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		httpError(w, http.StatusBadRequest, "want multipart/form-data")
		return
	}
	fields := map[string]string{}
	var sha, partName string
	var size int64
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			httpError(w, http.StatusBadRequest, "multipart: "+err.Error())
			return
		}
		if part.FormName() == "file" {
			if sha != "" {
				httpError(w, http.StatusBadRequest, "more than one file part")
				return
			}
			partName = part.FileName()
			if sha, size, err = s.Store.IngestBlob(part, s.MaxUpload); err != nil {
				httpError(w, http.StatusBadRequest, "upload: "+err.Error())
				return
			}
			continue
		}
		v, err := readField(part)
		if err != nil {
			httpError(w, http.StatusBadRequest, err.Error())
			return
		}
		fields[part.FormName()] = v
	}
	if sha == "" {
		httpError(w, http.StatusBadRequest, "missing file part")
		return
	}
	if want := strings.ToLower(fields["sha256"]); want != "" && want != sha {
		httpError(w, http.StatusBadRequest, fmt.Sprintf("sha256 mismatch: got %s, you said %s", sha, want))
		return
	}
	build, err := strconv.ParseInt(fields["build"], 10, 64)
	rel := Release{
		Package: pkg, Platform: fields["platform"], Version: fields["version"], Build: build,
		Kind: fields["kind"], Notes: fields["notes"], SHA256: sha, Size: size,
		ReleasedAt: time.Now().UTC().Truncate(time.Second), PublishedBy: who.Sub,
	}
	rel.Filename = fields["filename"]
	if rel.Filename == "" {
		rel.Filename = filepath.Base(partName)
	}
	switch {
	case err != nil || build <= 0:
		httpError(w, http.StatusBadRequest, "build must be a positive integer")
		return
	case !rePlatform.MatchString(rel.Platform):
		httpError(w, http.StatusBadRequest, "bad platform (want e.g. linux-amd64)")
		return
	case !reVersion.MatchString(rel.Version):
		httpError(w, http.StatusBadRequest, "bad version")
		return
	case !kinds[rel.Kind]:
		httpError(w, http.StatusBadRequest, "kind must be zip, deb, exe or bin")
		return
	case !reFilename.MatchString(rel.Filename):
		httpError(w, http.StatusBadRequest, "bad or missing filename")
		return
	case len(rel.Notes) > maxNotes:
		httpError(w, http.StatusBadRequest, "notes too long")
		return
	}
	saved, created, err := s.Store.PutRelease(rel)
	if err != nil {
		s.fail(w, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
		s.Log.Info("published", "pkg", pkg, "platform", rel.Platform, "version", rel.Version,
			"build", rel.Build, "sha256", sha, "size", size, "by", who.Sub, "byName", who.Name)
	}
	writeJSONResp(w, status, map[string]any{"release": saved, "url": s.Signer.BlobURL(saved), "created": created})
}

func readField(p *multipart.Part) (string, error) {
	b, err := io.ReadAll(io.LimitReader(p, maxNotes+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxNotes {
		return "", fmt.Errorf("field %s too long", p.FormName())
	}
	return strings.TrimSpace(string(b)), nil
}

func (s *Server) setChannel(w http.ResponseWriter, r *http.Request, who Principal) {
	pkg, channel, platform := r.PathValue("pkg"), r.PathValue("channel"), r.PathValue("platform")
	if !reName.MatchString(channel) || !rePlatform.MatchString(platform) {
		httpError(w, http.StatusBadRequest, "bad channel or platform")
		return
	}
	var req struct {
		Build             int64 `json:"build"`
		MinSupportedBuild int64 `json:"minSupportedBuild"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		httpError(w, http.StatusBadRequest, "json: "+err.Error())
		return
	}
	if req.Build <= 0 || req.MinSupportedBuild < 0 || req.MinSupportedBuild > req.Build {
		httpError(w, http.StatusBadRequest, "need build > 0 and 0 <= minSupportedBuild <= build")
		return
	}
	ch, err := s.Store.SetChannel(pkg, channel, platform, ChannelEntry{
		Build: req.Build, MinSupportedBuild: req.MinSupportedBuild, At: time.Now().UTC().Truncate(time.Second), By: who.Sub,
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Signer.Invalidate(pkg)
	s.Log.Info("channel moved", "pkg", pkg, "channel", channel, "platform", platform,
		"build", req.Build, "minSupportedBuild", req.MinSupportedBuild, "by", who.Sub, "byName", who.Name)
	writeJSONResp(w, http.StatusOK, ch)
}

// startImport: POST /v1/import/{source} {"tag": "b140"}. Re-runs the import
// of a release (recovery for a missed or failed webhook); idempotent.
func (s *Server) startImport(w http.ResponseWriter, r *http.Request, who Principal) {
	source := r.PathValue("pkg")
	if s.Import == nil || s.Import.Config.Sources[source] == nil {
		s.fail(w, errNotFound)
		return
	}
	for _, pkg := range s.Import.Config.Sources[source].Packages() {
		if !s.ACL.Allowed(who.Sub, pkg) {
			httpError(w, http.StatusForbidden, "not allowed for package "+pkg)
			return
		}
	}
	var req struct {
		Tag string `json:"tag"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		httpError(w, http.StatusBadRequest, "json: "+err.Error())
		return
	}
	if !reTag.MatchString(req.Tag) {
		httpError(w, http.StatusBadRequest, "tag must be b<N>0 or b<N>1-stable")
		return
	}
	rec, err := s.Import.Start(source, req.Tag, "admin:"+who.Sub, "")
	if errors.Is(err, errBusy) {
		httpError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Log.Info("import requested", "source", source, "tag", req.Tag, "by", who.Sub, "byName", who.Name)
	writeJSONResp(w, http.StatusAccepted, rec)
}

func (s *Server) listImports(w http.ResponseWriter, r *http.Request) {
	source := r.PathValue("pkg")
	if s.Import == nil || s.Import.Config.Sources[source] == nil {
		s.fail(w, errNotFound)
		return
	}
	recs, err := s.Store.ListImports(source)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSONResp(w, http.StatusOK, recs)
}

func (s *Server) packageInfo(w http.ResponseWriter, r *http.Request) {
	pkg := r.PathValue("pkg")
	if !reName.MatchString(pkg) {
		s.fail(w, errNotFound)
		return
	}
	rels, err := s.Store.ListReleases(pkg)
	if err != nil {
		s.fail(w, err)
		return
	}
	chans, err := s.Store.ListChannels(pkg)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]any{"releases": rels, "channels": chans})
}

func (s *Server) statsHandler(w http.ResponseWriter, r *http.Request) {
	s.statsMu.Lock()
	type row struct {
		Client string `json:"client"`
		Checks int64  `json:"checks"`
	}
	rows := make([]row, 0, len(s.stats))
	for k, v := range s.stats {
		rows = append(rows, row{k, v})
	}
	s.statsMu.Unlock()
	sort.Slice(rows, func(i, j int) bool { return rows[i].Checks > rows[j].Checks })
	writeJSONResp(w, http.StatusOK, rows)
}

// count tallies manifest checks per X-Client (no IPs are stored). Counters
// are in-memory and reset on restart; they are an adoption signal, not audit.
func (s *Server) count(r *http.Request) {
	c := sanitizeClient(r.Header.Get("X-Client"))
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	if s.stats == nil {
		s.stats = map[string]int64{}
	}
	if _, ok := s.stats[c]; !ok && len(s.stats) >= 10000 {
		c = "(overflow)"
	}
	s.stats[c]++
}

func sanitizeClient(s string) string {
	if len(s) > 96 {
		s = s[:96]
	}
	ok := strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, s)
	if ok == "" {
		return "(none)"
	}
	return ok
}

// --- plumbing ---

func (s *Server) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errNotFound):
		httpError(w, http.StatusNotFound, "not found")
	case errors.Is(err, errConflict):
		httpError(w, http.StatusConflict, err.Error())
	default:
		s.Log.Error("internal error", "err", err)
		httpError(w, http.StatusInternalServerError, "internal error")
	}
}

func httpError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSONResp(w, code, map[string]string{"error": msg})
}

func writeJSONResp(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeRaw(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	w.code = code
	w.ResponseWriter.WriteHeader(code)
}

func (s *Server) logged(listener string, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		h.ServeHTTP(sw, r)
		if r.URL.Path == "/healthz" {
			return
		}
		s.Log.Info("req", "l", listener, "m", r.Method, "p", r.URL.Path, "s", sw.code,
			"ms", time.Since(start).Milliseconds(), "client", sanitizeClient(r.Header.Get("X-Client")))
	})
}
