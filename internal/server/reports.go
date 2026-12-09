package server

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Failure reports: molt-swap, molt-setup and apps upload a short
// report when an update rolls back or fails, or the app crashes. The public
// write is POST /v1/reports/{pkg} on the internet-facing write listener;
// reading is admin-only. Reports never carry an IP: the server does not
// store the sender's, and IP addresses inside free text are masked.
//
//	reports/<pkg>/<YYYY-MM-DD>.jsonl   one report per line, kept RetainDays

const (
	maxReportBody = 96 << 10
	maxReportLog  = 64 << 10
)

var (
	reSource       = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	reOutcome      = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	reInstall      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reShort        = regexp.MustCompile(`^[\x20-\x7e]{0,128}$`)
	reIPv4         = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	reDigitsColons = regexp.MustCompile(`^[0-9:]+$`)
	// IPv6: at least three colon-separated hex groups, or any "::" form.
	reIPv6 = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b|(?i)\b(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?\b|::(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4}\b`)
)

// Report is one uploaded failure report.
type Report struct {
	ID          string    `json:"id"`
	ReceivedAt  time.Time `json:"receivedAt"`
	Package     string    `json:"package"`
	Platform    string    `json:"platform"`
	Source      string    `json:"source"`  // molt-swap | molt-setup | app
	Outcome     string    `json:"outcome"` // rolled-back | failed | installed-unconfirmed | crash | guard | ...
	Reason      string    `json:"reason,omitempty"`
	FromBuild   int64     `json:"fromBuild,omitempty"`
	ToBuild     int64     `json:"toBuild,omitempty"`
	AppVersion  string    `json:"appVersion,omitempty"`
	SwapVersion string    `json:"swapVersion,omitempty"`
	OSVersion   string    `json:"osVersion,omitempty"`
	InstallID   string    `json:"installId,omitempty"`
	At          time.Time `json:"at,omitempty"` // when it happened, client clock
	Log         string    `json:"log,omitempty"`
}

// Reports stores and rate-limits failure reports.
type Reports struct {
	Dir        string
	Store      *Store     // to check that the package and platform exist
	PerIPHour  int        // default 20
	PerPkgDay  int        // default 2000
	RetainDays int        // default 30
	ClientIP   *ClientIPs // how to find the sender behind a proxy (rate limits)
	Log        *slog.Logger

	mu     sync.Mutex
	perIP  map[string][]time.Time
	perPkg map[string]int // "<pkg>/<date>" -> count
}

func (rp *Reports) limits() (int, int, int) {
	ip, pkg, keep := rp.PerIPHour, rp.PerPkgDay, rp.RetainDays
	if ip == 0 {
		ip = 20
	}
	if pkg == 0 {
		pkg = 2000
	}
	if keep == 0 {
		keep = 30
	}
	return ip, pkg, keep
}

// allow applies the per-IP hourly and per-package daily caps. The IP is
// only held in memory for the rate limit, never written.
func (rp *Reports) allow(ip, pkg string, now time.Time) error {
	perIP, perPkg, _ := rp.limits()
	rp.mu.Lock()
	defer rp.mu.Unlock()
	if rp.perIP == nil {
		rp.perIP, rp.perPkg = map[string][]time.Time{}, map[string]int{}
	}
	cut := now.Add(-time.Hour)
	hits := rp.perIP[ip][:0]
	for _, t := range rp.perIP[ip] {
		if t.After(cut) {
			hits = append(hits, t)
		}
	}
	if len(hits) >= perIP {
		rp.perIP[ip] = hits
		return errors.New("too many reports from this address")
	}
	day := pkg + "/" + now.Format("2006-01-02")
	if rp.perPkg[day] >= perPkg {
		return errors.New("daily report cap reached for this package")
	}
	rp.perIP[ip] = append(hits, now)
	rp.perPkg[day]++
	if len(rp.perIP) > 50000 { // bound memory; dropping state only relaxes limits
		rp.perIP = map[string][]time.Time{}
	}
	if len(rp.perPkg) > 1000 {
		rp.perPkg = map[string]int{day: rp.perPkg[day]}
	}
	return nil
}

// MaskIPs replaces IPv4 and IPv6 addresses in s with <ip>.
func MaskIPs(s string) string {
	s = reIPv4.ReplaceAllString(s, "<ip>")
	return reIPv6.ReplaceAllStringFunc(s, func(m string) string {
		// Keep times like 12:30:45 and short hex pairs; only mask what has
		// letters or enough groups to be an address.
		if reDigitsColons.MatchString(m) && !strings.Contains(m, "::") {
			return m
		}
		return "<ip>"
	})
}

func (rp *Reports) validate(r *Report) error {
	switch {
	case !rePlatform.MatchString(r.Platform):
		return errors.New("bad platform")
	case !reSource.MatchString(r.Source):
		return errors.New("bad source")
	case !reOutcome.MatchString(r.Outcome):
		return errors.New("bad outcome")
	case r.InstallID != "" && !reInstall.MatchString(r.InstallID):
		return errors.New("installId must be a lowercase UUID")
	case !reShort.MatchString(r.AppVersion), !reShort.MatchString(r.SwapVersion), !reShort.MatchString(r.OSVersion):
		return errors.New("version fields must be short printable ASCII")
	case len(r.Reason) > 4096:
		return errors.New("reason too long")
	case len(r.Log) > maxReportLog:
		return errors.New("log too long (64 KB max)")
	case r.FromBuild < 0 || r.ToBuild < 0:
		return errors.New("bad build")
	}
	return nil
}

// post: POST /v1/reports/{pkg}. Returns 202 with the report id.
func (rp *Reports) post(w http.ResponseWriter, r *http.Request) {
	pkg := r.PathValue("pkg")
	if !reName.MatchString(pkg) {
		httpError(w, http.StatusNotFound, "not found")
		return
	}
	var rep Report
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxReportBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			httpError(w, http.StatusRequestEntityTooLarge, "report too large (96 KB max)")
			return
		}
		httpError(w, http.StatusBadRequest, "json: "+err.Error())
		return
	}
	if err := rp.validate(&rep); err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Only packages and platforms this server actually ships.
	if ok, err := rp.known(pkg, rep.Platform); err != nil || !ok {
		httpError(w, http.StatusNotFound, "unknown package or platform")
		return
	}
	now := time.Now().UTC()
	if err := rp.allow(rp.ClientIP.Of(r), pkg, now); err != nil {
		w.Header().Set("Retry-After", "3600")
		httpError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	var id [8]byte
	rand.Read(id[:])
	rep.ID = now.Format("20060102") + "-" + hex.EncodeToString(id[:])
	rep.ReceivedAt = now.Truncate(time.Second)
	rep.Package = pkg
	rep.Reason = MaskIPs(strings.ToValidUTF8(rep.Reason, "?"))
	rep.Log = MaskIPs(strings.ToValidUTF8(rep.Log, "?"))
	if err := rp.append(rep); err != nil {
		rp.Log.Error("report store", "err", err)
		httpError(w, http.StatusInternalServerError, "internal error")
		return
	}
	rp.Log.Info("report received", "id", rep.ID, "pkg", pkg, "platform", rep.Platform, "source", rep.Source,
		"outcome", rep.Outcome, "from", rep.FromBuild, "to", rep.ToBuild, "installId", rep.InstallID)
	writeJSONResp(w, http.StatusAccepted, map[string]string{"id": rep.ID})
}

func (rp *Reports) known(pkg, platform string) (bool, error) {
	rels, err := rp.Store.ListReleases(pkg)
	if err != nil {
		return false, err
	}
	for _, r := range rels {
		if r.Platform == platform {
			return true, nil
		}
	}
	return false, nil
}

func (rp *Reports) dayPath(pkg, day string) string {
	return filepath.Join(rp.Dir, pkg, day+".jsonl")
}

func (rp *Reports) append(rep Report) error {
	b, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	p := rp.dayPath(rep.Package, rep.ReceivedAt.Format("2006-01-02"))
	rp.mu.Lock()
	defer rp.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ReportQuery filters List. Zero values mean "any".
type ReportQuery struct {
	Since     time.Time
	Outcome   string
	InstallID string
	Limit     int // default 200, max 2000
}

// List returns matching reports, newest first, without their logs.
func (rp *Reports) List(pkg string, q ReportQuery) ([]Report, error) {
	if q.Limit <= 0 || q.Limit > 2000 {
		q.Limit = 200
	}
	files, err := filepath.Glob(filepath.Join(rp.Dir, pkg, "*.jsonl"))
	if err != nil {
		return nil, err
	}
	sort.Sort(sort.Reverse(sort.StringSlice(files)))
	out := []Report{}
	for _, f := range files {
		day, _ := time.Parse("2006-01-02", strings.TrimSuffix(filepath.Base(f), ".jsonl"))
		if !q.Since.IsZero() && day.Before(q.Since.Truncate(24*time.Hour)) {
			break
		}
		reps, err := readReports(f)
		if err != nil {
			return nil, err
		}
		for i := len(reps) - 1; i >= 0; i-- {
			r := reps[i]
			if (!q.Since.IsZero() && r.ReceivedAt.Before(q.Since)) ||
				(q.Outcome != "" && r.Outcome != q.Outcome) || (q.InstallID != "" && r.InstallID != q.InstallID) {
				continue
			}
			r.Log = ""
			out = append(out, r)
			if len(out) >= q.Limit {
				return out, nil
			}
		}
	}
	return out, nil
}

// Get returns one report with its log.
func (rp *Reports) Get(pkg, id string) (Report, error) {
	if len(id) < 9 || id[8] != '-' {
		return Report{}, errNotFound
	}
	day, err := time.Parse("20060102", id[:8])
	if err != nil {
		return Report{}, errNotFound
	}
	reps, err := readReports(rp.dayPath(pkg, day.Format("2006-01-02")))
	if errors.Is(err, os.ErrNotExist) {
		return Report{}, errNotFound
	}
	if err != nil {
		return Report{}, err
	}
	for _, r := range reps {
		if r.ID == id {
			return r, nil
		}
	}
	return Report{}, errNotFound
}

func readReports(path string) ([]Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Report
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), maxReportBody*2)
	for sc.Scan() {
		var r Report
		if json.Unmarshal(sc.Bytes(), &r) == nil {
			out = append(out, r)
		}
	}
	return out, sc.Err()
}

// Prune deletes day files older than RetainDays.
func (rp *Reports) Prune(now time.Time) (int, error) {
	_, _, keep := rp.limits()
	cut := now.UTC().AddDate(0, 0, -keep).Format("2006-01-02")
	files, err := filepath.Glob(filepath.Join(rp.Dir, "*", "*.jsonl"))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, f := range files {
		if strings.TrimSuffix(filepath.Base(f), ".jsonl") < cut {
			if err := os.Remove(f); err == nil {
				n++
			}
		}
	}
	return n, nil
}

// RunPrune prunes hourly until stop is closed.
func (rp *Reports) RunPrune(stop <-chan struct{}) {
	for {
		if n, err := rp.Prune(time.Now()); err != nil {
			rp.Log.Warn("report prune", "err", err)
		} else if n > 0 {
			rp.Log.Info("reports pruned", "files", n)
		}
		select {
		case <-stop:
			return
		case <-time.After(time.Hour):
		}
	}
}

// --- admin ---

func (s *Server) listReports(w http.ResponseWriter, r *http.Request, _ Principal) {
	if s.Reports == nil {
		s.fail(w, errNotFound)
		return
	}
	q := ReportQuery{Outcome: r.URL.Query().Get("outcome"), InstallID: r.URL.Query().Get("installId")}
	if v := r.URL.Query().Get("since"); v != "" {
		t, err := time.Parse("2006-01-02", v)
		if err != nil {
			if t, err = time.Parse(time.RFC3339, v); err != nil {
				httpError(w, http.StatusBadRequest, "since: want YYYY-MM-DD or RFC 3339")
				return
			}
		}
		q.Since = t
	}
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			httpError(w, http.StatusBadRequest, "bad limit")
			return
		}
		q.Limit = n
	}
	reps, err := s.Reports.List(r.PathValue("pkg"), q)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSONResp(w, http.StatusOK, reps)
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request, _ Principal) {
	if s.Reports == nil {
		s.fail(w, errNotFound)
		return
	}
	rep, err := s.Reports.Get(r.PathValue("pkg"), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSONResp(w, http.StatusOK, rep)
}
