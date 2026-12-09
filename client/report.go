package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Report is a failure report sent to the Molt server: an update
// that rolled back or failed, or an app crash or guard event. Reports carry
// no IP address; the home directory, user name and IP addresses are
// redacted before they leave the machine, and no machine identifier is
// sent unless Client.SendInstallID is set.
type Report struct {
	Source      string    `json:"source"`  // "app", "molt-swap" or "molt-setup"
	Outcome     string    `json:"outcome"` // rolled-back, failed, installed-unconfirmed, crash, guard, ...
	Reason      string    `json:"reason,omitempty"`
	FromBuild   int64     `json:"fromBuild,omitempty"`
	ToBuild     int64     `json:"toBuild,omitempty"`
	SwapVersion string    `json:"swapVersion,omitempty"`
	OSVersion   string    `json:"osVersion,omitempty"`
	Log         string    `json:"log,omitempty"` // tail; trimmed to the last 60 KB
	At          time.Time `json:"at"`

	// Filled by Report from the Client.
	Platform   string `json:"platform"`
	AppVersion string `json:"appVersion,omitempty"`
	InstallID  string `json:"installId,omitempty"`
}

const (
	maxReportLog    = 60 << 10
	maxPending      = 20
	pendingMaxAge   = 30 * 24 * time.Hour
	reportSendLimit = 5 * time.Second
)

var (
	reIPv4 = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	// IPv6: four or more colon-separated hex groups, or any "::" form.
	reIPv6         = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b|(?i)\b(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?\b|::(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4}\b`)
	reDigitsColons = regexp.MustCompile(`^[0-9:]+$`)
)

// stateRoot is <UserCacheDir>/molt unless Client.StateDir is set.
func (c *Client) stateRoot() (string, error) {
	if c.StateDir != "" {
		return c.StateDir, nil
	}
	d, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "molt"), nil
}

func (c *Client) pendingDir() (string, error) {
	root, err := c.stateRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, c.Package, "pending-reports"), nil
}

// InstallID returns this machine's random install id (a UUID in
// <state>/install-id), creating it on first use. It lets reports from one
// machine be grouped without identifying it.
func (c *Client) InstallID() (string, error) {
	root, err := c.stateRoot()
	if err != nil {
		return "", err
	}
	p := filepath.Join(root, "install-id")
	if b, err := os.ReadFile(p); err == nil {
		if id := strings.TrimSpace(string(b)); reUUID.MatchString(id) {
			return id, nil
		}
	}
	var u [16]byte
	if _, err := rand.Read(u[:]); err != nil {
		return "", err
	}
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	h := hex.EncodeToString(u[:])
	id := h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	return id, os.WriteFile(p, []byte(id+"\n"), 0o600)
}

var reUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Redact replaces the home directory with ~, the user name with <user>
// and IPv4 and IPv6 addresses with <ip>.
func Redact(s string) string {
	if home, err := os.UserHomeDir(); err == nil && len(home) > 3 {
		s = strings.ReplaceAll(s, home, "~")
		if runtime.GOOS == "windows" {
			s = strings.ReplaceAll(s, strings.ReplaceAll(home, `\`, `/`), "~")
		}
	}
	if u, err := user.Current(); err == nil {
		name := u.Username
		if i := strings.LastIndexAny(name, `\/`); i >= 0 {
			name = name[i+1:]
		}
		if len(name) >= 3 {
			s = strings.ReplaceAll(s, name, "<user>")
		}
	}
	s = reIPv4.ReplaceAllString(s, "<ip>")
	return reIPv6.ReplaceAllStringFunc(s, func(m string) string {
		if reDigitsColons.MatchString(m) && !strings.Contains(m, "::") {
			return m // a time like 12:30:45:01, not an address
		}
		return "<ip>"
	})
}

// Report queues r and then tries to send every pending report, waiting at
// most 5 s. A report that cannot be sent now (offline, server busy) stays
// queued for the next Report or FlushReports call; an error is returned
// only if r could not even be queued.
func (c *Client) Report(ctx context.Context, r Report) error {
	if r.Source == "" || r.Outcome == "" {
		return errors.New("report needs Source and Outcome")
	}
	if err := c.queuePrepared(r); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, reportSendLimit)
	defer cancel()
	c.FlushReports(ctx)
	return nil
}

func (c *Client) queue(r Report) error {
	dir, err := c.pendingDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	var rnd [4]byte
	rand.Read(rnd[:])
	name := fmt.Sprintf("%d-%s.json", r.At.UnixNano(), hex.EncodeToString(rnd[:]))
	tmp := filepath.Join(dir, "."+name)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	// Bound the queue: keep the newest maxPending.
	files := pendingFiles(dir)
	for len(files) > maxPending {
		os.Remove(files[0])
		files = files[1:]
	}
	return nil
}

func pendingFiles(dir string) []string {
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	sort.Strings(files) // names start with the timestamp
	return files
}

// FlushReports sends queued reports, oldest first, until ctx ends or the
// server asks to back off. Sent and permanently rejected (4xx) reports are
// removed; others stay queued. Reports older than 30 days are dropped.
func (c *Client) FlushReports(ctx context.Context) error {
	dir, err := c.pendingDir()
	if err != nil {
		return err
	}
	for _, f := range pendingFiles(dir) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if st, err := os.Stat(f); err == nil && c.now().Sub(st.ModTime()) > pendingMaxAge {
			os.Remove(f)
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		code, err := c.sendReport(ctx, b)
		switch {
		case err != nil:
			return err // offline or timed out: try again later
		case code == http.StatusAccepted || (code >= 400 && code < 500 && code != http.StatusTooManyRequests):
			os.Remove(f)
		default: // 429 or 5xx
			return fmt.Errorf("report upload: HTTP %d", code)
		}
	}
	return nil
}

func (c *Client) sendReport(ctx context.Context, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base()+"/v1/reports/"+c.Package, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Client", c.UserAgent())
	resp, err := c.http().Do(req)
	if err != nil {
		return 0, err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	return resp.StatusCode, nil
}

// failureReport builds the report for a molt-swap outcome that was not a
// clean update (rolled-back or failed), or returns nil if there is none or
// it was already taken. It reads only files every molt-swap version writes
// (last-update.json, molt-swap.log), so it needs no molt-swap change.
func (c *Client) failureReport(cache string, r *Result) (*Report, string) {
	if r == nil || r.Outcome == "updated" || r.Outcome == "" {
		return nil, ""
	}
	marker := filepath.Join(cache, "last-update.reported")
	stamp := r.At.UTC().Format(time.RFC3339Nano)
	if b, err := os.ReadFile(marker); err == nil && strings.TrimSpace(string(b)) == stamp {
		return nil, ""
	}
	return &Report{Source: SwapPackage, Outcome: r.Outcome, Reason: r.Reason, FromBuild: r.FromBuild,
		ToBuild: r.ToBuild, At: r.At, Log: lastSwapRun(filepath.Join(cache, "molt-swap.log"))}, marker + "\x00" + stamp
}

func markTaken(m string) {
	if marker, stamp, ok := strings.Cut(m, "\x00"); ok {
		os.WriteFile(marker, []byte(stamp+"\n"), 0o600)
	}
}

// reportSwapResult queues the failure report without asking (AutoReports).
func (c *Client) reportSwapResult(cache string, r *Result) {
	rep, m := c.failureReport(cache, r)
	if rep != nil && c.queuePrepared(*rep) == nil {
		markTaken(m)
	}
}

// TakeFailureReport returns the report for the last update if it rolled
// back or failed and has not been taken yet, WITHOUT sending it: the app
// can ask the user and then send it with Report. Each failure is returned
// once (declining counts). Reason and Log are already redacted; nil means
// there is nothing to report. Call it before LastResult, which deletes
// last-update.json.
func (c *Client) TakeFailureReport(opts ApplyOptions) (*Report, error) {
	cache, err := c.CacheDir(opts)
	if err != nil {
		return nil, err
	}
	r, err := readResult(filepath.Join(cache, "last-update.json"))
	if err != nil {
		return nil, err
	}
	rep, m := c.failureReport(cache, r)
	if rep == nil {
		return nil, nil
	}
	markTaken(m)
	rep.Reason = Redact(rep.Reason)
	rep.Log = strings.ToValidUTF8(Redact(rep.Log), "?")
	return rep, nil
}

// lastSwapRun returns the log of the most recent molt-swap run: from its
// last "starting" line to the end, at most the last 60 KB.
func lastSwapRun(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return ""
	}
	off := st.Size() - maxReportLog
	if off < 0 {
		off = 0
	}
	b := make([]byte, st.Size()-off)
	if _, err := f.ReadAt(b, off); err != nil && !errors.Is(err, io.EOF) {
		return ""
	}
	s := string(b)
	if i := strings.LastIndex(s, "starting:"); i >= 0 {
		s = s[strings.LastIndexByte(s[:i], '\n')+1:]
	}
	return s
}

// queuePrepared fills the client fields, redacts and queues r.
func (c *Client) queuePrepared(r Report) error {
	r.Platform = c.platform()
	r.AppVersion = c.Version
	if r.At.IsZero() {
		r.At = c.now().UTC()
	}
	if c.SendInstallID {
		if id, err := c.InstallID(); err == nil {
			r.InstallID = id
		}
	}
	r.Reason = Redact(r.Reason)
	if len(r.Log) > maxReportLog {
		r.Log = r.Log[len(r.Log)-maxReportLog:]
	}
	r.Log = strings.ToValidUTF8(Redact(r.Log), "?")
	return c.queue(r)
}

// flushInBackground sends pending reports without delaying the caller.
func (c *Client) flushInBackground() {
	if c.BaseURL == "" {
		return
	}
	dir, err := c.pendingDir()
	if err != nil || len(pendingFiles(dir)) == 0 {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), reportSendLimit)
		defer cancel()
		c.FlushReports(ctx)
	}()
}
