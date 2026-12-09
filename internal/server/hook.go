package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const maxHookBody = 1 << 20

// Hook serves POST /v1/hooks/github/{source} on its own listener, the only
// write path reachable from the internet. Checks: source exists, HMAC-SHA256
// over the body, sender is a GitHub hooks IP (cached list only), event is
// release/published, delivery not seen, tag matches. Then 202 and the import
// runs in the background.
type Hook struct {
	Importer *Importer
	IPs      *GitHubIPs // nil skips the IP check (tests)
	ClientIP *ClientIPs // how to find the sender behind a proxy
	Log      *slog.Logger

	mu   sync.Mutex
	seen map[string]time.Time // X-GitHub-Delivery -> first seen
}

func (h *Hook) serve(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("source")
	src := h.Importer.Config.Sources[name]
	if src == nil {
		httpError(w, http.StatusNotFound, "not found")
		return
	}
	if !src.HookEnabled() {
		httpError(w, http.StatusServiceUnavailable, "webhook not configured")
		return
	}
	ip := h.ClientIP.Of(r)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxHookBody))
	if err != nil {
		httpError(w, http.StatusRequestEntityTooLarge, "body too large")
		return
	}
	// HMAC is the gate. The IP check comes after it and only reads the
	// cached /meta list, so unauthenticated requests never cause outbound
	// calls or spend the GitHub API quota the importer needs.
	if !validSignature(src.secret, body, r.Header.Get("X-Hub-Signature-256")) {
		h.Log.Warn("hook: bad signature", "source", name, "ip", ip)
		httpError(w, http.StatusUnauthorized, "bad signature")
		return
	}
	if h.IPs != nil {
		switch ok, known := h.IPs.Contains(ip); {
		case !known:
			h.Log.Warn("hook: GitHub hooks ranges not loaded yet; accepting on HMAC alone", "source", name, "ip", ip)
		case !ok:
			h.Log.Warn("hook: signed request from outside GitHub hooks ranges", "source", name, "ip", ip)
			httpError(w, http.StatusForbidden, "forbidden")
			return
		}
	}
	event, delivery := r.Header.Get("X-GitHub-Event"), r.Header.Get("X-GitHub-Delivery")
	var p struct {
		Action  string `json:"action"`
		Release struct {
			TagName string `json:"tag_name"`
			Draft   bool   `json:"draft"`
		} `json:"release"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		httpError(w, http.StatusBadRequest, "bad json")
		return
	}
	if !strings.EqualFold(p.Repository.FullName, src.Repo) {
		h.Log.Warn("hook: wrong repository", "source", name, "repo", p.Repository.FullName)
		httpError(w, http.StatusBadRequest, "wrong repository")
		return
	}
	switch {
	case event == "ping":
		writeJSONResp(w, http.StatusOK, map[string]string{"status": "pong"})
		return
	case event != "release" || p.Action != "published" || p.Release.Draft:
		writeJSONResp(w, http.StatusAccepted, map[string]string{"status": "ignored"})
		return
	}
	if delivery == "" || len(delivery) > 64 {
		httpError(w, http.StatusBadRequest, "missing X-GitHub-Delivery")
		return
	}
	if h.duplicate(delivery) {
		writeJSONResp(w, http.StatusOK, map[string]string{"status": "duplicate"})
		return
	}
	tag := p.Release.TagName
	if !reTag.MatchString(tag) {
		h.Log.Info("hook: tag ignored", "source", name, "tag", tag)
		writeJSONResp(w, http.StatusAccepted, map[string]string{"status": "ignored", "reason": "tag"})
		return
	}
	rec, err := h.Importer.Start(name, tag, "webhook", delivery)
	switch {
	case errors.Is(err, errBusy):
		writeJSONResp(w, http.StatusAccepted, map[string]string{"status": "already running"})
	case err != nil:
		h.Log.Error("hook: start import", "source", name, "tag", tag, "err", err)
		httpError(w, http.StatusInternalServerError, "internal error")
	default:
		h.Log.Info("hook: import queued", "source", name, "tag", tag, "delivery", delivery)
		writeJSONResp(w, http.StatusAccepted, rec)
	}
}

func validSignature(secret, body []byte, header string) bool {
	got, ok := strings.CutPrefix(header, "sha256=")
	if !ok {
		return false
	}
	sig, err := hex.DecodeString(got)
	if err != nil {
		return false
	}
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return hmac.Equal(sig, m.Sum(nil))
}

// duplicate records delivery and reports whether it was seen in the last
// week. Bounded: old entries are pruned when the map grows.
func (h *Hook) duplicate(delivery string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	if h.seen == nil {
		h.seen = map[string]time.Time{}
	}
	if _, ok := h.seen[delivery]; ok {
		return true
	}
	if len(h.seen) >= 10000 {
		for k, t := range h.seen {
			if now.Sub(t) > 7*24*time.Hour {
				delete(h.seen, k)
			}
		}
		if len(h.seen) >= 10000 {
			h.seen = map[string]time.Time{}
		}
	}
	h.seen[delivery] = now
	return false
}

// ClientIPs finds a request's real sender behind a reverse proxy. Header is
// read only when the TCP peer is one of the Trusted proxies; otherwise (and
// when Header is missing) the peer address is the sender. With no Trusted
// proxies, headers are never read. For a list header such as
// X-Forwarded-For the last entry, the one the trusted proxy added, is used.
// A nil *ClientIPs means "peer address only".
type ClientIPs struct {
	Trusted []netip.Prefix
	Header  string // default X-Real-Ip
}

// ParseTrustedProxies parses a comma-separated list of CIDRs or addresses.
func ParseTrustedProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if !strings.Contains(f, "/") {
			a, err := netip.ParseAddr(f)
			if err != nil {
				return nil, err
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Of returns the sender of r.
func (c *ClientIPs) Of(r *http.Request) string {
	peer := r.RemoteAddr
	ap, err := netip.ParseAddrPort(peer)
	if err != nil {
		return peer
	}
	addr := ap.Addr().Unmap()
	if c != nil && c.trusted(addr) {
		h := c.Header
		if h == "" {
			h = "X-Real-Ip"
		}
		v := r.Header.Values(h)
		if len(v) > 0 {
			last := v[len(v)-1]
			if i := strings.LastIndexByte(last, ','); i >= 0 {
				last = last[i+1:]
			}
			if a, err := netip.ParseAddr(strings.TrimSpace(last)); err == nil {
				return a.Unmap().String()
			}
		}
	}
	return addr.String()
}

func (c *ClientIPs) trusted(a netip.Addr) bool {
	for _, p := range c.Trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// GitHubIPs holds the "hooks" CIDRs from GitHub's /meta. Run refreshes it
// in the background (daily, with backoff on failure); lookups never fetch.
type GitHubIPs struct {
	URL  string // default https://api.github.com/meta
	HTTP *http.Client
	TTL  time.Duration // refresh interval, default 24 h
	Log  *slog.Logger

	mu       sync.RWMutex
	prefixes []netip.Prefix
}

// Contains reports whether ip is in the hooks ranges; known is false until
// the first successful refresh.
func (g *GitHubIPs) Contains(ip string) (ok, known bool) {
	g.mu.RLock()
	pfx := g.prefixes
	g.mu.RUnlock()
	if pfx == nil {
		return false, false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false, true
	}
	addr = addr.Unmap()
	for _, p := range pfx {
		if p.Contains(addr) {
			return true, true
		}
	}
	return false, true
}

// Refresh fetches /meta once; on failure the previous list stays.
func (g *GitHubIPs) Refresh(ctx context.Context) error {
	pfx, err := g.fetch(ctx)
	if err != nil {
		return err
	}
	g.mu.Lock()
	g.prefixes = pfx
	g.mu.Unlock()
	return nil
}

// Run refreshes until ctx ends: every TTL after a success, with backoff
// from 1 min up to 1 h after failures.
func (g *GitHubIPs) Run(ctx context.Context) {
	ttl := g.TTL
	if ttl == 0 {
		ttl = 24 * time.Hour
	}
	backoff := time.Minute
	for {
		wait := ttl
		if err := g.Refresh(ctx); err != nil {
			if g.Log != nil {
				g.Log.Warn("github meta refresh failed", "err", err, "retryIn", backoff)
			}
			wait = backoff
			backoff = min(backoff*2, time.Hour)
		} else {
			backoff = time.Minute
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (g *GitHubIPs) fetch(ctx context.Context) ([]netip.Prefix, error) {
	url := g.URL
	if url == "" {
		url = "https://api.github.com/meta"
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := httpClient(g.HTTP).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("github meta: HTTP " + resp.Status)
	}
	var meta struct {
		Hooks []string `json:"hooks"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&meta); err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, s := range meta.Hooks {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("github meta: no hooks ranges")
	}
	return out, nil
}
