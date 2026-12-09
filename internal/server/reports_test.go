package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/martinsaul/molt/client"
)

const testInstall = "0f8fad5b-d9cb-469f-a165-70867728950e"

type reportRig struct {
	*rig
	write *httptest.Server
	tok   string
}

func newReportRig(t *testing.T) *reportRig {
	r := newRig(t)
	tok := r.idp.good(t, publisher)
	if code, body := r.publish(tok, "myapp", debFields(17), []byte("deb")); code != 201 {
		t.Fatalf("publish: %d %s", code, body)
	}
	r.srv.Reports = &Reports{Dir: filepath.Join(t.TempDir(), "reports"), Store: r.srv.Store, PerIPHour: 5, PerPkgDay: 8, ClientIP: loopbackProxy,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	rr := &reportRig{rig: r, write: httptest.NewServer(r.srv.WriteHandler(nil)), tok: tok}
	t.Cleanup(rr.write.Close)
	return rr
}

func (rr *reportRig) post(pkg, ip string, body any) (int, string) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", rr.write.URL+"/v1/reports/"+pkg, strings.NewReader(string(b)))
	req.Header.Set("X-Real-Ip", ip)
	return do(rr.t, req)
}

func (rr *reportRig) get(tok, path string) (int, string) {
	req, _ := http.NewRequest("GET", rr.admin.URL+path, nil)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	return do(rr.t, req)
}

func goodReport() map[string]any {
	return map[string]any{
		"platform": "linux-amd64", "source": "molt-swap", "outcome": "rolled-back",
		"reason": "exited before reporting healthy; peer 192.168.1.20 refused", "fromBuild": 16, "toBuild": 17,
		"appVersion": "0.1.0", "swapVersion": "0.1.1", "osVersion": "Debian 13", "installId": testInstall,
		"log": "12:30:45 dial 10.0.0.5:443 via [2001:db8::1]:5000\n~/.local/share/myapp started",
	}
}

func TestReportUploadAndAdmin(t *testing.T) {
	rr := newReportRig(t)
	code, body := rr.post("myapp", "198.51.100.7", goodReport())
	if code != 202 || !strings.Contains(body, `"id"`) {
		t.Fatalf("post: %d %s", code, body)
	}
	var created struct{ ID string }
	json.Unmarshal([]byte(body), &created)

	bad := func(mut func(m map[string]any)) map[string]any {
		m := goodReport()
		mut(m)
		return m
	}
	for name, c := range map[string]struct {
		pkg  string
		body map[string]any
		want int
	}{
		"unknown package":  {"nope", goodReport(), 404},
		"unknown platform": {"myapp", bad(func(m map[string]any) { m["platform"] = "windows-amd64" }), 404},
		"bad installId":    {"myapp", bad(func(m map[string]any) { m["installId"] = "not-a-uuid" }), 400},
		"bad outcome":      {"myapp", bad(func(m map[string]any) { m["outcome"] = "Rolled Back!" }), 400},
		"unknown field":    {"myapp", bad(func(m map[string]any) { m["ip"] = "1.2.3.4" }), 400},
		"log too long":     {"myapp", bad(func(m map[string]any) { m["log"] = strings.Repeat("x", maxReportLog+1) }), 400},
		"body too large":   {"myapp", bad(func(m map[string]any) { m["reason"] = strings.Repeat("x", maxReportBody) }), 413},
	} {
		if code, body := rr.post(c.pkg, "198.51.100.8", c.body); code != c.want {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}

	// Admin reads need a token with ACL on the package.
	if code, _ := rr.get("", "/v1/reports/myapp"); code != 401 {
		t.Errorf("no token: %d", code)
	}
	if code, _ := rr.get(rr.idp.good(t, other), "/v1/reports/myapp"); code != 403 {
		t.Errorf("other publisher: %d", code)
	}
	code, body = rr.get(rr.tok, "/v1/reports/myapp")
	var list []Report
	json.Unmarshal([]byte(body), &list)
	if code != 200 || len(list) != 1 || list[0].Log != "" || list[0].InstallID != testInstall || list[0].ToBuild != 17 {
		t.Fatalf("list: %d %s", code, body)
	}
	code, body = rr.get(rr.tok, "/v1/reports/myapp/"+created.ID)
	var rep Report
	json.Unmarshal([]byte(body), &rep)
	if code != 200 || rep.Log == "" {
		t.Fatalf("detail: %d %s", code, body)
	}
	// No IPs survive, in the log or the reason; times and paths do.
	for _, ip := range []string{"192.168.1.20", "10.0.0.5", "2001:db8::1", "198.51.100.7"} {
		if strings.Contains(body, ip) {
			t.Errorf("stored report contains %s: %s", ip, body)
		}
	}
	if !strings.Contains(rep.Log, "12:30:45") || !strings.Contains(rep.Log, "~/.local/share/myapp") {
		t.Errorf("over-masked: %q", rep.Log)
	}
	if code, _ := rr.get(rr.tok, "/v1/reports/myapp/20990101-0000000000000000"); code != 404 {
		t.Errorf("missing id: %d", code)
	}
	// Filters.
	crash := goodReport()
	crash["outcome"], crash["source"] = "crash", "app"
	rr.post("myapp", "198.51.100.9", crash)
	for q, want := range map[string]int{"?outcome=crash": 1, "?outcome=rolled-back": 1, "?installId=" + testInstall: 2,
		"?since=2099-01-01": 0, "?limit=1": 1, "": 2} {
		_, body := rr.get(rr.tok, "/v1/reports/myapp"+q)
		var l []Report
		json.Unmarshal([]byte(body), &l)
		if len(l) != want {
			t.Errorf("%q: %d reports, want %d", q, len(l), want)
		}
	}
}

func TestReportRateLimits(t *testing.T) {
	rr := newReportRig(t)
	// PerIPHour = 5: the sixth from one address is refused; others still pass.
	for i := 0; i < 5; i++ {
		if code, body := rr.post("myapp", "203.0.113.1", goodReport()); code != 202 {
			t.Fatalf("report %d: %d %s", i, code, body)
		}
	}
	if code, _ := rr.post("myapp", "203.0.113.1", goodReport()); code != 429 {
		t.Fatalf("over per-IP limit: %d", code)
	}
	// PerPkgDay = 8: three more from other addresses, then the package is full.
	for i, ip := range []string{"203.0.113.2", "203.0.113.3", "203.0.113.4"} {
		if code, _ := rr.post("myapp", ip, goodReport()); code != 202 {
			t.Fatalf("other address %d: %d", i, code)
		}
	}
	if code, body := rr.post("myapp", "203.0.113.5", goodReport()); code != 429 || !strings.Contains(body, "daily") {
		t.Fatalf("over package cap: %d %s", code, body)
	}
}

func TestReportPruneAndMask(t *testing.T) {
	dir := t.TempDir()
	rp := &Reports{Dir: dir, RetainDays: 30}
	os.MkdirAll(filepath.Join(dir, "myapp"), 0o750)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	old := filepath.Join(dir, "myapp", "2026-11-06.jsonl")
	keep := filepath.Join(dir, "myapp", "2026-11-07.jsonl")
	os.WriteFile(old, []byte("{}\n"), 0o640)
	os.WriteFile(keep, []byte("{}\n"), 0o640)
	if n, err := rp.Prune(now); err != nil || n != 1 {
		t.Fatalf("prune: %d %v", n, err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("pruned a file inside the window")
	}

	for in, want := range map[string]string{
		"peer 192.168.1.20:5000 up":       "peer <ip>:5000 up",
		"at 12:30:45 ok":                  "at 12:30:45 ok",
		"via [2001:db8::1]:5000":          "via [<ip>]:5000",
		"fe80::1ff:fe23:4567:890a%eth0":   "<ip>%eth0",
		"version 1.4.0 build 140":         "version 1.4.0 build 140",
		"2001:db8:85a3:0:0:8a2e:370:7334": "<ip>",
		"not an ip 999.1.1.1":             "not an ip 999.1.1.1",
	} {
		if got := MaskIPs(in); got != want {
			t.Errorf("MaskIPs(%q) = %q, want %q", in, got, want)
		}
	}
}

// The real client, against the real handler: queue, send, redact, store.
func TestClientReportEndToEnd(t *testing.T) {
	rr := newReportRig(t)
	c := &client.Client{BaseURL: rr.write.URL, Package: "myapp", Platform: "linux-amd64", Version: "0.1.0", Build: 17,
		StateDir: t.TempDir(), SendInstallID: true}
	if err := c.Report(context.Background(), client.Report{Source: "molt-swap", Outcome: "rolled-back",
		Reason: "exited before reporting healthy", FromBuild: 16, ToBuild: 17, SwapVersion: "0.1.1",
		Log: "relaunch via 10.1.2.3 failed"}); err != nil {
		t.Fatal(err)
	}
	reps, err := rr.srv.Reports.List("myapp", ReportQuery{})
	if err != nil || len(reps) != 1 {
		t.Fatalf("stored: %v %v", reps, err)
	}
	full, _ := rr.srv.Reports.Get("myapp", reps[0].ID)
	id, _ := c.InstallID()
	if full.Source != "molt-swap" || full.InstallID != id || full.ToBuild != 17 || strings.Contains(full.Log, "10.1.2.3") {
		t.Fatalf("report: %+v", full)
	}
}
