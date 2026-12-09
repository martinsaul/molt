package client

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReportQueueAndFlush(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	status := http.StatusServiceUnavailable
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != "POST" || r.URL.Path != "/v1/reports/myapp" {
			http.NotFound(w, r)
			return
		}
		if status == http.StatusAccepted {
			var m map[string]any
			b, _ := io.ReadAll(r.Body)
			json.Unmarshal(b, &m)
			got = append(got, m)
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	state := t.TempDir()
	c := &Client{BaseURL: srv.URL, Package: "myapp", Platform: "linux-amd64", Version: "0.1.0", Build: 17, StateDir: state,
		SendInstallID: true}
	home, _ := os.UserHomeDir()

	// Server down: the report is queued, not lost, and Report does not fail.
	if err := c.Report(context.Background(), Report{Source: "app", Outcome: "crash",
		Reason: "segfault talking to 192.168.1.20", Log: "opened " + filepath.Join(home, "x.log") + "\n"}); err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(state, "myapp", "pending-reports")
	if files, _ := filepath.Glob(filepath.Join(pending, "*.json")); len(files) != 1 {
		t.Fatalf("pending: %v", files)
	}
	// Server back: flush sends and removes it.
	mu.Lock()
	status = http.StatusAccepted
	mu.Unlock()
	if err := c.FlushReports(context.Background()); err != nil {
		t.Fatal(err)
	}
	if files, _ := filepath.Glob(filepath.Join(pending, "*.json")); len(files) != 0 {
		t.Fatalf("still pending: %v", files)
	}
	if len(got) != 1 {
		t.Fatalf("server got %d", len(got))
	}
	r := got[0]
	id1, _ := c.InstallID()
	if r["platform"] != "linux-amd64" || r["appVersion"] != "0.1.0" || r["installId"] != id1 || r["outcome"] != "crash" {
		t.Fatalf("fields: %v", r)
	}
	if strings.Contains(r["reason"].(string), "192.168.1.20") || strings.Contains(r["log"].(string), home) {
		t.Fatalf("not redacted: %v", r)
	}
	if id2, _ := c.InstallID(); id1 != id2 || !reUUID.MatchString(id1) {
		t.Fatalf("install id not stable: %s %s", id1, id2)
	}

	// A permanently rejected report (4xx) is dropped, not retried forever.
	mu.Lock()
	status = http.StatusBadRequest
	mu.Unlock()
	c.Report(context.Background(), Report{Source: "app", Outcome: "crash"})
	if files, _ := filepath.Glob(filepath.Join(pending, "*.json")); len(files) != 0 {
		t.Fatalf("rejected report kept: %v", files)
	}

	// The queue is bounded.
	mu.Lock()
	status = http.StatusServiceUnavailable
	mu.Unlock()
	for i := 0; i < maxPending+5; i++ {
		c.Report(context.Background(), Report{Source: "app", Outcome: "crash", At: time.Unix(int64(1000+i), 0)})
	}
	if files, _ := filepath.Glob(filepath.Join(pending, "*.json")); len(files) != maxPending {
		t.Fatalf("queue size %d", len(files))
	}
	if err := c.Report(context.Background(), Report{}); err == nil {
		t.Fatal("empty report accepted")
	}
}

func TestSwapOutcomeReportedOnce(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/v1/reports/myapp" {
			var m map[string]any
			json.NewDecoder(r.Body).Decode(&m)
			mu.Lock()
			got = append(got, m)
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
			return
		}
		http.NotFound(w, r) // manifest: no release
	}))
	defer srv.Close()
	state := t.TempDir()
	c := &Client{BaseURL: srv.URL, Package: "myapp", Channel: "beta", Platform: "linux-amd64", Version: "0.1.0",
		Build: 16, StateDir: state, Keys: testKeys(t), AutoReports: true}
	cache := filepath.Join(state, "myapp")
	os.MkdirAll(cache, 0o700)
	os.WriteFile(filepath.Join(cache, "molt-swap.log"), []byte(
		"2026/12/01 molt-swap[1] molt-swap 0.1.1 starting: old run\nold stuff\n"+
			"2026/12/07 molt-swap[2] molt-swap 0.1.1 starting: [apply]\nrelaunch failed\n"), 0o600)
	res := `{"outcome":"rolled-back","fromBuild":16,"toBuild":17,"reason":"exited before reporting healthy","at":"2026-12-07T10:00:00Z"}`
	os.WriteFile(filepath.Join(cache, "last-update.json"), []byte(res), 0o600)

	wait := func(n int) {
		t.Helper()
		for i := 0; i < 100; i++ {
			mu.Lock()
			k := len(got)
			mu.Unlock()
			if k >= n {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("got %d reports, want %d", len(got), n)
	}
	c.Check(context.Background()) // ErrNoRelease is fine: the server answered
	wait(1)
	c.Check(context.Background()) // same outcome: not reported again
	time.Sleep(200 * time.Millisecond)
	if r, _ := c.LastResult(ApplyOptions{}); r == nil || r.Outcome != "rolled-back" {
		t.Fatalf("LastResult: %+v", r)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("reported %d times", len(got))
	}
	r := got[0]
	if r["source"] != "molt-swap" || r["outcome"] != "rolled-back" || r["toBuild"] != float64(17) {
		t.Fatalf("report: %v", r)
	}
	if log := r["log"].(string); !strings.Contains(log, "relaunch failed") || strings.Contains(log, "old stuff") {
		t.Fatalf("log section: %q", log)
	}
}

func testKeys(t *testing.T) []ed25519.PublicKey {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return []ed25519.PublicKey{pub}
}

// Default (no AutoReports): nothing is sent on its own; the app takes the
// failure, asks, and sends it itself.
func TestFailureReportNeedsConsentByDefault(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			var m map[string]any
			json.NewDecoder(r.Body).Decode(&m)
			mu.Lock()
			got = append(got, m)
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	state := t.TempDir()
	c := &Client{BaseURL: srv.URL, Package: "myapp", Channel: "beta", Platform: "linux-amd64", Version: "0.1.0",
		Build: 16, StateDir: state, Keys: testKeys(t)}
	cache := filepath.Join(state, "myapp")
	os.MkdirAll(cache, 0o700)
	home, _ := os.UserHomeDir()
	os.WriteFile(filepath.Join(cache, "molt-swap.log"), []byte("molt-swap[2] molt-swap 0.1.1 starting: [apply]\nopened "+home+"/x via 10.9.8.7\n"), 0o600)
	os.WriteFile(filepath.Join(cache, "last-update.json"),
		[]byte(`{"outcome":"failed","fromBuild":16,"toBuild":17,"reason":"file in use","at":"2026-12-07T10:00:00Z"}`), 0o600)

	c.Check(context.Background())
	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	if len(got) != 0 {
		t.Fatalf("sent without consent: %v", got)
	}
	mu.Unlock()

	rep, err := c.TakeFailureReport(ApplyOptions{})
	if err != nil || rep == nil || rep.Outcome != "failed" || rep.Source != SwapPackage || rep.ToBuild != 17 {
		t.Fatalf("take: %+v %v", rep, err)
	}
	if strings.Contains(rep.Log, home) || strings.Contains(rep.Log, "10.9.8.7") || !strings.Contains(rep.Log, "opened ~/x") {
		t.Fatalf("not redacted: %q", rep.Log)
	}
	if again, _ := c.TakeFailureReport(ApplyOptions{}); again != nil {
		t.Fatal("taken twice")
	}
	// Declined: nothing is ever sent. Accepted: the app sends it.
	if err := c.Report(context.Background(), *rep); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0]["outcome"] != "failed" {
		t.Fatalf("after consent: %v", got)
	}
	// LastResult still works and does not report on its own.
	mu.Unlock()
	r, _ := c.LastResult(ApplyOptions{})
	mu.Lock()
	if r == nil || len(got) != 1 {
		t.Fatalf("LastResult: %+v, %d sent", r, len(got))
	}
}

func TestRedactAndNoInstallIDByDefault(t *testing.T) {
	for in, want := range map[string]string{
		"via [2001:db8::1]:5000 and 10.0.0.5": "via [<ip>]:5000 and <ip>",
		"fe80::1ff:fe23:4567:890a%eth0":       "<ip>%eth0",
		"at 12:30:45 build 1.4.0":             "at 12:30:45 build 1.4.0",
	} {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, Package: "myapp", Platform: "linux-amd64", StateDir: t.TempDir()}
	c.Report(context.Background(), Report{Source: "app", Outcome: "crash"})
	if body == "" || strings.Contains(body, "installId") {
		t.Fatalf("install id sent by default: %s", body)
	}
}
