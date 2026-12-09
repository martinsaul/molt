package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDailyLogWritesAndPrunes(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "molt-2000-01-01.jsonl")
	os.WriteFile(old, []byte("x\n"), 0o640)
	l, err := NewDailyLog(dir, 30)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write([]byte("{\"msg\":\"hi\"}\n")); err != nil {
		t.Fatal(err)
	}
	today := filepath.Join(dir, "molt-"+time.Now().UTC().Format("2006-01-02")+".jsonl")
	if b, _ := os.ReadFile(today); string(b) != "{\"msg\":\"hi\"}\n" {
		t.Fatalf("today's log: %q", b)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(old); os.IsNotExist(err) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("old log not pruned")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
