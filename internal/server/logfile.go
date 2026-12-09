package server

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// DailyLog is an io.Writer that appends to <dir>/molt-YYYY-MM-DD.jsonl (UTC),
// switching files at midnight and deleting files older than keep days. It
// lives on the data volume so request history survives redeploys (container
// stdout does not).
type DailyLog struct {
	dir  string
	keep int

	mu   sync.Mutex
	day  string
	file *os.File
}

func NewDailyLog(dir string, keepDays int) (*DailyLog, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	return &DailyLog{dir: dir, keep: keepDays}, nil
}

func (l *DailyLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	day := time.Now().UTC().Format("2006-01-02")
	if day != l.day || l.file == nil {
		if l.file != nil {
			l.file.Close()
		}
		f, err := os.OpenFile(filepath.Join(l.dir, "molt-"+day+".jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
		if err != nil {
			l.file = nil
			return 0, err
		}
		l.file, l.day = f, day
		go l.prune()
	}
	return l.file.Write(p)
}

// prune deletes log files beyond the retention window. Names sort by date.
func (l *DailyLog) prune() {
	matches, _ := filepath.Glob(filepath.Join(l.dir, "molt-*.jsonl"))
	sort.Strings(matches)
	cutoff := "molt-" + time.Now().UTC().AddDate(0, 0, -l.keep).Format("2006-01-02") + ".jsonl"
	for _, m := range matches {
		if b := filepath.Base(m); strings.Compare(b, cutoff) < 0 {
			os.Remove(m)
		}
	}
}
