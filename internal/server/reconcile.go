package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"
)

// Reconcile catches releases the webhook missed (GitHub does not retry
// failed deliveries) and retries failed imports: it lists the source's
// recent releases and imports every scheme tag without an ok record, one at
// a time and oldest build first, so a beta lands before its stable
// promotion. A failed import is retried at most once per retryAfter.
// It returns the tags it started.
func (im *Importer) Reconcile(ctx context.Context, source string, retryAfter time.Duration) ([]string, error) {
	src := im.Config.Sources[source]
	if src == nil {
		return nil, errNotFound
	}
	base := im.APIBase
	if base == "" {
		base = "https://api.github.com"
	}
	resp, err := im.get(ctx, base+"/repos/"+src.Repo+"/releases?per_page=30", "application/vnd.github+json")
	if err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	var rels []ghRelease
	err = json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&rels)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	type cand struct {
		tag string
		n   int64
	}
	var todo []cand
	for _, r := range rels {
		n, _, ok := parseTag(r.TagName)
		if !ok || r.Draft {
			continue
		}
		rec, err := im.Store.getImport(source, r.TagName)
		if err == nil {
			switch {
			case rec.Status == "ok", rec.Status == "running":
				continue
			case rec.Finished != nil && time.Since(*rec.Finished) < retryAfter:
				continue
			}
		}
		todo = append(todo, cand{r.TagName, n})
	}
	sort.Slice(todo, func(i, j int) bool { return todo[i].n < todo[j].n })
	var started []string
	for _, c := range todo {
		if ctx.Err() != nil {
			break
		}
		if _, err := im.Start(source, c.tag, "reconcile", ""); err != nil {
			im.Log.Warn("reconcile: start", "source", source, "tag", c.tag, "err", err)
			continue
		}
		started = append(started, c.tag)
		im.Wait() // sequential: a stable import needs its beta's record
	}
	return started, nil
}

// RunReconcile sweeps every source after first, then every interval.
func (im *Importer) RunReconcile(ctx context.Context, first, interval time.Duration) {
	wait := first
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = interval
		for name := range im.Config.Sources {
			started, err := im.Reconcile(ctx, name, 24*time.Hour)
			switch {
			case err != nil:
				im.Log.Warn("reconcile failed", "source", name, "err", err)
			case len(started) > 0:
				im.Log.Warn("reconcile imported missed or failed releases", "source", name, "tags", started)
			}
		}
	}
}
