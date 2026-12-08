package main

import (
	"context"
	"log/slog"
	"os"
	"sort"
	"sync"
	"time"
)

// runCycle egy teljes vizsgálati ciklus: leltár → OSV + NVD lekérdezés → KEV jelölés → riport → értesítés.
func runCycle(ctx context.Context, cfg *Config, cache *Cache) (*Report, error) {
	start := time.Now()
	host, _ := os.Hostname()
	rep := &Report{AgentID: agentID(cfg), Host: host, OS: systemInfo(), Agent: version, Started: start, Counts: map[string]int{}}
	slog.Info("vizsgálat indul", "host", host, "os", rep.OS)

	comps := collectInventory(ctx, cfg).List()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	rep.Components = comps
	slog.Info("leltár kész", "komponensek", len(comps), "idő", time.Since(start).Round(time.Millisecond))

	if err := refreshKEV(ctx, cache); err != nil {
		rep.Errors = append(rep.Errors, "CISA KEV: "+err.Error())
	}

	var (
		findings []*Finding
		mu       sync.Mutex
		wg       sync.WaitGroup
	)
	run := func(name string, fn func(context.Context, *Config, []*Component, *Cache) ([]*Finding, error)) {
		defer wg.Done()
		fs, err := fn(ctx, cfg, comps, cache)
		mu.Lock()
		defer mu.Unlock()
		findings = append(findings, fs...)
		if err != nil && ctx.Err() == nil {
			slog.Warn(name+" hiba", "err", err)
			rep.Errors = append(rep.Errors, name+": "+err.Error())
		}
	}
	wg.Add(2)
	go run("OSV", osvScan)
	go run("NVD", nvdScan)
	wg.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	findings = dedupeFindings(findings)
	minRank := sevRank(cfg.MinSeverity)
	seen := map[string]time.Time{}
	cache.mu.Lock()
	var kept []*Finding
	for _, f := range findings {
		for _, c := range f.CVEs {
			if cache.KEV[c] {
				f.KEV = true
			}
		}
		if cfg.MinSeverity != "" && sevRank(f.Severity) < minRank && !f.KEV {
			continue
		}
		k := f.Key()
		if t, ok := cache.Seen[k]; ok {
			f.FirstSeen = t
		} else {
			f.FirstSeen, f.New = start, true
		}
		seen[k] = f.FirstSeen
		kept = append(kept, f)
	}
	cache.Seen = seen
	cache.mu.Unlock()

	sort.Slice(kept, func(i, j int) bool {
		a, b := kept[i], kept[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if ra, rb := sevRank(a.Severity), sevRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.Component.Name < b.Component.Name
	})
	rep.Findings = kept
	for _, f := range kept {
		rep.Counts[f.Severity]++
		if f.KEV {
			rep.KEVCount++
		}
		if f.New {
			rep.NewCount++
		}
	}
	rep.DurationSec = time.Since(start).Seconds()

	if err := writeReports(cfg, rep); err != nil {
		slog.Error("riport írása sikertelen", "err", err)
	}
	notify(ctx, cfg, rep)
	if cfg.ServerURL != "" {
		if err := pushReport(ctx, cfg, rep); err != nil {
			slog.Warn("riport küldése a szervernek sikertelen", "szerver", cfg.ServerURL, "err", err)
			rep.Errors = append(rep.Errors, "Szerver: "+err.Error())
		} else {
			slog.Info("riport elküldve a szervernek", "szerver", cfg.ServerURL)
		}
	}
	if err := cache.Save(); err != nil {
		slog.Warn("cache mentése sikertelen", "err", err)
	}
	slog.Info("vizsgálat kész", "találatok", len(kept), "új", rep.NewCount, "kev", rep.KEVCount,
		"kritikus", rep.Counts["CRITICAL"], "magas", rep.Counts["HIGH"], "idő", time.Since(start).Round(time.Second))
	return rep, nil
}

// dedupeFindings: ugyanarra a komponensre több adatbázis (GHSA, PYSEC, CVE...) ugyanazt a hibát
// jelezheti – ezeket alias-átfedés alapján összevonjuk.
func dedupeFindings(in []*Finding) []*Finding {
	byComp := map[*Component]map[string]*Finding{}
	var out []*Finding
	for _, f := range in {
		idx := byComp[f.Component]
		if idx == nil {
			idx = map[string]*Finding{}
			byComp[f.Component] = idx
		}
		var host *Finding
		for _, id := range f.idents {
			if h, ok := idx[id]; ok {
				host = h
				break
			}
		}
		if host == nil {
			out = append(out, f)
			for _, id := range f.idents {
				idx[id] = f
			}
			continue
		}
		mergeFinding(host, f)
		for _, id := range f.idents {
			idx[id] = host
		}
	}
	return out
}

func mergeFinding(h, f *Finding) {
	if f.Score > h.Score || (h.Score == 0 && sevRank(f.Severity) > sevRank(h.Severity)) {
		h.Score, h.Vector, h.Severity = f.Score, f.Vector, f.Severity
	}
	if h.FixedIn == "" && f.FixedIn != "" {
		h.FixedIn, h.Remediation = f.FixedIn, f.Remediation
	}
	if h.Summary == "" {
		h.Summary = f.Summary
	}
	h.CVEs = cveIDs(append(h.CVEs, f.CVEs...))
	var ls linkSet
	for _, l := range append(h.PatchLinks, f.PatchLinks...) {
		ls.add(l.Title, l.URL)
	}
	h.PatchLinks = ls.links
	h.idents = append(h.idents, f.idents...)
}

// agentLoop: szolgáltatás mód – azonnali vizsgálat, majd intervallumonként ismétlés.
func agentLoop(ctx context.Context, cfgPath string, cfg *Config) {
	setLowPriority()
	cache := loadCache(cfg)
	for {
		if c, err := loadConfig(cfgPath, false); err == nil {
			cfg = c
		}
		if _, err := runCycle(ctx, cfg, cache); err != nil && ctx.Err() == nil {
			slog.Error("vizsgálat sikertelen", "err", err)
		}
		next := time.Duration(cfg.IntervalMinutes) * time.Minute
		slog.Info("következő vizsgálat", "ekkor", time.Now().Add(next).Format("2006-01-02 15:04"))
		select {
		case <-ctx.Done():
			return
		case <-time.After(next):
		}
	}
}
