package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"
)

const osvAPI = "https://api.osv.dev/v1"

type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

type osvSev struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvVuln struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Aliases   []string `json:"aliases"`
	Upstream  []string `json:"upstream"`
	Modified  string   `json:"modified"`
	Published string   `json:"published"`
	Severity  []osvSev `json:"severity"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		Severity          []osvSev        `json:"severity"`
		EcosystemSpecific json.RawMessage `json:"ecosystem_specific"`
		DatabaseSpecific  json.RawMessage `json:"database_specific"`
	} `json:"affected"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}

// osvScan az ökoszisztémával rendelkező komponenseket batch-ben lekérdezi az OSV.dev-ből.
// Csak az új vagy módosult sérülékenység-rekordok részleteit tölti le.
func osvScan(ctx context.Context, cfg *Config, comps []*Component, cache *Cache) ([]*Finding, error) {
	groups := map[string][]*Component{}
	for _, c := range comps {
		if c.Ecosystem != "" {
			groups[c.Ecosystem] = append(groups[c.Ecosystem], c)
		}
	}
	hits := map[*Component][]string{}
	modified := map[string]time.Time{}
	var errs []string
	type pending struct {
		c     *Component
		token string
	}
	for eco, list := range groups {
		queue := make([]pending, 0, len(list))
		for _, c := range list {
			queue = append(queue, pending{c: c})
		}
		for len(queue) > 0 {
			n := min(1000, len(queue))
			chunk := queue[:n]
			queue = queue[n:]
			req := struct {
				Queries []osvQuery `json:"queries"`
			}{}
			for _, p := range chunk {
				q := osvQuery{Version: p.c.Version, PageToken: p.token}
				q.Package.Name, q.Package.Ecosystem = p.c.Name, p.c.Ecosystem
				req.Queries = append(req.Queries, q)
			}
			var resp struct {
				Results []struct {
					Vulns []struct {
						ID       string `json:"id"`
						Modified string `json:"modified"`
					} `json:"vulns"`
					NextPageToken string `json:"next_page_token"`
				} `json:"results"`
			}
			if err := doJSON(ctx, "POST", osvAPI+"/querybatch", req, nil, &resp); err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				errs = append(errs, fmt.Sprintf("OSV %s: %v", eco, err))
				break
			}
			for i, r := range resp.Results {
				if i >= len(chunk) {
					break
				}
				c := chunk[i].c
				for _, v := range r.Vulns {
					hits[c] = append(hits[c], v.ID)
					t, _ := time.Parse(time.RFC3339Nano, v.Modified)
					modified[v.ID] = t
				}
				if r.NextPageToken != "" {
					queue = append(queue, pending{c, r.NextPageToken})
				}
			}
		}
	}

	var need []string
	for id, m := range modified {
		if r := cache.getOSV(id); r == nil || m.After(r.Modified) {
			need = append(need, id)
		}
	}
	if len(need) > 0 {
		slog.Info("OSV részletek letöltése", "db", len(need), "összes", len(modified))
	}
	jobs := make(chan string)
	var wg sync.WaitGroup
	var emu sync.Mutex
	for w := 0; w < cfg.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				var v osvVuln
				if err := doJSON(ctx, "GET", osvAPI+"/vulns/"+url.PathEscape(id), nil, nil, &v); err != nil {
					if ctx.Err() == nil {
						emu.Lock()
						errs = append(errs, fmt.Sprintf("OSV %s: %v", id, err))
						emu.Unlock()
					}
					continue
				}
				cache.putOSV(trimOSV(&v))
			}
		}()
	}
	for _, id := range need {
		if ctx.Err() != nil {
			break
		}
		jobs <- id
	}
	close(jobs)
	wg.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	keep := map[string]bool{}
	var out []*Finding
	for c, ids := range hits {
		for _, id := range ids {
			keep[id] = true
			if r := cache.getOSV(id); r != nil {
				out = append(out, osvFinding(c, r))
			}
		}
	}
	cache.pruneOSV(keep)
	var err error
	if len(errs) > 0 {
		if len(errs) > 5 {
			errs = append(errs[:5], fmt.Sprintf("... és még %d hiba", len(errs)-5))
		}
		err = fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return out, err
}

func rawSeverity(raw json.RawMessage, keys ...string) string {
	if len(raw) == 0 {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func trimOSV(v *osvVuln) *OSVRecord {
	r := &OSVRecord{ID: v.ID, Summary: v.Summary, Published: v.Published}
	r.Modified, _ = time.Parse(time.RFC3339Nano, v.Modified)
	if r.Summary == "" {
		r.Summary = truncate(strings.TrimSpace(v.Details), 400)
	}
	r.Aliases = append(append([]string{}, v.Aliases...), v.Upstream...)
	label := normSev(rawSeverity(v.DatabaseSpecific, "severity"))
	sevs := v.Severity
	for _, a := range v.Affected {
		sevs = append(sevs, a.Severity...)
		if label == "UNKNOWN" {
			label = normSev(rawSeverity(a.DatabaseSpecific, "severity"))
		}
		if label == "UNKNOWN" {
			label = normSev(rawSeverity(a.EcosystemSpecific, "severity", "urgency"))
		}
		fa := OSVAffected{Ecosystem: a.Package.Ecosystem, Name: a.Package.Name}
		for _, rg := range a.Ranges {
			for _, ev := range rg.Events {
				if f := ev["fixed"]; f != "" {
					fa.Fixed = append(fa.Fixed, f)
				}
			}
		}
		r.Affected = append(r.Affected, fa)
	}
	for _, s := range sevs {
		switch s.Type {
		case "CVSS_V3":
			if sc, ok := cvss3Score(s.Score); ok && sc > r.Score {
				r.Score, r.Vector = sc, s.Score
			}
		case "CVSS_V4":
			if r.Vector == "" {
				r.Vector = s.Score
			}
		case "Ubuntu":
			if label == "UNKNOWN" {
				label = normSev(s.Score)
			}
		}
	}
	r.Severity = label
	if r.Score > 0 {
		r.Severity = scoreToSev(r.Score)
	}
	for _, ref := range v.References {
		if len(r.Refs) >= 12 {
			break
		}
		if t := refTitle(ref.Type); t != "" {
			r.Refs = append(r.Refs, Link{t, ref.URL})
		}
	}
	return r
}

func refTitle(t string) string {
	switch t {
	case "FIX":
		return "Javító patch / commit"
	case "ADVISORY":
		return "Biztonsági közlemény"
	case "PACKAGE":
		return "Csomag"
	}
	return ""
}

func normPkgName(eco, n string) string {
	n = strings.ToLower(n)
	if ecoBase(eco) == "PyPI" {
		n = strings.NewReplacer("_", "-", ".", "-").Replace(n)
	}
	return n
}

// bestFixed: a jelenlegi verziónál nagyobb legkisebb javított verzió.
func bestFixed(cur string, fixed []string) string {
	best := ""
	for _, f := range fixed {
		if cmpVersion(f, cur) > 0 && (best == "" || cmpVersion(f, best) < 0) {
			best = f
		}
	}
	return best
}

func osvFinding(c *Component, r *OSVRecord) *Finding {
	f := &Finding{
		Component: c, ID: r.ID, Summary: r.Summary, Severity: r.Severity, Score: r.Score,
		Vector: r.Vector, Published: r.Published, Source: "OSV",
	}
	f.idents = append([]string{r.ID}, r.Aliases...)
	f.CVEs = cveIDs(f.idents)
	exact := strings.Contains(c.Ecosystem, ":")
	var fixed []string
	for _, a := range r.Affected {
		ecoOK := a.Ecosystem == c.Ecosystem || (!exact && ecoBase(a.Ecosystem) == ecoBase(c.Ecosystem))
		if ecoOK && normPkgName(c.Ecosystem, a.Name) == normPkgName(c.Ecosystem, c.Name) {
			fixed = append(fixed, a.Fixed...)
		}
	}
	f.FixedIn = bestFixed(c.Version, fixed)
	f.PatchLinks = osvLinks(c, r, f.FixedIn, f.CVEs)
	f.Remediation = remediation(c, f.FixedIn)
	return f
}

func cveIDs(ids []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, id := range ids {
		if strings.HasPrefix(id, "CVE-") && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
