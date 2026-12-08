package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const nvdBase = "https://services.nvd.nist.gov/rest/json"

type nvdCPEMatch struct {
	Vulnerable            bool   `json:"vulnerable,omitempty"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding,omitempty"`
	VersionStartExcluding string `json:"versionStartExcluding,omitempty"`
	VersionEndIncluding   string `json:"versionEndIncluding,omitempty"`
	VersionEndExcluding   string `json:"versionEndExcluding,omitempty"`
}

type nvdMetric struct {
	Type     string `json:"type"`
	CvssData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V40 []nvdMetric `json:"cvssMetricV40"`
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
		V2  []nvdMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []nvdCPEMatch `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
	References []struct {
		URL  string   `json:"url"`
		Tags []string `json:"tags"`
	} `json:"references"`
}

// nvdClient betartja az NVD rate limitet (kulcs nélkül 5 kérés/30 s, kulccsal 50/30 s).
type nvdClient struct {
	key  string
	gap  time.Duration
	mu   sync.Mutex
	last time.Time
}

func newNVDClient(key string) *nvdClient {
	gap := 6500 * time.Millisecond
	if key != "" {
		gap = 700 * time.Millisecond
	}
	return &nvdClient{key: key, gap: gap}
}

func (n *nvdClient) get(ctx context.Context, path, rawQuery string, out any) error {
	n.mu.Lock()
	if d := time.Until(n.last.Add(n.gap)); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			n.mu.Unlock()
			return ctx.Err()
		}
	}
	n.last = time.Now()
	n.mu.Unlock()
	var hdr map[string]string
	if n.key != "" {
		hdr = map[string]string{"apiKey": n.key}
	}
	return doJSON(ctx, "GET", nvdBase+path+"?"+rawQuery, nil, hdr, out)
}

// nvdScan: ökoszisztéma nélküli komponensek (telepített szoftverek, Windows OS) CPE alapú ellenőrzése.
func nvdScan(ctx context.Context, cfg *Config, comps []*Component, cache *Cache) ([]*Finding, error) {
	cl := newNVDClient(cfg.NVDAPIKey)
	var targets []*Component
	for _, c := range comps {
		if c.Ecosystem == "" {
			targets = append(targets, c)
		}
	}
	if len(targets) == 0 {
		return nil, nil
	}
	slog.Info("NVD ellenőrzés", "komponensek", len(targets), "api_kulcs", cfg.NVDAPIKey != "")
	var out []*Finding
	var errs []string
	for i, c := range targets {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if i > 0 && i%25 == 0 {
			slog.Info("NVD haladás", "kész", i, "összes", len(targets))
		}
		vp := c.CPE
		if vp == "" {
			var err error
			if vp, err = resolveCPE(ctx, cl, cfg, cache, c); err != nil {
				errs = append(errs, fmt.Sprintf("CPE %s: %v", c.Name, err))
				continue
			}
		}
		if vp == "" {
			continue
		}
		prod, err := productCVEs(ctx, cl, cfg, cache, vp)
		if err != nil {
			errs = append(errs, fmt.Sprintf("NVD %s: %v", vp, err))
			if prod == nil {
				continue
			}
		}
		for _, cv := range prod.CVEs {
			if fixed, ok := matchVersion(cv.Matches, c.Version); ok {
				out = append(out, nvdFinding(c, vp, cv, fixed))
			}
		}
	}
	if len(errs) > 0 {
		if len(errs) > 5 {
			errs = append(errs[:5], fmt.Sprintf("... és még %d hiba", len(errs)-5))
		}
		return out, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return out, nil
}

// ---------- CPE feloldás ----------

var (
	parenRe   = regexp.MustCompile(`\([^)]*\)`)
	verTokRe  = regexp.MustCompile(`^v?\d+([._]\d+)+[a-z0-9.\-]*$`)
	noiseToks = map[string]bool{"x64": true, "x86": true, "64-bit": true, "32-bit": true, "amd64": true, "arm64": true,
		"version": true, "en-us": true, "-": true, "64": true, "32": true, "bit": true}
	vendorNoise = map[string]bool{"inc": true, "corporation": true, "corp": true, "ltd": true, "llc": true, "gmbh": true,
		"co": true, "foundation": true, "the": true, "project": true, "limited": true, "ag": true, "sa": true, "s.r.o": true, "team": true}
)

func tokens(s string, noise map[string]bool) []string {
	s = strings.ToLower(parenRe.ReplaceAllString(s, " "))
	f := strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '_' || r == ',' || r == '/' || r == '\t' || r == ':' })
	var out []string
	for _, t := range f {
		t = strings.Trim(t, ".;\"'")
		if t == "" || noise[t] || verTokRe.MatchString(t) {
			continue
		}
		out = append(out, t)
	}
	return out
}

func toSet(t []string) map[string]bool {
	m := map[string]bool{}
	for _, x := range t {
		m[x] = true
	}
	return m
}

// splitCPE a "\"-escape-eket figyelembe véve bontja a CPE 2.3 formátumú stringet.
func splitCPE(s string) []string {
	var parts []string
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			b.WriteByte(s[i+1])
			i++
		case s[i] == ':':
			parts = append(parts, b.String())
			b.Reset()
		default:
			b.WriteByte(s[i])
		}
	}
	return append(parts, b.String())
}

func resolveCPE(ctx context.Context, cl *nvdClient, cfg *Config, cache *Cache, c *Component) (string, error) {
	if ov, ok := cfg.CPEOverrides[c.Name]; ok {
		if ov == "-" || ov == "" {
			return "", nil
		}
		return "a:" + ov, nil
	}
	nameT := tokens(strings.ReplaceAll(c.Name, c.Version, " "), noiseToks)
	if len(nameT) == 0 {
		return "", nil
	}
	key := strings.ToLower(c.Vendor) + "|" + strings.Join(nameT, " ")
	cache.mu.Lock()
	m := cache.CPEMap[key]
	cache.mu.Unlock()
	ttl := 90 * 24 * time.Hour
	if m != nil && m.VP == "" {
		ttl = 30 * 24 * time.Hour
	}
	if m != nil && time.Since(m.Checked) < ttl {
		return m.VP, nil
	}
	nameSet := toSet(nameT)
	vendSet := toSet(tokens(c.Vendor, vendorNoise))
	query := func(q string) (string, error) {
		var resp struct {
			Products []struct {
				CPE struct {
					Name string `json:"cpeName"`
				} `json:"cpe"`
			} `json:"products"`
		}
		v := url.Values{"keywordSearch": {q}, "resultsPerPage": {"200"}}
		if err := cl.get(ctx, "/cpes/2.0", v.Encode(), &resp); err != nil && err != errNotFound {
			return "", err
		}
		best, bestScore := "", 0.0
		seen := map[string]bool{}
		for _, p := range resp.Products {
			parts := splitCPE(p.CPE.Name)
			if len(parts) < 6 || parts[2] != "a" {
				continue
			}
			vp := "a:" + parts[3] + ":" + parts[4]
			if seen[vp] {
				continue
			}
			seen[vp] = true
			if s := scoreCPE(nameSet, vendSet, parts[3], parts[4]); s > bestScore {
				best, bestScore = vp, s
			}
		}
		return best, nil
	}
	best, err := query(strings.Join(nameT, " "))
	if err != nil {
		return "", err
	}
	if best == "" { // második próba a gyártó szavai nélkül
		var rest []string
		for _, t := range nameT {
			if !vendSet[t] {
				rest = append(rest, t)
			}
		}
		if len(rest) > 0 && len(rest) < len(nameT) {
			if best, err = query(strings.Join(rest, " ")); err != nil {
				return "", err
			}
		}
	}
	cache.mu.Lock()
	cache.CPEMap[key] = &CPEMapping{VP: best, Checked: time.Now()}
	cache.mu.Unlock()
	if best != "" {
		slog.Info("CPE egyeztetés", "szoftver", c.Name, "cpe", best)
	}
	return best, nil
}

// scoreCPE: a CPE termék minden szavának szerepelnie kell a névben, a gyártónak egyeznie kell,
// és legfeljebb egy fölösleges szó maradhat (hamis pozitívok ellen).
func scoreCPE(nameSet, vendSet map[string]bool, vendor, product string) float64 {
	pt := tokens(product, nil)
	if len(pt) == 0 {
		return 0
	}
	for _, t := range pt {
		if !nameSet[t] {
			return 0
		}
	}
	vt := tokens(vendor, nil)
	vendorOK := false
	extra := len(nameSet) - len(toSet(pt))
	for _, t := range vt {
		if vendSet[t] || nameSet[t] {
			vendorOK = true
		}
		if nameSet[t] && !toSet(pt)[t] {
			extra--
		}
	}
	if !vendorOK || extra > 1 {
		return 0
	}
	return 10 + float64(len(pt)) - 0.5*float64(max(extra, 0))
}

// ---------- CVE lekérdezés termékenként, inkrementális frissítéssel ----------

func productCVEs(ctx context.Context, cl *nvdClient, cfg *Config, cache *Cache, vp string) (*NVDProduct, error) {
	cache.mu.Lock()
	entry := cache.NVD[vp]
	cache.mu.Unlock()
	now := time.Now().UTC()
	if entry != nil && now.Sub(entry.Fetched) < time.Duration(cfg.VulnCacheHours)*time.Hour {
		return entry, nil
	}
	incremental := entry != nil && now.Sub(entry.Fetched) < 119*24*time.Hour
	fresh := &NVDProduct{CVEs: map[string]*NVDCve{}}
	if incremental {
		for k, v := range entry.CVEs {
			fresh.CVEs[k] = v
		}
	}
	vendProd := strings.SplitN(vp, ":", 3)
	start := 0
	for {
		q := url.Values{"virtualMatchString": {"cpe:2.3:" + vp}, "resultsPerPage": {"2000"}, "startIndex": {strconv.Itoa(start)}}
		if incremental {
			const f = "2006-01-02T15:04:05.000-07:00"
			q.Set("lastModStartDate", entry.Fetched.Add(-time.Hour).UTC().Format(f))
			q.Set("lastModEndDate", now.Format(f))
		}
		var resp struct {
			TotalResults    int `json:"totalResults"`
			Vulnerabilities []struct {
				CVE nvdCVE `json:"cve"`
			} `json:"vulnerabilities"`
		}
		if err := cl.get(ctx, "/cves/2.0", q.Encode()+"&noRejected", &resp); err != nil {
			return entry, err // régi cache-t használjuk tovább
		}
		for _, v := range resp.Vulnerabilities {
			cv := trimNVD(&v.CVE, vendProd)
			if len(cv.Matches) == 0 {
				delete(fresh.CVEs, cv.ID)
			} else {
				fresh.CVEs[cv.ID] = cv
			}
		}
		start += len(resp.Vulnerabilities)
		if len(resp.Vulnerabilities) == 0 || start >= resp.TotalResults {
			break
		}
	}
	fresh.Fetched = now
	cache.mu.Lock()
	cache.NVD[vp] = fresh
	cache.mu.Unlock()
	return fresh, nil
}

func trimNVD(c *nvdCVE, vendProd []string) *NVDCve {
	r := &NVDCve{ID: c.ID, Published: c.Published}
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			r.Desc = truncate(d.Value, 400)
			break
		}
	}
	for _, set := range [][]nvdMetric{c.Metrics.V31, c.Metrics.V40, c.Metrics.V30, c.Metrics.V2} {
		if len(set) == 0 {
			continue
		}
		m := set[0]
		for _, x := range set {
			if x.Type == "Primary" {
				m = x
				break
			}
		}
		r.Score, r.Vector = m.CvssData.BaseScore, m.CvssData.VectorString
		r.Severity = normSev(m.CvssData.BaseSeverity)
		if r.Severity == "UNKNOWN" {
			r.Severity = normSev(m.BaseSeverity)
		}
		if r.Severity == "UNKNOWN" {
			r.Severity = scoreToSev(r.Score)
		}
		break
	}
	if r.Severity == "" {
		r.Severity = "UNKNOWN"
	}
	for _, cfg := range c.Configurations {
		for _, n := range cfg.Nodes {
			for _, m := range n.CPEMatch {
				p := splitCPE(m.Criteria)
				if m.Vulnerable && len(p) > 5 && p[2] == vendProd[0] && p[3] == vendProd[1] && p[4] == vendProd[2] {
					m.Vulnerable = false // tárolásnál nem kell
					r.Matches = append(r.Matches, m)
				}
			}
		}
	}
	for _, ref := range c.References {
		if len(r.Refs) >= 8 {
			break
		}
		for _, t := range ref.Tags {
			title := map[string]string{"Patch": "Patch", "Vendor Advisory": "Gyártói közlemény",
				"Release Notes": "Kiadási megjegyzés", "Mitigation": "Mitigáció"}[t]
			if title != "" {
				r.Refs = append(r.Refs, Link{title, ref.URL})
				break
			}
		}
	}
	return r
}

// matchVersion: érintett-e a verzió valamelyik CPE feltétel szerint; visszaadja a javított verziót.
func matchVersion(ms []nvdCPEMatch, ver string) (string, bool) {
	for _, m := range ms {
		p := splitCPE(m.Criteria)
		cv := p[5]
		hasRange := m.VersionStartIncluding+m.VersionStartExcluding+m.VersionEndIncluding+m.VersionEndExcluding != ""
		if cv != "*" && cv != "-" && cv != "" {
			if !hasRange && cmpVersion(cv, ver) == 0 {
				return "", true
			}
			continue
		}
		if !hasRange {
			continue // korlátlan "*" feltétel – túl sok hamis pozitív, kihagyjuk
		}
		if s := m.VersionStartIncluding; s != "" && cmpVersion(ver, s) < 0 {
			continue
		}
		if s := m.VersionStartExcluding; s != "" && cmpVersion(ver, s) <= 0 {
			continue
		}
		if e := m.VersionEndIncluding; e != "" && cmpVersion(ver, e) > 0 {
			continue
		}
		if e := m.VersionEndExcluding; e != "" && cmpVersion(ver, e) >= 0 {
			continue
		}
		if m.VersionEndExcluding != "" {
			return m.VersionEndExcluding, true
		}
		if m.VersionEndIncluding != "" {
			return "> " + m.VersionEndIncluding, true
		}
		return "", true
	}
	return "", false
}

func nvdFinding(c *Component, vp string, cv *NVDCve, fixed string) *Finding {
	f := &Finding{
		Component: c, ID: cv.ID, CVEs: []string{cv.ID}, Summary: cv.Desc, Severity: cv.Severity,
		Score: cv.Score, Vector: cv.Vector, Published: cv.Published, FixedIn: fixed, Source: "NVD",
		idents: []string{cv.ID},
	}
	f.PatchLinks = nvdLinks(c, vp, cv)
	f.Remediation = remediation(c, fixed)
	return f
}
