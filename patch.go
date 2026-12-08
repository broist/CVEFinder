package main

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

func ecoBase(e string) string { b, _, _ := strings.Cut(e, ":"); return b }

// packageURL: a javított verzió letöltési / csomagoldala az adott ökoszisztémában.
func packageURL(eco, name, ver string) string {
	switch ecoBase(eco) {
	case "PyPI":
		return "https://pypi.org/project/" + name + "/" + ver + "/"
	case "npm":
		return "https://www.npmjs.com/package/" + name + "/v/" + ver
	case "Maven":
		g, a, _ := strings.Cut(name, ":")
		return "https://central.sonatype.com/artifact/" + g + "/" + a + "/" + ver
	case "Go":
		if name == "stdlib" {
			return "https://go.dev/dl/"
		}
		return "https://pkg.go.dev/" + name + "@v" + ver
	case "crates.io":
		return "https://crates.io/crates/" + name + "/" + ver
	case "NuGet":
		return "https://www.nuget.org/packages/" + name + "/" + ver
	case "Packagist":
		return "https://packagist.org/packages/" + name + "#" + ver
	case "RubyGems":
		return "https://rubygems.org/gems/" + name + "/versions/" + ver
	case "Debian":
		return "https://tracker.debian.org/pkg/" + name
	case "Ubuntu":
		return "https://launchpad.net/ubuntu/+source/" + name + "/" + ver
	case "Alpine":
		return "https://pkgs.alpinelinux.org/packages?name=" + url.QueryEscape(name)
	}
	return ""
}

func distroAdvisory(eco, id, cve string) (string, string) {
	switch ecoBase(eco) {
	case "Debian":
		return "Debian Security Tracker", "https://security-tracker.debian.org/tracker/" + cve
	case "Ubuntu":
		return "Ubuntu CVE oldal", "https://ubuntu.com/security/" + cve
	case "Alpine":
		return "Alpine secdb", "https://security.alpinelinux.org/vuln/" + cve
	case "Rocky Linux":
		if strings.HasPrefix(id, "RLSA-") {
			return "Rocky errata", "https://errata.rockylinux.org/" + id
		}
	case "AlmaLinux":
		if strings.HasPrefix(id, "ALSA-") {
			return "AlmaLinux errata", "https://errata.almalinux.org/"
		}
	}
	return "", ""
}

type linkSet struct {
	links []Link
	seen  map[string]bool
}

func (l *linkSet) add(title, u string) {
	if u == "" || l.seen[u] {
		return
	}
	if l.seen == nil {
		l.seen = map[string]bool{}
	}
	l.seen[u] = true
	l.links = append(l.links, Link{title, u})
}

func osvLinks(c *Component, r *OSVRecord, fixed string, cves []string) []Link {
	var ls linkSet
	if fixed != "" {
		ls.add("Javított verzió ("+fixed+") letöltése", packageURL(c.Ecosystem, c.Name, fixed))
	}
	cve := ""
	if len(cves) > 0 {
		cve = cves[0]
	}
	if t, u := distroAdvisory(c.Ecosystem, r.ID, cve); u != "" && (cve != "" || !strings.HasSuffix(u, "/")) {
		ls.add(t, u)
	}
	for _, ref := range r.Refs {
		if len(ls.links) >= 7 {
			break
		}
		ls.add(ref.Title, ref.URL)
	}
	ls.add("OSV részletek", "https://osv.dev/vulnerability/"+r.ID)
	return ls.links
}

func nvdLinks(c *Component, vp string, cv *NVDCve) []Link {
	var ls linkSet
	if strings.Contains(vp, ":microsoft:") {
		ls.add("Microsoft Security Update Guide (KB / letöltés)", "https://msrc.microsoft.com/update-guide/vulnerability/"+cv.ID)
	}
	for _, r := range cv.Refs {
		ls.add(r.Title, r.URL)
	}
	ls.add("NVD részletek", "https://nvd.nist.gov/vuln/detail/"+cv.ID)
	return ls.links
}

func osBinaries(c *Component) []string {
	var out []string
	for _, l := range c.Locations {
		if b, ok := strings.CutPrefix(l, "pkg:"); ok {
			out = append(out, b)
		}
	}
	if len(out) == 0 {
		out = []string{c.Name}
	}
	return out
}

// remediation: konkrét javítási parancs / teendő.
func remediation(c *Component, fixed string) string {
	if c.Kind == "os" {
		if fixed != "" {
			return "Telepítse a legfrissebb kumulatív frissítést (Windows Update / WSUS), legalább build " + fixed
		}
		return "Telepítse a legfrissebb kumulatív frissítést (Windows Update / WSUS)"
	}
	if c.Ecosystem == "" {
		if fixed == "" {
			return "Nincs ismert javított verzió – kövesse a gyártói közleményt / mitigációt"
		}
		return fmt.Sprintf("Frissítse a(z) %s szoftvert legalább %s verzióra (gyártói letöltés, vagy: winget upgrade --name \"%s\")", c.Name, strings.TrimPrefix(fixed, "> "), c.Name)
	}
	bins := strings.Join(osBinaries(c), " ")
	switch ecoBase(c.Ecosystem) {
	case "Debian", "Ubuntu":
		if fixed == "" {
			return "A disztribúcióban még nincs javított csomag – kövesse a security trackert"
		}
		return "sudo apt-get update && sudo apt-get install --only-upgrade " + bins
	case "Alpine":
		return "apk update && apk upgrade " + bins
	case "Rocky Linux", "AlmaLinux":
		return "sudo dnf upgrade " + bins
	}
	if fixed == "" {
		return "Nincs javított verzió – kövesse az advisory-t / mitigációt"
	}
	switch ecoBase(c.Ecosystem) {
	case "PyPI":
		return fmt.Sprintf(`pip install --upgrade "%s>=%s"`, c.Name, fixed)
	case "npm":
		return fmt.Sprintf("npm install %s@%s", c.Name, fixed)
	case "Maven":
		return fmt.Sprintf("Függőség frissítése (pom.xml / build.gradle): %s → %s", c.Name, fixed)
	case "Go":
		if c.Name == "stdlib" {
			return "Fordítsa újra az alkalmazást Go " + fixed + " vagy újabb verzióval"
		}
		return fmt.Sprintf("go get %s@v%s && go mod tidy", c.Name, fixed)
	case "crates.io":
		return fmt.Sprintf("cargo update -p %s --precise %s", c.Name, fixed)
	case "NuGet":
		return fmt.Sprintf("dotnet add package %s --version %s", c.Name, fixed)
	case "Packagist":
		return fmt.Sprintf("composer require %s:^%s", c.Name, fixed)
	case "RubyGems":
		return fmt.Sprintf("bundle update %s (legalább %s)", c.Name, fixed)
	}
	return "Frissítés legalább " + fixed + " verzióra"
}

// ---------- CISA KEV (aktívan kihasznált sérülékenységek) ----------

const kevURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

func refreshKEV(ctx context.Context, cache *Cache) error {
	if time.Since(cache.KEVFetched) < 24*time.Hour && len(cache.KEV) > 0 {
		return nil
	}
	var r struct {
		Vulnerabilities []struct {
			CveID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := doJSON(ctx, "GET", kevURL, nil, nil, &r); err != nil {
		return err
	}
	m := make(map[string]bool, len(r.Vulnerabilities))
	for _, v := range r.Vulnerabilities {
		m[v.CveID] = true
	}
	cache.mu.Lock()
	cache.KEV, cache.KEVFetched = m, time.Now()
	cache.mu.Unlock()
	return nil
}
