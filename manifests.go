package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"encoding/xml"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const maxManifestSize = 64 << 20

// scanPath bejárja a könyvtárat és felismeri a csomagkezelő manifesteket, JAR-okat, Python/Node
// telepítéseket és Go binárisokat.
func scanPath(ctx context.Context, cfg *Config, root string, inv *Inventory) {
	root = filepath.Clean(root)
	if _, err := os.Stat(root); err != nil {
		return
	}
	sep := string(os.PathSeparator)
	rootDepth := strings.Count(root, sep)
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return filepath.SkipAll
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if p != root && (pathExcluded(cfg, p) || strings.Count(p, sep)-rootDepth > cfg.MaxDepth) {
				return fs.SkipDir
			}
			switch {
			case name == ".git" || name == ".svn" || name == ".hg" || name == "__pycache__":
				return fs.SkipDir
			case name == "node_modules":
				scanNodeModules(p, inv, 0)
				return fs.SkipDir
			case strings.HasSuffix(name, ".dist-info") || strings.HasSuffix(name, ".egg-info"):
				parsePyMeta(p, inv)
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		parseFile(cfg, p, name, d, inv)
		return nil
	})
}

func pathExcluded(cfg *Config, p string) bool {
	for _, e := range cfg.ExcludePaths {
		if e == "" {
			continue
		}
		if runtime.GOOS == "windows" {
			if strings.HasPrefix(strings.ToLower(p), strings.ToLower(e)) {
				return true
			}
		} else if p == e || strings.HasPrefix(p, strings.TrimSuffix(e, "/")+"/") {
			return true
		}
	}
	return false
}

func parseFile(cfg *Config, p, name string, d fs.DirEntry, inv *Inventory) {
	lower := strings.ToLower(name)
	ext := filepath.Ext(lower)
	switch {
	case lower == "package-lock.json" || lower == "npm-shrinkwrap.json":
		parseNpmLock(p, inv)
	case lower == "yarn.lock":
		parseYarnLock(p, inv)
	case lower == "pnpm-lock.yaml":
		parsePnpmLock(p, inv)
	case strings.HasPrefix(lower, "requirements") && ext == ".txt":
		parseRequirements(p, inv)
	case lower == "poetry.lock" || lower == "uv.lock" || lower == "pdm.lock":
		parseTomlPackages(p, "PyPI", inv)
	case lower == "cargo.lock":
		parseTomlPackages(p, "crates.io", inv)
	case lower == "pipfile.lock":
		parsePipfileLock(p, inv)
	case lower == "go.mod":
		parseGoMod(p, inv)
	case lower == "composer.lock":
		parseComposerLock(p, inv)
	case lower == "gemfile.lock":
		parseGemfileLock(p, inv)
	case lower == "pom.xml":
		parsePom(p, inv)
	case lower == "packages.config":
		parsePackagesConfig(p, inv)
	case lower == "packages.lock.json":
		parseNugetLock(p, inv)
	case strings.HasSuffix(lower, ".deps.json"):
		parseDepsJSON(p, inv)
	case ext == ".csproj" || ext == ".fsproj" || ext == ".vbproj" || lower == "directory.packages.props":
		parseMSBuild(p, inv)
	case ext == ".jar" || ext == ".war" || ext == ".ear":
		parseJar(p, inv)
	default:
		if cfg.ScanGoBinaries && isBinaryCandidate(lower, ext, d) {
			parseGoBinary(p, inv)
		}
	}
}

func add(inv *Inventory, eco, name, ver, loc string) {
	inv.Add(Component{Name: name, Version: ver, Ecosystem: eco, Kind: "library"}, loc)
}

func readJSON(p string, v any) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	return json.NewDecoder(io.LimitReader(f, maxManifestSize)).Decode(v) == nil
}

func eachLine(p string, fn func(string)) {
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, maxManifestSize))
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		fn(sc.Text())
	}
}

// validVer: konkrét (nem tartomány / URL / fájl) verzió-e.
func validVer(v string) bool {
	v = strings.TrimPrefix(v, "v")
	return v != "" && v[0] >= '0' && v[0] <= '9' && !strings.ContainsAny(v, " <>=^~*|[](),$")
}

// ---------- npm ----------

type npmDep struct {
	Version      string            `json:"version"`
	Dependencies map[string]npmDep `json:"dependencies"`
}

func parseNpmLock(p string, inv *Inventory) {
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Name    string `json:"name"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]npmDep `json:"dependencies"`
	}
	if !readJSON(p, &lock) {
		return
	}
	if len(lock.Packages) > 0 {
		for k, v := range lock.Packages {
			if k == "" || v.Link || !validVer(v.Version) {
				continue
			}
			name := v.Name
			if name == "" {
				i := strings.LastIndex(k, "node_modules/")
				if i < 0 {
					continue
				}
				name = k[i+len("node_modules/"):]
			}
			add(inv, "npm", name, v.Version, p)
		}
		return
	}
	var walk func(m map[string]npmDep)
	walk = func(m map[string]npmDep) {
		for n, d := range m {
			if validVer(d.Version) {
				add(inv, "npm", n, d.Version, p)
			}
			walk(d.Dependencies)
		}
	}
	walk(lock.Dependencies)
}

func yarnName(spec string) string {
	var i int
	if strings.HasPrefix(spec, "@") {
		i = strings.Index(spec[1:], "@") + 1
	} else {
		i = strings.Index(spec, "@")
	}
	if i <= 0 {
		return ""
	}
	return spec[:i]
}

func parseYarnLock(p string, inv *Inventory) {
	cur := ""
	eachLine(p, func(line string) {
		if line == "" || strings.HasPrefix(line, "#") {
			return
		}
		if line[0] != ' ' && strings.HasSuffix(line, ":") {
			first := strings.TrimSpace(strings.Split(strings.TrimSuffix(line, ":"), ",")[0])
			cur = yarnName(strings.Trim(first, `"`))
			return
		}
		t := strings.TrimSpace(line)
		if cur != "" && (strings.HasPrefix(t, "version ") || strings.HasPrefix(t, "version:")) {
			v := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(t, "version:"), "version"))
			v = strings.Trim(v, `"`)
			if validVer(v) && !strings.Contains(v, "use.local") {
				add(inv, "npm", cur, v, p)
			}
			cur = ""
		}
	})
}

var pnpmRe = regexp.MustCompile(`^  '?/?((?:@[^/@\s']+/)?[^@\s/']+)@(\d[^:'(\s]*)`)

func parsePnpmLock(p string, inv *Inventory) {
	in := false
	eachLine(p, func(line string) {
		if line != "" && line[0] != ' ' {
			in = line == "packages:" || line == "snapshots:"
			return
		}
		if in {
			if m := pnpmRe.FindStringSubmatch(line); m != nil {
				add(inv, "npm", m[1], m[2], p)
			}
		}
	})
}

func scanNodeModules(dir string, inv *Inventory, depth int) {
	if depth > 8 {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	handle := func(pkgDir string) {
		var pj struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if readJSON(filepath.Join(pkgDir, "package.json"), &pj) && validVer(pj.Version) {
			add(inv, "npm", pj.Name, pj.Version, pkgDir)
		}
		nested := filepath.Join(pkgDir, "node_modules")
		if fi, err := os.Stat(nested); err == nil && fi.IsDir() {
			scanNodeModules(nested, inv, depth+1)
		}
	}
	for _, e := range entries {
		n := e.Name()
		if !e.IsDir() || strings.HasPrefix(n, ".") {
			continue
		}
		if strings.HasPrefix(n, "@") {
			sub, _ := os.ReadDir(filepath.Join(dir, n))
			for _, s := range sub {
				if s.IsDir() {
					handle(filepath.Join(dir, n, s.Name()))
				}
			}
			continue
		}
		handle(filepath.Join(dir, n))
	}
}

// ---------- Python ----------

var reqRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*===?\s*([^\s;#\\,]+)`)

func parseRequirements(p string, inv *Inventory) {
	eachLine(p, func(line string) {
		if m := reqRe.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			add(inv, "PyPI", m[1], m[3], p)
		}
	})
}

func parsePipfileLock(p string, inv *Inventory) {
	var lock map[string]json.RawMessage
	if !readJSON(p, &lock) {
		return
	}
	for _, sec := range []string{"default", "develop"} {
		var m map[string]struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(lock[sec], &m) == nil {
			for n, d := range m {
				add(inv, "PyPI", n, strings.TrimLeft(d.Version, "="), p)
			}
		}
	}
}

func parsePyMeta(dir string, inv *Inventory) {
	for _, fn := range []string{"METADATA", "PKG-INFO"} {
		f, err := os.Open(filepath.Join(dir, fn))
		if err != nil {
			continue
		}
		var name, ver string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			l := sc.Text()
			if l == "" {
				break
			}
			if v, ok := strings.CutPrefix(l, "Name: "); ok {
				name = v
			} else if v, ok := strings.CutPrefix(l, "Version: "); ok {
				ver = v
			}
		}
		f.Close()
		if name != "" {
			add(inv, "PyPI", name, ver, filepath.Dir(dir))
			return
		}
	}
}

// parseTomlPackages: poetry.lock / uv.lock / Cargo.lock [[package]] blokkjai.
func parseTomlPackages(p, eco string, inv *Inventory) {
	in := false
	var name, ver string
	flush := func() {
		if name != "" && ver != "" {
			add(inv, eco, name, ver, p)
		}
		name, ver = "", ""
	}
	eachLine(p, func(line string) {
		t := strings.TrimSpace(line)
		if t == "[[package]]" {
			flush()
			in = true
			return
		}
		if strings.HasPrefix(t, "[") {
			in = false
			return
		}
		if !in {
			return
		}
		if k, v, ok := strings.Cut(t, "="); ok {
			k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"'`)
			switch k {
			case "name":
				name = v
			case "version":
				ver = v
			}
		}
	})
	flush()
}

// ---------- Go ----------

func goVer(v string) string {
	return strings.TrimSuffix(strings.TrimPrefix(v, "v"), "+incompatible")
}

func parseGoMod(p string, inv *Inventory) {
	inReq := false
	eachLine(p, func(line string) {
		t := line
		if i := strings.Index(t, "//"); i >= 0 {
			t = t[:i]
		}
		t = strings.TrimSpace(t)
		var f []string
		switch {
		case t == "require (":
			inReq = true
			return
		case inReq && t == ")":
			inReq = false
			return
		case inReq:
			f = strings.Fields(t)
		case strings.HasPrefix(t, "require "):
			f = strings.Fields(strings.TrimPrefix(t, "require "))
		}
		if len(f) >= 2 {
			add(inv, "Go", f[0], goVer(f[1]), p)
		}
	})
}

func isBinaryCandidate(lower, ext string, d fs.DirEntry) bool {
	if runtime.GOOS == "windows" && ext != ".exe" {
		return false
	}
	fi, err := d.Info()
	if err != nil || fi.Size() < 1<<20 || fi.Size() > 512<<20 {
		return false
	}
	return runtime.GOOS == "windows" || fi.Mode()&0o111 != 0
}

func parseGoBinary(p string, inv *Inventory) {
	bi, err := buildinfo.ReadFile(p)
	if err != nil {
		return
	}
	if f := strings.Fields(bi.GoVersion); len(f) > 0 {
		add(inv, "Go", "stdlib", strings.TrimPrefix(f[0], "go"), p)
	}
	if bi.Main.Path != "" && validVer(bi.Main.Version) {
		add(inv, "Go", bi.Main.Path, goVer(bi.Main.Version), p)
	}
	for _, d := range bi.Deps {
		m := d
		if d.Replace != nil {
			m = d.Replace
		}
		if validVer(m.Version) {
			add(inv, "Go", m.Path, goVer(m.Version), p)
		}
	}
}

// ---------- PHP / Ruby ----------

func parseComposerLock(p string, inv *Inventory) {
	var lock struct {
		Packages    []struct{ Name, Version string } `json:"packages"`
		PackagesDev []struct{ Name, Version string } `json:"packages-dev"`
	}
	if !readJSON(p, &lock) {
		return
	}
	for _, x := range append(lock.Packages, lock.PackagesDev...) {
		if v := strings.TrimPrefix(x.Version, "v"); validVer(v) {
			add(inv, "Packagist", x.Name, v, p)
		}
	}
}

var gemRe = regexp.MustCompile(`^ {4}([A-Za-z0-9_.\-]+) \(([^)]+)\)$`)

func parseGemfileLock(p string, inv *Inventory) {
	eachLine(p, func(line string) {
		if m := gemRe.FindStringSubmatch(line); m != nil {
			v := m[2]
			if i := strings.Index(v, "-"); i > 0 && strings.IndexFunc(v[i:], func(r rune) bool { return r >= 'a' && r <= 'z' }) >= 0 {
				v = v[:i] // platform utótag (pl. 1.15.5-x86_64-linux)
			}
			add(inv, "RubyGems", m[1], v, p)
		}
	})
}

// ---------- Java ----------

type pomDep struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

func parsePom(p string, inv *Inventory) {
	b, err := os.ReadFile(p)
	if err != nil || len(b) > maxManifestSize {
		return
	}
	var pom struct {
		GroupID string `xml:"groupId"`
		Version string `xml:"version"`
		Parent  struct {
			GroupID string `xml:"groupId"`
			Version string `xml:"version"`
		} `xml:"parent"`
		Props struct {
			Items []struct {
				XMLName xml.Name
				Value   string `xml:",chardata"`
			} `xml:",any"`
		} `xml:"properties"`
		Deps []pomDep `xml:"dependencies>dependency"`
		Mgmt []pomDep `xml:"dependencyManagement>dependencies>dependency"`
	}
	if xml.Unmarshal(b, &pom) != nil {
		return
	}
	props := map[string]string{}
	for _, it := range pom.Props.Items {
		props[it.XMLName.Local] = strings.TrimSpace(it.Value)
	}
	pv := pom.Version
	if pv == "" {
		pv = pom.Parent.Version
	}
	gid := pom.GroupID
	if gid == "" {
		gid = pom.Parent.GroupID
	}
	props["project.version"], props["pom.version"], props["project.groupId"] = pv, pv, gid
	resolve := func(s string) string {
		for i := 0; i < 5 && strings.Contains(s, "${"); i++ {
			a := strings.Index(s, "${")
			e := strings.Index(s[a:], "}")
			if e < 0 {
				break
			}
			key := s[a+2 : a+e]
			v, ok := props[key]
			if !ok {
				break
			}
			s = s[:a] + v + s[a+e+1:]
		}
		return strings.TrimSpace(s)
	}
	for _, d := range append(pom.Deps, pom.Mgmt...) {
		g, a, v := resolve(d.GroupID), resolve(d.ArtifactID), resolve(d.Version)
		if g != "" && a != "" && validVer(v) && !strings.Contains(g+a, "${") {
			add(inv, "Maven", g+":"+a, v, p)
		}
	}
}

func parseJar(p string, inv *Inventory) {
	r, err := zip.OpenReader(p)
	if err != nil {
		return
	}
	defer r.Close()
	scanZip(&r.Reader, p, inv, 0)
}

func scanZip(z *zip.Reader, loc string, inv *Inventory, depth int) {
	for _, f := range z.File {
		n := f.Name
		switch {
		case strings.HasPrefix(n, "META-INF/maven/") && strings.HasSuffix(n, "/pom.properties"):
			rc, err := f.Open()
			if err != nil {
				continue
			}
			props := map[string]string{}
			sc := bufio.NewScanner(io.LimitReader(rc, 1<<20))
			for sc.Scan() {
				l := strings.TrimSpace(sc.Text())
				if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(l, "#") {
					props[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
			rc.Close()
			if g, a, v := props["groupId"], props["artifactId"], props["version"]; g != "" && a != "" && validVer(v) {
				add(inv, "Maven", g+":"+a, v, loc)
			}
		case depth < 2 && (strings.HasSuffix(n, ".jar") || strings.HasSuffix(n, ".war")) && f.UncompressedSize64 < 64<<20:
			rc, err := f.Open()
			if err != nil {
				continue
			}
			b, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				continue
			}
			if zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b))); err == nil {
				scanZip(zr, loc+"!/"+n, inv, depth+1)
			}
		}
	}
}

// ---------- .NET ----------

func parsePackagesConfig(p string, inv *Inventory) {
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var pc struct {
		Packages []struct {
			ID      string `xml:"id,attr"`
			Version string `xml:"version,attr"`
		} `xml:"package"`
	}
	if xml.Unmarshal(b, &pc) == nil {
		for _, x := range pc.Packages {
			if validVer(x.Version) {
				add(inv, "NuGet", x.ID, x.Version, p)
			}
		}
	}
}

func parseMSBuild(p string, inv *Inventory) {
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	dec := xml.NewDecoder(io.LimitReader(f, maxManifestSize))
	for {
		tok, err := dec.Token()
		if err != nil {
			return
		}
		se, ok := tok.(xml.StartElement)
		if !ok || (se.Name.Local != "PackageReference" && se.Name.Local != "PackageVersion") {
			continue
		}
		var el struct {
			Include string `xml:"Include,attr"`
			VerAttr string `xml:"Version,attr"`
			Version string `xml:"Version"`
		}
		if dec.DecodeElement(&el, &se) != nil {
			continue
		}
		v := el.VerAttr
		if v == "" {
			v = strings.TrimSpace(el.Version)
		}
		if el.Include != "" && validVer(v) {
			add(inv, "NuGet", el.Include, v, p)
		}
	}
}

func parseNugetLock(p string, inv *Inventory) {
	var lock struct {
		Dependencies map[string]map[string]struct {
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if !readJSON(p, &lock) {
		return
	}
	for _, tfm := range lock.Dependencies {
		for n, d := range tfm {
			if d.Type != "Project" && validVer(d.Resolved) {
				add(inv, "NuGet", n, d.Resolved, p)
			}
		}
	}
}

func parseDepsJSON(p string, inv *Inventory) {
	var deps struct {
		Libraries map[string]struct {
			Type string `json:"type"`
		} `json:"libraries"`
	}
	if !readJSON(p, &deps) {
		return
	}
	for k, l := range deps.Libraries {
		if l.Type != "package" {
			continue
		}
		if n, v, ok := strings.Cut(k, "/"); ok && validVer(v) {
			add(inv, "NuGet", n, v, p)
		}
	}
}
