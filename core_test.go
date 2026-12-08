package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCmpVersion(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0}, {"1.2.10", "1.2.9", 1}, {"1.0", "1.0rc1", 1}, {"1.0.0-beta", "1.0.0", -1},
		{"v2.0.0", "2.0.0", 0}, {"10.0.22631.4317", "10.0.22631.4460", -1}, {"1:2.3-4", "1:2.3-10", -1},
		{"2.17.0", "2.17", 1}, {"3.0.7-24.el9", "3.0.7-27.el9", -1},
	}
	for _, c := range cases {
		if got := cmpVersion(c.a, c.b); got != c.want {
			t.Errorf("cmpVersion(%q,%q)=%d, várt %d", c.a, c.b, got, c.want)
		}
	}
}

func TestCVSS3(t *testing.T) {
	for vec, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0, // Log4Shell
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 5.5,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N": 3.1,
	} {
		if got, _ := cvss3Score(vec); got != want {
			t.Errorf("%s = %.1f, várt %.1f", vec, got, want)
		}
	}
}

func TestMatchVersion(t *testing.T) {
	ms := []nvdCPEMatch{{Criteria: "cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:x64:*", VersionEndExcluding: "10.0.22631.4317"}}
	if f, ok := matchVersion(ms, "10.0.22631.4169"); !ok || f != "10.0.22631.4317" {
		t.Errorf("érintettnek kellene lennie: %v %q", ok, f)
	}
	if _, ok := matchVersion(ms, "10.0.22631.4460"); ok {
		t.Error("javított buildet érintettnek jelölte")
	}
	exact := []nvdCPEMatch{{Criteria: "cpe:2.3:a:7-zip:7-zip:23.01:*:*:*:*:*:*:*"}}
	if _, ok := matchVersion(exact, "23.01"); !ok {
		t.Error("pontos verzió egyezés hiányzik")
	}
}

func TestScoreCPE(t *testing.T) {
	name := toSet(tokens("Mozilla Firefox (x64 en-US)", noiseToks))
	vend := toSet(tokens("Mozilla", vendorNoise))
	if s := scoreCPE(name, vend, "mozilla", "firefox"); s == 0 {
		t.Error("mozilla:firefox egyezést várt")
	}
	if s := scoreCPE(name, vend, "mozilla", "thunderbird"); s != 0 {
		t.Error("hamis egyezés")
	}
	vc := toSet(tokens("Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33130", noiseToks))
	if s := scoreCPE(vc, toSet([]string{"microsoft"}), "microsoft", "visual_c++"); s != 0 {
		t.Error("redistributable nem egyezhet a fordítóval")
	}
}

func TestDistroEcosystem(t *testing.T) {
	for want, osr := range map[string]map[string]string{
		"Ubuntu:22.04:LTS": {"ID": "ubuntu", "VERSION_ID": "22.04", "VERSION": "22.04.4 LTS (Jammy Jellyfish)"},
		"Debian:12":        {"ID": "debian", "VERSION_ID": "12"},
		"Alpine:v3.19":     {"ID": "alpine", "VERSION_ID": "3.19.1"},
		"Rocky Linux:9":    {"ID": "rocky", "VERSION_ID": "9.3"},
	} {
		if got := distroEcosystem(osr); got != want {
			t.Errorf("várt %s, kapott %s", want, got)
		}
	}
}

func TestManifestParsers(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"requirements.txt": "requests==2.19.0\nDjango[argon2]==3.2.0 ; python_version>'3'\nflask>=2\n",
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.15"},
			"node_modules/a/node_modules/@scope/b":{"version":"1.0.0"}}}`,
		"yarn.lock": "\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.1.2\"\n\nminimist@^1.2.0:\n  version \"1.2.5\"\n",
		"go.mod":    "module x\n\nrequire (\n\tgolang.org/x/net v0.7.0 // indirect\n)\nrequire github.com/a/b v1.0.0+incompatible\n",
		"Cargo.lock": "[[package]]\nname = \"smallvec\"\nversion = \"1.6.0\"\n\n[[package]]\nname = \"x\"\nversion = \"0.1.0\"\n",
		"app.csproj": `<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /><PackageReference Include="Y"><Version>2.0.0</Version></PackageReference></ItemGroup></Project>`,
		"pom.xml": `<project><properties><log4j.version>2.14.1</log4j.version></properties><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency></dependencies></project>`,
		"Gemfile.lock": "GEM\n  specs:\n    nokogiri (1.13.0-x86_64-linux)\n      racc (~> 1.4)\n",
	}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := defaultConfig()
	inv := newInventory()
	scanPath(t.Context(), cfg, dir, inv)
	got := map[string]bool{}
	for _, c := range inv.List() {
		got[c.Ecosystem+"|"+c.Name+"|"+c.Version] = true
	}
	for _, w := range []string{
		"PyPI|requests|2.19.0", "PyPI|Django|3.2.0", "npm|lodash|4.17.15", "npm|@scope/b|1.0.0",
		"npm|@babel/core|7.1.2", "npm|minimist|1.2.5", "Go|golang.org/x/net|0.7.0", "Go|github.com/a/b|1.0.0",
		"crates.io|smallvec|1.6.0", "NuGet|Newtonsoft.Json|12.0.1", "NuGet|Y|2.0.0",
		"Maven|org.apache.logging.log4j:log4j-core|2.14.1", "RubyGems|nokogiri|1.13.0",
	} {
		if !got[w] {
			t.Errorf("hiányzik: %s", w)
		}
	}
	if got["PyPI|flask|2"] {
		t.Error("tartomány-függőséget nem szabad felvenni")
	}
}
